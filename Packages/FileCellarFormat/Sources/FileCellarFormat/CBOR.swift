import Foundation

/// The subset of CBOR the format uses, encoded deterministically (spec §3.10, RFC 8949 §4.2.1):
/// shortest-form integers and lengths, definite lengths only, map keys sorted by their encoded bytes.
@_spi(FileCellarWriter) public indirect enum CBOR: Equatable {
    case unsigned(UInt64)
    /// The integer -1 - n.
    case negative(UInt64)
    case bytes(Data)
    case text(String)
    case array([CBOR])
    case map([(key: CBOR, value: CBOR)])

    public static func == (lhs: CBOR, rhs: CBOR) -> Bool {
        lhs.encoded() == rhs.encoded()
    }

    public static func integer(_ value: Int64) -> CBOR {
        value >= 0 ? .unsigned(UInt64(value)) : .negative(UInt64(-1 - value))
    }

    public func encoded() -> Data {
        var data = Data()
        encode(into: &data)
        return data
    }

    private func encode(into data: inout Data) {
        switch self {
        case .unsigned(let value):
            Self.head(0, value, into: &data)
        case .negative(let value):
            Self.head(1, value, into: &data)
        case .bytes(let bytes):
            Self.head(2, UInt64(bytes.count), into: &data)
            data += bytes
        case .text(let string):
            let utf8 = Data(string.utf8)
            Self.head(3, UInt64(utf8.count), into: &data)
            data += utf8
        case .array(let items):
            Self.head(4, UInt64(items.count), into: &data)
            for item in items { item.encode(into: &data) }
        case .map(let pairs):
            Self.head(5, UInt64(pairs.count), into: &data)
            let encoded = pairs.map { (key: $0.key.encoded(), value: $0.value.encoded()) }
            for pair in encoded.sorted(by: { $0.key.lexicographicallyPrecedes($1.key) }) {
                data += pair.key
                data += pair.value
            }
        }
    }

    /// A major type and its argument in the shortest form.
    private static func head(_ major: UInt8, _ argument: UInt64, into data: inout Data) {
        let type = major << 5
        switch argument {
        case 0..<24:
            data.append(type | UInt8(argument))
        case 24...0xFF:
            data.append(type | 24)
            data.append(UInt8(argument))
        case 0x100...0xFFFF:
            data.append(type | 25)
            data += Data.bigEndian(UInt16(argument))
        case 0x1_0000...0xFFFF_FFFF:
            data.append(type | 26)
            data += Data.bigEndian(UInt32(argument))
        default:
            data.append(type | 27)
            data += Data.bigEndian(argument)
        }
    }
}

@_spi(FileCellarWriter) public enum CBORError: Error, Equatable {
    /// Not well-formed, or uses something outside the format's subset (floats, tags, indefinite lengths).
    case malformed
    /// Well-formed, but not the one deterministic encoding of its value.
    case notDeterministic
}

@_spi(FileCellarWriter)
extension CBOR {
    /// Decodes exactly one deterministically encoded item that fills `data`. It's read where it is, not copied first.
    /// With `sharing`, byte strings are slices of `data`, not copies: for a large one, such as an index segment's
    /// records, which then cost nothing more than `data` (#754). Index them through `withUnsafeBytes` or `startIndex`.
    public static func decode(_ data: Data, sharing: Bool = false) throws -> CBOR {
        try data.withUnsafeBytes { buffer in
            var reader = Reader(bytes: buffer, data: data, sharing: sharing)
            let item = try reader.item(depth: 0)
            guard reader.offset == reader.bytes.count else { throw CBORError.malformed }
            return item
        }
    }

    private struct Reader {
        let bytes: UnsafeRawBufferPointer
        let data: Data
        let sharing: Bool
        var offset = 0

        /// Deep enough for any object the format defines, shallow enough that no input can exhaust the stack.
        static let maximumDepth = 16

        mutating func item(depth: Int) throws -> CBOR {
            guard depth < Self.maximumDepth else { throw CBORError.malformed }
            let (major, argument) = try head()
            switch major {
            case 0: return .unsigned(argument)
            case 1: return .negative(argument)
            case 2:
                let start = offset
                let taken = try take(argument)
                return .bytes(sharing ? data[data.startIndex + start..<data.startIndex + offset] : Data(taken))
            case 3:
                guard let string = String(validating: try take(argument), as: UTF8.self) else { throw CBORError.malformed }
                return .text(string)
            case 4:
                guard argument <= UInt64(bytes.count - offset) else { throw CBORError.malformed }
                return .array(try (0..<argument).map { _ in try item(depth: depth + 1) })
            case 5:
                guard argument <= UInt64(bytes.count - offset) / 2 else { throw CBORError.malformed }
                var pairs: [(key: CBOR, value: CBOR)] = []
                var previousKey: Slice<UnsafeRawBufferPointer>?
                for _ in 0..<argument {
                    let keyStart = offset
                    let key = try item(depth: depth + 1)
                    let keyBytes = bytes[keyStart..<offset]
                    if let previousKey, !previousKey.lexicographicallyPrecedes(keyBytes) {
                        throw keyBytes.elementsEqual(previousKey) ? CBORError.malformed : CBORError.notDeterministic
                    }
                    previousKey = keyBytes
                    pairs.append((key, try item(depth: depth + 1)))
                }
                return .map(pairs)
            default:
                throw CBORError.malformed
            }
        }

        /// A major type and its argument, which must be in the shortest form.
        private mutating func head() throws -> (UInt8, UInt64) {
            let initial = try take(1).first!
            let major = initial >> 5
            let additional = initial & 0x1F
            let argument: UInt64
            switch additional {
            case 0..<24:
                return (major, UInt64(additional))
            case 24...27:
                let width = 1 << (additional - 24)
                argument = try take(UInt64(width)).reduce(0) { $0 << 8 | UInt64($1) }
                let shortest: UInt64 = [24, 0x100, 0x1_0000, 0x1_0000_0000][Int(additional - 24)]
                guard argument >= shortest else { throw CBORError.notDeterministic }
            default:
                throw CBORError.malformed
            }
            return (major, argument)
        }

        private mutating func take(_ count: UInt64) throws -> Slice<UnsafeRawBufferPointer> {
            guard count <= UInt64(bytes.count - offset) else { throw CBORError.malformed }
            defer { offset += Int(count) }
            return bytes[offset..<offset + Int(count)]
        }
    }
}
