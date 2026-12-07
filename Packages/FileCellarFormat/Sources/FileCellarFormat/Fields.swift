import Foundation

/// A decoded CBOR map with small integer keys, read field by field. A missing or mistyped field is
/// malformed; each object type reports that its own way.
@_spi(FileCellarWriter) public struct Fields {
    public let values: [UInt64: CBOR]

    public init(_ item: CBOR) throws {
        guard case .map(let pairs) = item else { throw CBORError.malformed }
        var values: [UInt64: CBOR] = [:]
        for pair in pairs {
            guard case .unsigned(let key) = pair.key else { throw CBORError.malformed }
            values[key] = pair.value
        }
        self.values = values
    }

    public func item(_ key: UInt64) throws -> CBOR {
        guard let value = values[key] else { throw CBORError.malformed }
        return value
    }

    public func unsigned(_ key: UInt64) throws -> UInt64 { try Self.unsigned(item(key)) }
    public func bytes(_ key: UInt64) throws -> Data { try Self.bytes(item(key)) }
    public func text(_ key: UInt64) throws -> String {
        guard case .text(let text) = try item(key) else { throw CBORError.malformed }
        return text
    }
    public func array(_ key: UInt64) throws -> [CBOR] {
        guard case .array(let items) = try item(key) else { throw CBORError.malformed }
        return items
    }

    public static func array(_ item: CBOR) throws -> [CBOR] {
        guard case .array(let items) = item else { throw CBORError.malformed }
        return items
    }

    public static func unsigned(_ item: CBOR) throws -> UInt64 {
        guard case .unsigned(let value) = item else { throw CBORError.malformed }
        return value
    }

    public static func integer(_ item: CBOR) throws -> Int64 {
        switch item {
        case .unsigned(let value) where value <= UInt64(Int64.max): return Int64(value)
        case .negative(let value) where value <= UInt64(Int64.max): return -1 - Int64(value)
        default: throw CBORError.malformed
        }
    }

    public static func bytes(_ item: CBOR, count: Int? = nil) throws -> Data {
        guard case .bytes(let bytes) = item, count == nil || bytes.count == count else { throw CBORError.malformed }
        return bytes
    }
}
