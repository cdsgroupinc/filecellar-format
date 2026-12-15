import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

// Pack layout, format 1.0 (spec §2.2, §2.3, §3.4). Integers are big-endian.
//
//   header      "FCPK" | major u16 | minor u16 | Key epoch u32          12 bytes, authenticated
//               HPKE encapsulated key                                    32 bytes
//               sealed pack key (AES-256-GCM, tag included)              48 bytes
//   chunks      each: AES-256-GCM ciphertext | tag of its encoded form (codec u8 | bytes); AAD is the chunk ID
//   contents    AES-256-GCM ciphertext | tag of: count u32, then per chunk: chunk ID | offset u64 | length u32
//   trailer     contents length u32
//
// The pack key is sealed with HPKE base mode (X25519, HKDF-SHA256, AES-256-GCM); `info` is
// "filecellar pack v1" | Repository ID | Key epoch u32, and the AAD is the 12-byte header prefix.
// Chunk n's key and nonce are the 44 bytes of HKDF-SHA256(pack key, info: "filecellar chunk v1" | n u32);
// the contents use info "filecellar pack contents v1". Chunk IDs appear only inside the encrypted contents.

public enum PackError: Error, Equatable {
    case notAPack
    case unsupportedVersion(major: UInt16, minor: UInt16)
    /// The Repository key, Repository ID or header doesn't match: the pack key can't be unsealed.
    case cannotOpen
    case chunkNotFound
    /// The chunk's bytes, position or ID don't authenticate.
    case chunkCorrupt
}

/// Reads chunks out of a pack. Needs the Repository key (the private key) of the Key epoch it was written in.
public struct PackReader {
    /// The Key epoch a pack was sealed in, from its header, so a reader can pick that epoch's key (spec §2.6).
    public static func keyEpoch(of bytes: Data) -> UInt32? {
        guard bytes.count >= 12, bytes.prefix(4) == PackFormat.magic else { return nil }
        return bytes.uint32(at: 8)
    }

    private let bytes: Data
    private let packKey: SymmetricKey
    private let idKey: IDKey
    private let locations: [ChunkID: (position: UInt32, range: Range<Int>)]

    public init(_ bytes: Data, repositoryID: RepositoryID, repositoryKey: Curve25519.KeyAgreement.PrivateKey, idKey: IDKey) throws {
        // Offsets in a pack count from its start, which in a slice isn't index 0. Not copied: packs are 32 to 64 MB.
        let base = bytes.startIndex
        guard bytes.count >= PackFormat.headerSize + 4, bytes.prefix(4) == PackFormat.magic else { throw PackError.notAPack }
        let major = bytes.uint16(at: 4), minor = bytes.uint16(at: 6)
        guard major == PackFormat.major else { throw PackError.unsupportedVersion(major: major, minor: minor) }
        let keyEpoch = bytes.uint32(at: 8)

        do {
            var recipient = try HPKE.Recipient(
                privateKey: repositoryKey, ciphersuite: PackFormat.ciphersuite,
                info: PackFormat.sealingInfo(repositoryID: repositoryID, keyEpoch: keyEpoch),
                encapsulatedKey: bytes[base + 12..<base + 44]
            )
            packKey = SymmetricKey(data: try recipient.open(bytes[base + 44..<base + PackFormat.headerSize], authenticating: bytes.prefix(12)))
        } catch {
            throw PackError.cannotOpen
        }

        let contentsLength = Int(bytes.uint32(at: bytes.count - 4))
        let contentsStart = bytes.count - 4 - contentsLength
        guard contentsLength >= 16, contentsStart >= PackFormat.headerSize else { throw PackError.notAPack }
        let (key, nonce) = PackFormat.contentsKey(packKey)
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: bytes[base + contentsStart..<bytes.endIndex - 20],
                tag: bytes[bytes.endIndex - 20..<bytes.endIndex - 4]
            )
            plaintext = Data(try AES.GCM.open(box, using: key, authenticating: bytes.prefix(12)))
        } catch {
            throw PackError.notAPack
        }

        // Authenticated, but by a pack key any writer could have chosen (ADR 0007): whole entries, or it isn't a pack.
        guard plaintext.count >= 4, plaintext.count == 4 + Int(plaintext.uint32(at: 0)) * 44 else { throw PackError.notAPack }
        var locations: [ChunkID: (UInt32, Range<Int>)] = [:]
        for position in 0..<Int(plaintext.uint32(at: 0)) {
            let entry = 4 + position * 44
            let id = ChunkID(bytes: plaintext[entry..<entry + 32])
            let offset = base + Int(plaintext.uint64(at: entry + 32))
            locations[id] = locations[id] ?? (UInt32(position), offset..<offset + Int(plaintext.uint32(at: entry + 40)))
        }
        self.bytes = bytes
        self.idKey = idKey
        self.locations = locations
    }

    /// Every chunk the pack's contents list, in no particular order: what a reader checks to verify the pack whole.
    public var chunkIDs: [ChunkID] { Array(locations.keys) }

    /// Decrypts the chunk with `id` and checks that its plaintext has that ID (spec §2.4).
    public func chunk(_ id: ChunkID) throws -> Data {
        guard let (position, range) = locations[id] else { throw PackError.chunkNotFound }
        guard range.count >= 16, range.lowerBound >= bytes.startIndex, range.upperBound <= bytes.endIndex else { throw PackError.chunkCorrupt }
        let (key, nonce) = PackFormat.chunkKey(packKey, position: position)
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: bytes[range.dropLast(16)], tag: bytes[range.suffix(16)])
            let encoded = try AES.GCM.open(box, using: key, authenticating: id.bytes)
            guard let chunk = ChunkEncoding.decode(encoded), ChunkID(of: chunk, idKey: idKey) == id else { throw PackError.chunkCorrupt }
            return chunk
        } catch {
            throw PackError.chunkCorrupt
        }
    }
}

/// A pack read in parts, as a reader that can't fetch whole packs does (ADR 0060): its header and its contents once,
/// then each chunk's own bytes alone, by range.
public struct PackDirectory: Sendable {
    /// How many bytes from a pack's start its header takes.
    public static let headerSize = PackFormat.headerSize

    /// How many bytes from a pack's end hold its contents and trailer, from its last 4 bytes.
    public static func tailLength(trailer: Data) throws -> Int {
        guard trailer.count >= 4 else { throw PackError.notAPack }
        let length = Int(trailer.uint32(at: trailer.count - 4))
        guard length >= 16 else { throw PackError.notAPack }
        return length + 4
    }

    private let packKey: SymmetricKey
    private let idKey: IDKey
    private let locations: [ChunkID: (position: UInt32, range: Range<Int>)]

    /// `header`: the pack's first `headerSize` bytes. `tail`: at least its last `tailLength` bytes.
    public init(header: Data, tail: Data, repositoryID: RepositoryID, repositoryKey: Curve25519.KeyAgreement.PrivateKey, idKey: IDKey) throws {
        let header = Data(header), tail = Data(tail)
        guard header.count >= PackFormat.headerSize, header.prefix(4) == PackFormat.magic else { throw PackError.notAPack }
        let major = header.uint16(at: 4), minor = header.uint16(at: 6)
        guard major == PackFormat.major else { throw PackError.unsupportedVersion(major: major, minor: minor) }
        let keyEpoch = header.uint32(at: 8)
        do {
            var recipient = try HPKE.Recipient(
                privateKey: repositoryKey, ciphersuite: PackFormat.ciphersuite,
                info: PackFormat.sealingInfo(repositoryID: repositoryID, keyEpoch: keyEpoch), encapsulatedKey: header[12..<44]
            )
            packKey = SymmetricKey(data: try recipient.open(header[44..<PackFormat.headerSize], authenticating: header.prefix(12)))
        } catch {
            throw PackError.cannotOpen
        }
        let length = try Self.tailLength(trailer: tail) - 4
        guard tail.count >= length + 4 else { throw PackError.notAPack }
        let (key, nonce) = PackFormat.contentsKey(packKey)
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: tail[tail.count - 4 - length..<tail.count - 20], tag: tail[tail.count - 20..<tail.count - 4])
            plaintext = Data(try AES.GCM.open(box, using: key, authenticating: header.prefix(12)))
        } catch {
            throw PackError.notAPack
        }
        // Authenticated, but by a pack key any writer could have chosen (ADR 0007): whole entries, or it isn't a pack.
        guard plaintext.count >= 4, plaintext.count == 4 + Int(plaintext.uint32(at: 0)) * 44 else { throw PackError.notAPack }
        var locations: [ChunkID: (UInt32, Range<Int>)] = [:]
        for position in 0..<Int(plaintext.uint32(at: 0)) {
            let entry = 4 + position * 44
            let id = ChunkID(bytes: plaintext[entry..<entry + 32])
            let offset = Int(plaintext.uint64(at: entry + 32))
            locations[id] = locations[id] ?? (UInt32(position), offset..<offset + Int(plaintext.uint32(at: entry + 40)))
        }
        self.idKey = idKey
        self.locations = locations
    }

    /// Where the chunk's sealed bytes are in the pack, as its own contents say.
    public func range(of id: ChunkID) -> Range<Int>? { locations[id]?.range }

    /// Every chunk the pack's contents list, in no particular order: what a writer rebuilding the index from packs reads.
    public var chunkIDs: [ChunkID] { Array(locations.keys) }

    /// Decrypts the chunk from its sealed bytes alone, and checks its plaintext has that ID (spec §2.4).
    public func chunk(_ id: ChunkID, sealed: Data) throws -> Data {
        guard let (position, range) = locations[id] else { throw PackError.chunkNotFound }
        let sealed = Data(sealed)
        guard sealed.count == range.count, sealed.count >= 16 else { throw PackError.chunkCorrupt }
        let (key, nonce) = PackFormat.chunkKey(packKey, position: position)
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
            let encoded = try AES.GCM.open(box, using: key, authenticating: id.bytes)
            guard let chunk = ChunkEncoding.decode(encoded), ChunkID(of: chunk, idKey: idKey) == id else { throw PackError.chunkCorrupt }
            return chunk
        } catch {
            throw PackError.chunkCorrupt
        }
    }
}

@_spi(FileCellarWriter) public enum PackFormat {
    public static let magic = Data("FCPK".utf8)
    public static let major: UInt16 = 1
    public static let minor: UInt16 = 0
    public static let headerSize = 12 + 32 + 48
    public static var ciphersuite: HPKE.Ciphersuite { HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256) }

    public static func headerPrefix(keyEpoch: UInt32) -> Data {
        magic + Data.bigEndian(major) + Data.bigEndian(minor) + Data.bigEndian(keyEpoch)
    }

    public static func sealingInfo(repositoryID: RepositoryID, keyEpoch: UInt32) -> Data {
        Data("filecellar pack v1".utf8) + repositoryID.bytes + Data.bigEndian(keyEpoch)
    }

    public static func chunkKey(_ packKey: SymmetricKey, position: UInt32) -> (SymmetricKey, AES.GCM.Nonce) {
        derive(packKey, info: Data("filecellar chunk v1".utf8) + Data.bigEndian(position))
    }

    public static func contentsKey(_ packKey: SymmetricKey) -> (SymmetricKey, AES.GCM.Nonce) {
        derive(packKey, info: Data("filecellar pack contents v1".utf8))
    }

    private static func derive(_ packKey: SymmetricKey, info: Data) -> (SymmetricKey, AES.GCM.Nonce) {
        let output = HKDF<SHA256>.deriveKey(inputKeyMaterial: packKey, info: info, outputByteCount: 44)
            .withUnsafeBytes { Data($0) }
        return (SymmetricKey(data: output.prefix(32)), try! AES.GCM.Nonce(data: output.suffix(12)))
    }
}

@_spi(FileCellarWriter)
extension Data {
    public static func bigEndian<T: FixedWidthInteger>(_ value: T) -> Data {
        Swift.withUnsafeBytes(of: value.bigEndian) { Data($0) }
    }

    public func uint16(at offset: Int) -> UInt16 { integer(at: offset) }
    public func uint32(at offset: Int) -> UInt32 { integer(at: offset) }
    public func uint64(at offset: Int) -> UInt64 { integer(at: offset) }

    private func integer<T: FixedWidthInteger>(at offset: Int) -> T {
        let start = startIndex + offset
        return self[start..<start + MemoryLayout<T>.size].reduce(0) { $0 << 8 | T($1) }
    }
}
