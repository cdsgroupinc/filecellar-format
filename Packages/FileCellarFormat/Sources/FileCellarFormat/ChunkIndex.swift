import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

/// The key every writer of a Key epoch holds to read and write the chunk index, so Write-only writers can
/// deduplicate without being able to read anything else (spec §2.1, ADR 0007).
public struct IndexKey: Sendable {
    @_spi(FileCellarWriter) public let key: SymmetricKey

    public init(bytes: Data) {
        key = SymmetricKey(data: bytes)
    }
}

public enum IndexError: Error, Equatable {
    case notASegment
    case unsupportedVersion(major: UInt16, minor: UInt16)
    /// Not sealed with this index key for this Repository, or altered since.
    case cannotOpen
}

/// A pack's object name: a random 128-bit ID, never derived from its contents (spec §3.4).
public struct PackID: Hashable, Sendable {
    public let bytes: Data

    public init(bytes: Data) {
        precondition(bytes.count == 16, "a pack ID is 128 bits")
        self.bytes = Data(bytes)
    }
}

/// Where a chunk's encrypted bytes sit: which pack, and the byte range within it.
public struct ChunkLocation: Hashable, Sendable {
    public let pack: PackID
    public let range: Range<Int>

    public init(pack: PackID, range: Range<Int>) {
        self.pack = pack
        self.range = range
    }
}

/// An index segment's name: its writer and that writer's sequence number, so two writers never collide.
public struct SegmentName: Hashable, Sendable {
    /// The writer's key ID.
    public let writer: Data
    public let sequence: UInt64

    public init(writer: Data, sequence: UInt64) {
        self.writer = Data(writer)
        self.sequence = sequence
    }
}

// Segment payload, object version 1, deterministic CBOR (spec §3.6, §3.10):
//
//   0  type tag, "index-segment"   1  object version, 1          2  writer's key ID     3  sequence
//   4  written                     5  records, bytes             6  Bloom filter, bytes
//   7  supersedes (optional): array of [writer's key ID, sequence]
//
// Sealed segment layout, format 1.0. Integers are big-endian.
//
//   header      "FCIX" | major u16 | minor u16 | Key epoch u32 | random seed (32)   44 bytes, the AAD
//   sealed      AES-256-GCM ciphertext | tag of the payload
//
// Key and nonce are the 44 bytes of HKDF-SHA256(index key, salt: seed, info: "filecellar index segment v1" |
// Repository ID), split as in spec §2.3.
//
// Segment records, 60 bytes each, sorted by chunk ID:
//   chunk ID (32) | pack ID (16) | offset u64 | length u32
// The Bloom filter has `bits.count * 8` bits and 7 probes; probe i sets bit (h1 + i * h2) mod m, where h1 and
// h2 are the chunk ID's first and second big-endian u64, h2 with its low bit set. Chunk IDs are HMAC outputs,
// so their bytes are already uniformly distributed.

/// Part of a Destination's chunk index: entries sorted by chunk ID, with a Bloom filter so that a lookup for
/// a chunk the segment doesn't hold almost never reads the entries (spec §3.6).
public struct IndexSegment: Sendable {
    public let name: SegmentName
    public let written: Timestamp
    /// The segments this one replaces, when it is a merge (spec §3.6).
    public let supersedes: [SegmentName]
    @_spi(FileCellarWriter) public let records: Data
    @_spi(FileCellarWriter) public let bloom: Data

    @_spi(FileCellarWriter) public static let recordSize = 60
    @_spi(FileCellarWriter) public static let probes = 7

    /// A segment from its parts as they're stored: records sorted by chunk ID, and its Bloom filter. A writer builds them.
    @_spi(FileCellarWriter) public init(name: SegmentName, written: Timestamp, supersedes: [SegmentName], records: Data, bloom: Data) {
        self.name = name
        self.written = written
        self.supersedes = supersedes
        self.records = records
        self.bloom = bloom
    }

    public var count: Int { records.count / Self.recordSize }

    @_spi(FileCellarWriter) public static let kind = "index-segment"
    @_spi(FileCellarWriter) public static let magic = Data("FCIX".utf8)
    @_spi(FileCellarWriter) public static let major: UInt16 = 1
    @_spi(FileCellarWriter) public static let minor: UInt16 = 0

    /// Reads a segment's local form, refusing one whose records aren't whole and strictly sorted.
    public init(decoding data: Data) throws {
        do {
            // The records and filter as slices of `data`, not copies: a merged segment is hundreds of megabytes (#754).
            let fields = try Fields(CBOR.decode(data, sharing: true))
            guard try fields.text(0) == Self.kind, try fields.unsigned(1) == 1 else { throw IndexError.notASegment }
            name = SegmentName(writer: Data(try fields.bytes(2)), sequence: try fields.unsigned(3))
            written = try Timestamp(fields.array(4))
            records = try fields.bytes(5)
            bloom = try fields.bytes(6)
            supersedes = try (fields.values[7].map(Fields.array) ?? []).map { item in
                let pair = try Fields.array(item)
                guard pair.count == 2 else { throw CBORError.malformed }
                return SegmentName(writer: Data(try Fields.bytes(pair[0])), sequence: try Fields.unsigned(pair[1]))
            }
        } catch is CBORError {
            throw IndexError.notASegment
        }
        guard records.count % Self.recordSize == 0, bloom.count >= 8 else { throw IndexError.notASegment }
        let sorted = records.withUnsafeBytes { all in
            (1..<max(1, count)).allSatisfy { index in
                memcmp(all.baseAddress! + (index - 1) * Self.recordSize, all.baseAddress! + index * Self.recordSize, 32) < 0
            }
        }
        guard sorted else { throw IndexError.notASegment }
    }

    /// The Key epoch a sealed segment was written in, so a reader can pick that epoch's index key.
    public static func keyEpoch(ofSealed sealed: Data) throws -> UInt32 {
        try header(sealed)
    }

    public init(opening sealed: Data, indexKey: IndexKey, repositoryID: RepositoryID) throws {
        _ = try Self.header(sealed)
        let start = sealed.startIndex
        let (key, nonce) = Self.sealingKey(indexKey, seed: sealed[start + 12..<start + 44], repositoryID: repositoryID)
        let payload: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: sealed[start + 44..<sealed.endIndex - 16], tag: sealed.suffix(16))
            payload = try AES.GCM.open(box, using: key, authenticating: sealed.prefix(44))
        } catch {
            throw IndexError.cannotOpen
        }
        try self.init(decoding: payload)
    }

    private static func header(_ sealed: Data) throws -> UInt32 {
        guard sealed.count >= 44 + 16, sealed.prefix(4) == magic else { throw IndexError.notASegment }
        let major = sealed.uint16(at: 4), minor = sealed.uint16(at: 6)
        guard major == Self.major else { throw IndexError.unsupportedVersion(major: major, minor: minor) }
        return sealed.uint32(at: 8)
    }

    @_spi(FileCellarWriter) public static func sealingKey(_ indexKey: IndexKey, seed: Data, repositoryID: RepositoryID) -> (SymmetricKey, AES.GCM.Nonce) {
        var info = Data("filecellar index segment v1".utf8)
        info += repositoryID.bytes
        let output = HKDF<SHA256>.deriveKey(inputKeyMaterial: indexKey.key, salt: seed, info: info, outputByteCount: 44)
            .withUnsafeBytes { Data($0) }
        return (SymmetricKey(data: output.prefix(32)), try! AES.GCM.Nonce(data: output.suffix(12)))
    }

    public func location(of id: ChunkID) -> ChunkLocation? {
        guard mayContain(id) else { return nil }
        return records.withUnsafeBytes { all -> ChunkLocation? in
            var low = 0, high = count
            while low < high {
                let middle = (low + high) / 2
                let record = UnsafeRawBufferPointer(start: all.baseAddress! + middle * Self.recordSize, count: Self.recordSize)
                let order = id.bytes.withUnsafeBytes { memcmp(record.baseAddress!, $0.baseAddress!, 32) }
                if order == 0 {
                    let offset = record[48..<56].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
                    let length = record[56..<60].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
                    return ChunkLocation(pack: PackID(bytes: Data(record[32..<48])), range: Int(offset)..<Int(offset) + Int(length))
                }
                if order < 0 { low = middle + 1 } else { high = middle }
            }
            return nil
        }
    }

    @_spi(FileCellarWriter) public func mayContain(_ id: ChunkID) -> Bool {
        let (h1, h2) = id.bytes.withUnsafeBytes { Self.hashes($0.baseAddress!) }
        let bitCount = UInt64(bloom.count * 8)
        return bloom.withUnsafeBytes { (bits: UnsafeRawBufferPointer) -> Bool in
            (0..<UInt64(Self.probes)).allSatisfy { probe in
                let bit = Int((h1 &+ probe &* h2) % bitCount)
                return bits[bit / 8] & (UInt8(1) << UInt8(bit % 8)) != 0
            }
        }
    }

    /// The Bloom filter's two hashes: the chunk ID's first and second big-endian u64, the second made odd.
    @_spi(FileCellarWriter) public static func hashes(_ id: UnsafeRawPointer) -> (UInt64, UInt64) {
        (UInt64(bigEndian: id.loadUnaligned(as: UInt64.self)), UInt64(bigEndian: (id + 8).loadUnaligned(as: UInt64.self)) | 1)
    }
}

/// A Destination's chunk index: its current segments, newest first. A segment that a newer one supersedes is
/// ignored, and where current segments disagree about a chunk, the newest wins (spec §3.6).
public struct ChunkIndex: Sendable {
    @_spi(FileCellarWriter) public let segments: [IndexSegment]

    public init(segments: [IndexSegment]) {
        let superseded = Set(segments.flatMap(\.supersedes))
        self.segments = segments.filter { !superseded.contains($0.name) }.sorted(by: Self.newerFirst)
    }

    /// The segments in use, newest first.
    public var current: [SegmentName] { segments.map(\.name) }

    /// Where the newest current segment says the chunk is.
    public func location(of id: ChunkID) -> ChunkLocation? {
        for segment in segments {
            if let location = segment.location(of: id) { return location }
        }
        return nil
    }

    /// Every current segment's location for the chunk, newest first, for a reader whose first choice fails
    /// verification or whose pack is gone.
    public func locations(of id: ChunkID) -> [ChunkLocation] {
        segments.compactMap { $0.location(of: id) }
    }

    /// Newer written time first; ties broken by writer, then by the higher sequence number.
    static func newerFirst(_ a: IndexSegment, _ b: IndexSegment) -> Bool {
        if a.written != b.written { return a.written > b.written }
        if a.name.writer != b.name.writer { return a.name.writer.lexicographicallyPrecedes(b.name.writer) }
        return a.name.sequence > b.name.sequence
    }
}
