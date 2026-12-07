import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

/// The Repository's ID key: names chunks, and seeds a writer's chunker. It is kept across Key epochs (ADR 0011).
public struct IDKey: Sendable {
    @_spi(FileCellarWriter) public let key: SymmetricKey

    public init(bytes: Data) {
        key = SymmetricKey(data: bytes)
    }
}

/// A chunk's name: HMAC-SHA256 of its plaintext under the ID key (spec §2).
public struct ChunkID: Hashable, Sendable {
    public let bytes: Data

    public init(of plaintext: Data, idKey: IDKey) {
        bytes = Data(HMAC<SHA256>.authenticationCode(for: plaintext, using: idKey.key))
    }

    @_spi(FileCellarWriter) public init(bytes: Data) {
        self.bytes = Data(bytes)
    }

    /// The first 8 bytes, which are already uniformly random. `Data` would hash all 32 a byte at a time,
    /// which was most of the time a restore spent opening a pack's table of contents.
    public func hash(into hasher: inout Hasher) {
        guard bytes.count >= 8 else { return hasher.combine(bytes) }
        hasher.combine(bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) })
    }
}
