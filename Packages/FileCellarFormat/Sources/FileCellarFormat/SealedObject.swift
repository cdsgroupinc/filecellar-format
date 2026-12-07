import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

// Sealed object layout, format 1.0 (spec §2.7). Integers are big-endian.
//
//   header      "FCSO" | major u16 | minor u16 | Key epoch u32          12 bytes, the AAD
//               HPKE encapsulated key                                    32 bytes
//   sealed      HPKE ciphertext | tag of the signed COSE_Sign1 bytes
//
// HPKE base mode (X25519, HKDF-SHA256, AES-256-GCM) to the epoch's public key, with `info`
// "filecellar object v1" | Repository ID | Key epoch u32 | kind.

public enum SealError: Error, Equatable {
    case notSealed
    case unsupportedVersion(major: UInt16, minor: UInt16)
    /// Not sealed to this key, for this Repository, as this kind, or altered since.
    case cannotOpen
}

/// The kinds of signed object that are sealed before they're stored.
public enum ObjectKind: String, Sendable {
    case manifest
    case writerRegistry = "writer-registry"
    case keyEpoch = "key-epoch"
}

/// Signed objects sealed to the Repository's public key, so they're signed over their plaintext and
/// readable only with the Repository key, yet a Write-only writer can still write them. Opening them is here; sealing
/// is the writer's.
public enum SealedObject {
    @_spi(FileCellarWriter) public static let magic = Data("FCSO".utf8)
    @_spi(FileCellarWriter) public static let major: UInt16 = 1
    @_spi(FileCellarWriter) public static let minor: UInt16 = 0

    /// The Key epoch a sealed object was sealed in, so a reader can pick that epoch's key.
    public static func keyEpoch(of sealed: Data) throws -> UInt32 {
        try header(sealed).keyEpoch
    }

    public static func open(
        _ sealed: Data, kind: ObjectKind, repositoryID: RepositoryID, repositoryKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> Data {
        let sealed = Data(sealed)
        let keyEpoch = try header(sealed).keyEpoch
        do {
            var recipient = try HPKE.Recipient(
                privateKey: repositoryKey, ciphersuite: PackFormat.ciphersuite,
                info: info(kind: kind, repositoryID: repositoryID, keyEpoch: keyEpoch),
                encapsulatedKey: sealed[12..<44]
            )
            return try recipient.open(sealed[44...], authenticating: sealed.prefix(12))
        } catch {
            throw SealError.cannotOpen
        }
    }

    private static func header(_ sealed: Data) throws -> (major: UInt16, keyEpoch: UInt32) {
        guard sealed.count >= 44 + 16, sealed.prefix(4) == magic else { throw SealError.notSealed }
        let major = sealed.uint16(at: 4), minor = sealed.uint16(at: 6)
        guard major == Self.major else { throw SealError.unsupportedVersion(major: major, minor: minor) }
        return (major, sealed.uint32(at: 8))
    }

    @_spi(FileCellarWriter) public static func info(kind: ObjectKind, repositoryID: RepositoryID, keyEpoch: UInt32) -> Data {
        var info = Data("filecellar object v1".utf8)
        info += repositoryID.bytes
        info += Data.bigEndian(keyEpoch)
        info += Data(kind.rawValue.utf8)
        return info
    }
}
