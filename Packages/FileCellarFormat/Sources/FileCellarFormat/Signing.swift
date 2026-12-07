import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

/// Signs the configuration, Key wrappings, the Writer registry and Key epoch records (spec §2.1). Derived
/// from the epoch's X25519 private key, which can't sign, so only a full key holder can produce it and
/// nothing extra is wrapped or recovered (ADR 0008).
public struct RepositorySigningKey: Sendable {
    @_spi(FileCellarWriter) public let key: P256.Signing.PrivateKey

    public var publicKey: P256.Signing.PublicKey { key.publicKey }

    public init(epochPrivateKey: Curve25519.KeyAgreement.PrivateKey, repositoryID: RepositoryID, keyEpoch: UInt32) {
        // The first output of HKDF-SHA256(private key, salt: Repository ID,
        // info: "filecellar repository signing v1" | Key epoch u32 | counter u8) that is a valid P-256
        // scalar. An output of zero or above the group order is about a 2^-32 chance.
        let inputKey = SymmetricKey(data: epochPrivateKey.rawRepresentation)
        for counter in UInt8.min...UInt8.max {
            var info = Data("filecellar repository signing v1".utf8)
            info += Data.bigEndian(keyEpoch)
            info.append(counter)
            let scalar = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: inputKey, salt: repositoryID.bytes,
                info: info,
                outputByteCount: 32
            ).withUnsafeBytes { Data($0) }
            if let key = try? P256.Signing.PrivateKey(rawRepresentation: scalar) {
                self.key = key
                return
            }
        }
        fatalError("256 consecutive HKDF outputs were invalid P-256 scalars")
    }
}
