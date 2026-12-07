import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

public enum SignatureError: Error, Equatable {
    /// Not a COSE_Sign1 object of the expected kind, or not ES256.
    case notSigned
    /// The signature doesn't verify with the key it should have been made with.
    case badSignature
}

/// Untagged COSE_Sign1 (RFC 9052) with ES256, as every signed object in the format uses (spec §2.7):
///
///   [protected: bstr .cbor {1: -7, 3: kind, 4: key ID}, unprotected: {}, payload: bstr, signature: bstr (r | s)]
///
/// The signature covers Sig_structure ["Signature1", protected, external AAD, payload], where the external
/// AAD is "filecellar " | kind | Repository ID, so a signature can't move between kinds or Repositories.
@_spi(FileCellarWriter) public enum COSE {
    public struct Signed {
        public let keyID: Data
        public let payload: Data
        fileprivate let toBeSigned: Data
        fileprivate let signature: Data

        public func verify(with publicKey: P256.Signing.PublicKey) throws {
            guard let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
                  publicKey.isValidSignature(signature, for: toBeSigned) else { throw SignatureError.badSignature }
        }
    }

    /// The key ID of a public key: SHA-256 of its SEC1 uncompressed encoding.
    public static func keyID(_ publicKey: P256.Signing.PublicKey) -> Data {
        Data(SHA256.hash(data: publicKey.x963Representation))
    }

    /// Reads a COSE_Sign1 object of `kind` without verifying it yet.
    public static func open(_ data: Data, kind: String, repositoryID: RepositoryID) throws -> Signed {
        do {
            guard case .array(let parts) = try CBOR.decode(data), parts.count == 4,
                  case .bytes(let protected) = parts[0], case .map(let unprotected) = parts[1], unprotected.isEmpty,
                  case .bytes(let payload) = parts[2], case .bytes(let signature) = parts[3] else { throw SignatureError.notSigned }
            let header = try Fields(CBOR.decode(protected))
            guard try Fields.integer(header.item(1)) == -7, try header.text(3) == kind else { throw SignatureError.notSigned }
            return Signed(
                keyID: try Fields.bytes(header.item(4), count: 32), payload: payload,
                toBeSigned: toBeSigned(protected: protected, kind: kind, repositoryID: repositoryID, payload: payload),
                signature: signature
            )
        } catch is CBORError {
            throw SignatureError.notSigned
        }
    }

    /// What the signature covers: the Sig_structure, encoded.
    public static func toBeSigned(protected: Data, kind: String, repositoryID: RepositoryID, payload: Data) -> Data {
        let externalAAD = Data("filecellar \(kind)".utf8) + repositoryID.bytes
        return CBOR.array([.text("Signature1"), .bytes(protected), .bytes(externalAAD), .bytes(payload)]).encoded()
    }
}
