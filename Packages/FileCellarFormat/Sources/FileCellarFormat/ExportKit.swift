import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

public enum ExportKitError: Error, Equatable {
    /// Not an export kit, or a version this reader doesn't know.
    case notAKit
    /// Not 26 characters of the kit alphabet.
    case malformedSecret
    /// The secret doesn't open this kit, or the kit was changed.
    case wrongSecret
    /// Nothing released opens on this Mac, so there's no Repository to seal.
    case nothingToSeal
}

/// An export kit (spec §2.8, #600): an Export wrapping for every Repository of an Organization leaving FileCellar, sealed
/// under one secret its client admin keeps, so the open-source reader (ADR 0005) opens its bucket once FileCellar's keys
/// are gone. It's made on the client admin's Mac from what an Emergency recovery's release gives each Repository: the
/// newest Key epoch's key, and the key of the epoch before each new Owner's (ADR 0038), which together reach every epoch
/// through the records in the bucket. The secret is a recovery kit's: 128 random bits, shown once. Opening a kit is here;
/// making one is the writer's.
public struct ExportKit: Sendable, Equatable {
    @_spi(FileCellarWriter) public static let magic = Data("FCEK".utf8)
    @_spi(FileCellarWriter) public static let headerSize = 36

    /// One Repository's keys: its Device, by name; its prefix in the bucket; and its keys, the newest epoch's first.
    public struct RepositoryKeys: Sendable, Equatable {
        public var device: String
        public var sourceID: Data
        public var keys: [RepositoryKey]

        public init(device: String, sourceID: Data, keys: [RepositoryKey]) {
            (self.device, self.sourceID, self.keys) = (device, sourceID, keys)
        }

        public var newest: RepositoryKey { keys[0] }
        /// The keys of the epochs before each new Owner's, by epoch, which carry the newest's reach past each (ADR 0038).
        public var released: [UInt32: RepositoryKey] { Dictionary(keys.dropFirst().map { ($0.keyEpoch, $0) }) { first, _ in first } }
        /// Its prefix in the bucket, as a Device names it (spec §3.9).
        public var prefix: String { sourceID.map { String(format: "%02x", $0) }.joined() }
    }

    /// The Organization's ID at the control plane.
    public var organization: String
    /// Unix seconds.
    public var madeAt: UInt64
    public var repositories: [RepositoryKeys]

    public init(organization: String, madeAt: UInt64, repositories: [RepositoryKeys]) {
        (self.organization, self.madeAt, self.repositories) = (organization, madeAt, repositories)
    }

    @_spi(FileCellarWriter) public static func key(secret: Data, organization: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: organization, info: Data("filecellar export kit v1".utf8), outputByteCount: 32)
    }

    /// The Organization's ID as its 16 bytes.
    @_spi(FileCellarWriter) public static func bytes(ofOrganization id: String) -> Data? {
        guard let uuid = UUID(uuidString: id) else { return nil }
        return withUnsafeBytes(of: uuid.uuid) { Data($0) }
    }

    /// The Organization a kit is for, read from its header without the secret.
    public static func organization(of kit: Data) -> String? {
        let kit = Data(kit)
        guard kit.count > headerSize, kit.prefix(4) == magic, kit[4] == 0, kit[5] == 1 else { return nil }
        let bytes = Array(kit[8..<24])
        return UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
                           bytes[12], bytes[13], bytes[14], bytes[15])).uuidString.lowercased()
    }

    public static func open(_ kit: Data, secret: String) throws -> ExportKit {
        let kit = Data(kit)
        guard kit.count > headerSize + 16, kit.prefix(4) == magic, kit[4] == 0, kit[5] == 1 else { throw ExportKitError.notAKit }
        let secretBytes: Data
        do {
            secretBytes = try RecoveryKit.bytes(of: secret)
        } catch {
            throw ExportKitError.malformedSecret
        }
        let header = kit.prefix(headerSize)
        let payload: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: kit[24..<36]), ciphertext: kit.dropFirst(headerSize).dropLast(16), tag: kit.suffix(16))
            payload = try AES.GCM.open(box, using: key(secret: secretBytes, organization: Data(kit[8..<24])), authenticating: header)
        } catch {
            throw ExportKitError.wrongSecret
        }
        do {
            let fields = try Fields(CBOR.decode(payload))
            guard try fields.text(0) == "export-kit", try fields.unsigned(1) == 1 else { throw ExportKitError.notAKit }
            let organization = try fields.text(2)
            guard bytes(ofOrganization: organization) == Data(kit[8..<24]) else { throw ExportKitError.notAKit }
            let repositories = try fields.array(4).map { item in
                let entry = try Fields(item)
                let repositoryID = RepositoryID(bytes: try Fields.bytes(entry.item(0), count: 16))
                let keys = try entry.array(3).map { item in
                    let key = try Fields(item)
                    guard let epoch = UInt32(exactly: try key.unsigned(0)) else { throw ExportKitError.notAKit }
                    return RepositoryKey(repositoryID: repositoryID, keyEpoch: epoch,
                                         privateKey: try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Fields.bytes(key.item(1), count: 32)),
                                         idKey: IDKey(bytes: try Fields.bytes(key.item(2), count: 32)), indexKey: IndexKey(bytes: try Fields.bytes(key.item(3), count: 32)))
                }
                guard !keys.isEmpty else { throw ExportKitError.notAKit }
                return RepositoryKeys(device: try entry.text(1), sourceID: try Fields.bytes(entry.item(2), count: 16), keys: keys)
            }
            return ExportKit(organization: organization, madeAt: try fields.unsigned(3), repositories: repositories)
        } catch let error as ExportKitError {
            throw error
        } catch {
            throw ExportKitError.notAKit
        }
    }
}
