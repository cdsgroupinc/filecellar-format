import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

/// The Repository key a Key wrapping protects: the private key, the ID key and the index key of one Key epoch
/// (spec §2.1). The current epoch's opens the whole history.
public struct RepositoryKey: Sendable, Equatable {
    public let repositoryID: RepositoryID
    public let keyEpoch: UInt32
    public let privateKey: Curve25519.KeyAgreement.PrivateKey
    public let idKey: IDKey
    public let indexKey: IndexKey

    public init(repositoryID: RepositoryID, keyEpoch: UInt32, privateKey: Curve25519.KeyAgreement.PrivateKey, idKey: IDKey, indexKey: IndexKey) {
        self.repositoryID = repositoryID
        self.keyEpoch = keyEpoch
        self.privateKey = privateKey
        self.idKey = idKey
        self.indexKey = indexKey
    }

    public static func == (a: RepositoryKey, b: RepositoryKey) -> Bool {
        a.repositoryID == b.repositoryID && a.keyEpoch == b.keyEpoch && a.privateKey.rawRepresentation == b.privateKey.rawRepresentation
            && a.idKey.bytes == b.idKey.bytes && a.indexKey.bytes == b.indexKey.bytes
    }
}

extension IDKey {
    /// For keeping it with the Device's other keys, as a Device that took another over keeps its (ADR 0040).
    public var bytes: Data { key.withUnsafeBytes { Data($0) } }
}

extension IndexKey {
    /// For keeping it with the Device's other keys, as a new Key epoch's is kept (spec §2.6).
    public var bytes: Data { key.withUnsafeBytes { Data($0) } }
}

public enum RecoveryKitError: Error, Equatable {
    /// Not a recovery kit, or a version this reader doesn't know.
    case notAKit
    /// Not 26 characters of the kit alphabet.
    case malformedSecret
    /// The secret doesn't open this kit, or the kit was changed.
    case wrongSecret
}

/// What a Recovery kit for a cloud copy in FileCellar-managed storage carries (spec §2.8, #992, ADR 0026 amended 14 Dec
/// 2026): an S3 endpoint, its region and bucket, the Device's prefix there, and a key that only lists and reads that
/// bucket, its Organization's own. With it the open-source reader fetches the backups with the kit alone.
public struct KitStorage: Equatable, Sendable {
    public var endpoint: String
    public var region: String
    public var bucket: String
    /// The Device's prefix in the bucket (spec §3.9), without the trailing slash.
    public var prefix: String
    public var keyID: String
    public var secret: String

    public init(endpoint: String, region: String, bucket: String, prefix: String, keyID: String, secret: String) {
        self.endpoint = endpoint
        self.region = region
        self.bucket = bucket
        self.prefix = prefix
        self.keyID = keyID
        self.secret = secret
    }
}

/// Everything a Recovery kit holds.
public struct OpenedRecoveryKit: Sendable {
    public var key: RepositoryKey
    public var histories: [UInt32: Curve25519.KeyAgreement.PrivateKey]
    /// Where its backups are and a key that reads them, for a kit made since #992 for managed storage; nil otherwise.
    public var storage: KitStorage?
}

/// A recovery kit (spec §2.8, ADR 0015): the Repository key sealed under a secret FileCellar generates and shows
/// once, which an admin keeps with the kit, so a lost Mac's backups can be opened on another. The secret is
/// 128 random bits, so a fast key derivation is enough, and any language can open a kit. Opening a kit is here; making
/// one is the writer's.
public enum RecoveryKit {
    @_spi(FileCellarWriter) public static let magic = Data("FCRK".utf8)
    @_spi(FileCellarWriter) public static let headerSize = 40
    /// Crockford's base32: no I, L, O or U, so a secret read aloud or retyped is hard to get wrong.
    @_spi(FileCellarWriter) public static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    /// The secret's 16 bytes, however it was typed: any case, dashes or spaces, and O, I or L for 0 and 1.
    @_spi(FileCellarWriter) public static func bytes(of secret: String) throws -> Data {
        var characters: [Character] = []
        for character in secret.uppercased() where character != "-" && !character.isWhitespace {
            switch character {
            case "O": characters.append("0")
            case "I", "L": characters.append("1")
            default: characters.append(character)
            }
        }
        guard characters.count == 26 else { throw RecoveryKitError.malformedSecret }
        var bytes = Data()
        var bits = 0, value = 0
        for character in characters {
            guard let digit = alphabet.firstIndex(of: character) else { throw RecoveryKitError.malformedSecret }
            value = ((value << 5) | digit) & 0xFFFF
            bits += 5
            if bits >= 8 {
                bytes.append(UInt8((value >> (bits - 8)) & 0xFF))
                bits -= 8
            }
        }
        // 26 characters hold 130 bits; the last 2 are padding, always 0.
        guard bits == 2, value & 3 == 0 else { throw RecoveryKitError.malformedSecret }
        return bytes
    }

    @_spi(FileCellarWriter) public static func key(secret: Data, repositoryID: RepositoryID, keyEpoch: UInt32) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secret), salt: repositoryID.bytes,
            info: Data("filecellar recovery kit v1".utf8) + Data.bigEndian(keyEpoch), outputByteCount: 32
        )
    }

    /// The Repository a kit opens, read from its header without the secret.
    public static func repositoryID(of kit: Data) -> RepositoryID? {
        guard kit.count > headerSize, kit.prefix(4) == magic else { return nil }
        return RepositoryID(bytes: Data(kit.dropFirst(12).prefix(16)))
    }

    public static func open(_ kit: Data, secret: String) throws -> RepositoryKey {
        try openWithHistories(kit, secret: secret).key
    }

    /// The Repository key, and the history keys the kit carries, by the epoch each opens back from: none for a kit made
    /// before its Owner was given the history, or before kits carried it.
    public static func openWithHistories(_ kit: Data, secret: String) throws -> (key: RepositoryKey, histories: [UInt32: Curve25519.KeyAgreement.PrivateKey]) {
        let opened = try openKit(kit, secret: secret)
        return (opened.key, opened.histories)
    }

    /// The Repository key, the history keys, and the storage key a kit made for managed storage carries (field 6, version
    /// 1.1). Any minor version opens: a minor version only adds fields, and fields this doesn't know are ignored.
    public static func openKit(_ kit: Data, secret: String) throws -> OpenedRecoveryKit {
        let kit = Data(kit)
        guard kit.count > headerSize + 16, kit.prefix(4) == magic, kit[4] == 0, kit[5] == 1 else { throw RecoveryKitError.notAKit }
        let secret = try bytes(of: secret)
        let header = kit.prefix(headerSize)
        let keyEpoch = kit[8..<12].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let repositoryID = RepositoryID(bytes: Data(kit[12..<28]))
        let payload: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: kit[28..<40]), ciphertext: kit.dropFirst(headerSize).dropLast(16), tag: kit.suffix(16))
            payload = try AES.GCM.open(box, using: key(secret: secret, repositoryID: repositoryID, keyEpoch: keyEpoch), authenticating: header)
        } catch {
            throw RecoveryKitError.wrongSecret
        }
        do {
            let fields = try Fields(CBOR.decode(payload))
            guard try fields.text(0) == "recovery-kit", try fields.unsigned(1) == 1 else { throw RecoveryKitError.notAKit }
            let key = RepositoryKey(
                repositoryID: repositoryID, keyEpoch: keyEpoch,
                privateKey: try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: fields.bytes(2)),
                idKey: IDKey(bytes: try Fields.bytes(fields.item(3), count: 32)), indexKey: IndexKey(bytes: try Fields.bytes(fields.item(4), count: 32))
            )
            var histories: [UInt32: Curve25519.KeyAgreement.PrivateKey] = [:]
            if fields.values[5] != nil {
                for item in try fields.array(5) {
                    let history = try Fields(item)
                    guard let epoch = UInt32(exactly: try history.unsigned(0)) else { throw RecoveryKitError.notAKit }
                    histories[epoch] = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Fields.bytes(history.item(1), count: 32))
                }
            }
            var storage: KitStorage?
            if fields.values[6] != nil {
                let given = try Fields(fields.item(6))
                storage = KitStorage(endpoint: try given.text(0), region: try given.text(1), bucket: try given.text(2), prefix: try given.text(3),
                                     keyID: try given.text(4), secret: try given.text(5))
            }
            return OpenedRecoveryKit(key: key, histories: histories, storage: storage)
        } catch let error as RecoveryKitError {
            throw error
        } catch {
            throw RecoveryKitError.notAKit
        }
    }
}
