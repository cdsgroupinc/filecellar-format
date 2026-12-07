import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

// Writer registry payload, object version 1 (spec §3.3), signed as COSE_Sign1 of kind "writer-registry":
//
//   0  type tag, "writer-registry"     1  object version, 1       2  registry version
//   3  SHA-256 of the previous version's signed bytes (absent in version 1)
//   4  writers, array of: {0 public key (SEC1 uncompressed), 1 description, 2 valid from,
//                          3 revoked at (optional), 4 last Snapshot number (with 3)}

public enum RegistryError: Error, Equatable {
    /// A version doesn't name the version before it, or a version in between is missing.
    case brokenChain
    /// Older than the newest version this writer has already seen, as when an old registry is put back.
    case olderThanSeen
}

/// The signing keys allowed to add Snapshots to a Repository (spec §3.3, ADR 0008).
public struct WriterRegistry: Equatable, Sendable {
    public var version: UInt64
    /// SHA-256 of the previous version's signed bytes, chaining the versions; nil for version 1.
    public var previous: Data?
    public var writers: [Writer]

    public init(version: UInt64, previous: Data?, writers: [Writer]) {
        self.version = version
        self.previous = previous
        self.writers = writers
    }

    public struct Writer: Equatable, Sendable {
        public var publicKey: P256.Signing.PublicKey
        public var description: String
        public var validFrom: Timestamp
        public var revocation: Revocation?

        public init(publicKey: P256.Signing.PublicKey, description: String, validFrom: Timestamp, revocation: Revocation? = nil) {
            self.publicKey = publicKey
            self.description = description
            self.validFrom = validFrom
            self.revocation = revocation
        }

        public static func == (lhs: Writer, rhs: Writer) -> Bool {
            lhs.publicKey.x963Representation == rhs.publicKey.x963Representation && lhs.description == rhs.description
                && lhs.validFrom == rhs.validFrom && lhs.revocation == rhs.revocation
        }
    }

    /// Revocation by time and by count: a revoked key's Snapshots are valid only if signed before `at`
    /// and numbered no higher than `lastSnapshotNumber`.
    public struct Revocation: Equatable, Sendable {
        public var at: Timestamp
        public var lastSnapshotNumber: UInt64

        public init(at: Timestamp, lastSnapshotNumber: UInt64) {
            self.at = at
            self.lastSnapshotNumber = lastSnapshotNumber
        }
    }

    /// A writer's key ID: the SHA-256 of its public key's SEC1 uncompressed encoding (spec §2.7).
    public static func keyID(of publicKey: P256.Signing.PublicKey) -> Data {
        COSE.keyID(publicKey)
    }

    @_spi(FileCellarWriter) public static let kind = "writer-registry"

    /// Verifies a signed registry against the Repository signing key of the current Key epoch.
    public init(verifying signed: Data, repositoryID: RepositoryID, signingKey: P256.Signing.PublicKey) throws {
        let object = try COSE.open(signed, kind: Self.kind, repositoryID: repositoryID)
        try object.verify(with: signingKey)
        do {
            try self.init(fields: Fields(CBOR.decode(object.payload)))
        } catch is CBORError {
            throw SignatureError.notSigned
        }
    }

    /// Follows the chain from the newest version this writer remembers to the newest of `versions`, verifying
    /// each link, and refuses anything older than what it remembers (spec §3.3). With nothing remembered,
    /// the chain must start at version 1.
    public init(newestOf versions: [Data], after remembered: Data?, repositoryID: RepositoryID, signingKey: P256.Signing.PublicKey) throws {
        try self.init(newestOf: versions, after: remembered, repositoryID: repositoryID, signingKeys: [signingKey])
    }

    /// As above, across Key epochs (spec §2.6): each version is signed with the Repository signing key of the epoch it
    /// was written in, one of `signingKeys`, oldest first, and the newest MUST be signed with the last, the current one.
    /// `fromFirstVerified` is for a reader whose keys don't reach epoch 1, as after an Owner change whose history it
    /// wasn't given (ADR 0029): with nothing remembered, the chain starts at the lowest version its keys verify, since
    /// the ones before were signed with keys it never had (#428).
    public init(newestOf versions: [Data], after remembered: Data?, repositoryID: RepositoryID, signingKeys: [P256.Signing.PublicKey],
                fromFirstVerified: Bool = false) throws {
        func opened(_ signed: Data) throws -> WriterRegistry {
            for key in signingKeys {
                if let registry = try? WriterRegistry(verifying: signed, repositoryID: repositoryID, signingKey: key) { return registry }
            }
            throw SignatureError.badSignature
        }
        let verified = try versions.map { (signed: $0, registry: try opened($0)) }
        var current = try remembered.map { (signed: $0, registry: try opened($0)) }
        if current == nil, fromFirstVerified { current = verified.min { $0.registry.version < $1.registry.version } }
        guard let newest = verified.map(\.registry.version).max() else { throw RegistryError.brokenChain }
        if let current, newest < current.registry.version { throw RegistryError.olderThanSeen }
        while current?.registry.version ?? 0 < newest {
            let next = (current?.registry.version ?? 0) + 1
            let expected = current.map { Data(SHA256.hash(data: $0.signed)) }
            guard let link = verified.first(where: { $0.registry.version == next && $0.registry.previous == expected }) else {
                throw RegistryError.brokenChain
            }
            current = link
        }
        // The newest is the current epoch's.
        guard let current, let key = signingKeys.last, (try? WriterRegistry(verifying: current.signed, repositoryID: repositoryID, signingKey: key)) != nil
        else { throw SignatureError.badSignature }
        self = current.registry
    }

    private init(fields: Fields) throws {
        guard try fields.text(0) == Self.kind, try fields.unsigned(1) == 1 else { throw CBORError.malformed }
        version = try fields.unsigned(2)
        previous = try fields.values[3].map { try Fields.bytes($0, count: 32) }
        writers = try fields.array(4).map { item in
            let writer = try Fields(item)
            guard let publicKey = try? P256.Signing.PublicKey(x963Representation: writer.bytes(0)) else { throw CBORError.malformed }
            let revocation = try writer.values[3].map {
                Revocation(at: try Timestamp(Fields.array($0)), lastSnapshotNumber: try writer.unsigned(4))
            }
            return Writer(publicKey: publicKey, description: try writer.text(1), validFrom: try Timestamp(writer.array(2)), revocation: revocation)
        }
    }
}
