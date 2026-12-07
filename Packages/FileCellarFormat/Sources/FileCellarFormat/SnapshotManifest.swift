import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

// Snapshot manifest payload, object version 1 (spec §3.8), signed as COSE_Sign1 of kind "manifest":
//
//   0  type tag, "manifest"        1  object version, 1         2  Snapshot ID, 16 bytes
//   3  time                        4  writer Snapshot number    5  Writer registry version
//   6  roots, array of: {0 path, bytes; 1 tree reference; 2 totals; 3 folders, optional}
//   7  backup source ID, bytes     8  Key epoch
//   9  partial (optional): 1, a long backup's checkpoint, holding only what it had finished (ADR 0014)
//   10 critical (optional): the manifest fields a reader must understand to read this Snapshot (spec §1.2)

public enum ManifestError: Error, Equatable {
    case notAManifest
    /// Signed by a key the Writer registry doesn't list.
    case unregisteredWriter
    /// Dated before the writer's key was valid, or after it was revoked.
    case outsideValidity
    /// Numbered past the last Snapshot a revoked key may have signed, whatever its date (spec §3.3).
    case beyondRevocation
    /// Another, different manifest carries the same writer key and writer Snapshot number: possible tampering.
    case duplicateNumber
    /// The manifest uses a field marked critical that this reader doesn't know (spec §1.2).
    case unknownCriticalField(UInt64)
}

/// The one signed object in a Snapshot: its roots, and one signature that authenticates the whole tree (spec §3.8).
public struct SnapshotManifest: Equatable, Sendable {
    public var snapshotID: Data
    public var time: Timestamp
    /// 1 for a writer key's first Snapshot, then one higher for each Snapshot that key signs.
    public var writerSnapshotNumber: UInt64
    public var registryVersion: UInt64
    public var roots: [Root]
    public var sourceID: Data
    public var keyEpoch: UInt32
    /// A checkpoint a long backup wrote as it went: it holds what that backup had finished, and the previous
    /// Snapshot's version, or nothing, for the rest (ADR 0014).
    public var partial: Bool

    public init(
        snapshotID: Data, time: Timestamp, writerSnapshotNumber: UInt64, registryVersion: UInt64,
        roots: [Root], sourceID: Data, keyEpoch: UInt32, partial: Bool = false
    ) {
        self.snapshotID = snapshotID
        self.time = time
        self.writerSnapshotNumber = writerSnapshotNumber
        self.registryVersion = registryVersion
        self.roots = roots
        self.sourceID = sourceID
        self.keyEpoch = keyEpoch
        self.partial = partial
    }

    /// A backed-up root, such as a home folder or a policy-added server path.
    public struct Root: Equatable, Sendable {
        public var path: Data
        public var tree: TreeReference
        public var totals: Tree.Totals
        /// The folders from / down to the root itself, links followed, as they were: who could reach the root then.
        /// Empty where the writer didn't record them.
        public var folders: [Folder]

        /// A folder on the way to a root: its permissions, as a tree entry records them.
        public struct Folder: Equatable, Sendable {
            public var mode: UInt16
            public var owner: Tree.Identity
            public var group: Tree.Identity
            /// As a tree entry's (§4.2), such as `macos.acl`; always inline.
            public var attributes: [String: Data]

            public init(mode: UInt16, owner: Tree.Identity, group: Tree.Identity, attributes: [String: Data] = [:]) {
                self.mode = mode
                self.owner = owner
                self.group = group
                self.attributes = attributes
            }
        }

        public init(path: Data, tree: TreeReference, totals: Tree.Totals, folders: [Folder] = []) {
            self.path = path
            self.tree = tree
            self.totals = totals
            self.folders = folders
        }
    }

    @_spi(FileCellarWriter) public static let kind = "manifest"
    /// The fields a manifest may list as critical that this reader understands.
    static let knownCriticalFields: Set<UInt64> = [9]

    /// Verifies a signed manifest against the Writer registry: a registered key, inside its validity window,
    /// and for a revoked key, no later than its last Snapshot number.
    public init(verifying signed: Data, registry: WriterRegistry, repositoryID: RepositoryID) throws {
        let object = try COSE.open(signed, kind: Self.kind, repositoryID: repositoryID)
        guard let writer = registry.writers.first(where: { COSE.keyID($0.publicKey) == object.keyID }) else {
            throw ManifestError.unregisteredWriter
        }
        try object.verify(with: writer.publicKey)
        do {
            try self.init(fields: Fields(CBOR.decode(object.payload)))
        } catch is CBORError {
            throw ManifestError.notAManifest
        }
        guard time >= writer.validFrom else { throw ManifestError.outsideValidity }
        if let revocation = writer.revocation {
            guard time < revocation.at else { throw ManifestError.outsideValidity }
            guard writerSnapshotNumber <= revocation.lastSnapshotNumber else { throw ManifestError.beyondRevocation }
        }
    }

    /// The key ID of the writer that signed a manifest, read from its protected header without verifying it.
    /// A writer uses it to find its own last Snapshot number; verify the manifest before trusting anything else.
    public static func signerKeyID(of signed: Data, repositoryID: RepositoryID) throws -> Data {
        try COSE.open(signed, kind: kind, repositoryID: repositoryID).keyID
    }

    /// Verifies every manifest on a Destination, in order. Two different manifests with the same writer key
    /// and number are both rejected as possible tampering; the same manifest listed twice is not (spec §3.3).
    public static func verifyAll(_ signed: [Data], registry: WriterRegistry, repositoryID: RepositoryID) -> [Result<SnapshotManifest, Error>] {
        var results = signed.map { bytes in Result { try SnapshotManifest(verifying: bytes, registry: registry, repositoryID: repositoryID) } }
        var seen: [Data: [(index: Int, payload: Data)]] = [:]
        for (index, result) in results.enumerated() {
            guard case .success(let manifest) = result,
                  let object = try? COSE.open(signed[index], kind: kind, repositoryID: repositoryID) else { continue }
            seen[object.keyID + Data.bigEndian(manifest.writerSnapshotNumber), default: []].append((index, object.payload))
        }
        // Compared by payload: a copy re-signed with the same content is the same Snapshot.
        for claims in seen.values where Set(claims.map(\.payload)).count > 1 {
            let indexes = claims.map(\.index)
            for index in indexes { results[index] = .failure(ManifestError.duplicateNumber) }
        }
        return results
    }

    private init(fields: Fields) throws {
        guard try fields.text(0) == Self.kind, try fields.unsigned(1) == 1,
              let keyEpoch = UInt32(exactly: try fields.unsigned(8)) else { throw CBORError.malformed }
        for key in try fields.values[10].map(Fields.array) ?? [] {
            let key = try Fields.unsigned(key)
            guard Self.knownCriticalFields.contains(key) else { throw ManifestError.unknownCriticalField(key) }
        }
        snapshotID = try Fields.bytes(fields.item(2), count: 16)
        time = try Timestamp(fields.array(3))
        writerSnapshotNumber = try fields.unsigned(4)
        registryVersion = try fields.unsigned(5)
        roots = try fields.array(6).map { item in
            let root = try Fields(item)
            let totals = try Fields(root.item(2))
            let folders = try root.values[3].map(Fields.array)?.map { item in
                let folder = try Fields(item)
                guard let mode = UInt16(exactly: try folder.unsigned(0)) else { throw CBORError.malformed }
                var attributes: [String: Data] = [:]
                if let item = folder.values[3] {
                    guard case .map(let pairs) = item else { throw CBORError.malformed }
                    for pair in pairs {
                        guard case .text(let name) = pair.key, case .bytes(let bytes) = pair.value else { throw CBORError.malformed }
                        attributes[name] = bytes
                    }
                }
                return Root.Folder(mode: mode, owner: try Tree.Identity(Fields(folder.item(1))), group: try Tree.Identity(Fields(folder.item(2))),
                                   attributes: attributes)
            }
            return Root(
                path: try root.bytes(0), tree: TreeReference(pieces: try [ChunkID](root.array(1))),
                totals: Tree.Totals(files: try totals.unsigned(0), directories: try totals.unsigned(1), bytes: try totals.unsigned(2)),
                folders: folders ?? []
            )
        }
        sourceID = try fields.bytes(7)
        self.keyEpoch = keyEpoch
        switch fields.values[9] {
        case nil: partial = false
        case .unsigned(1)?: partial = true
        default: throw CBORError.malformed
        }
    }
}
