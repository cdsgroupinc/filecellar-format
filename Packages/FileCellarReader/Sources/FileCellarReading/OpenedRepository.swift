import FileCellarFormat
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

/// One Snapshot as the reader lists it: verified, with what it holds and who signed it, or refused, and why.
public struct SnapshotListing: Sendable {
    public enum Status: Sendable {
        /// Signed by a key the Writer registry lists, inside its validity, and opened from its own name (spec §3.3).
        case verified(SnapshotManifest, writer: String)
        /// It doesn't verify: a reader MUST NOT use it (spec §3.3).
        case rejected(String)
        /// It isn't this kit's to read: written after the kit's Key epoch, or before an Owner change it wasn't given
        /// (spec §2.6). Not damage.
        case outOfReach(String)
    }

    /// Its object's path in the Repository.
    public var path: String
    /// Its time, as its name says until it's verified, then as it says itself.
    public var time: Timestamp
    public var id: Data
    public var status: Status

    public var manifest: SnapshotManifest? {
        if case .verified(let manifest, _) = status { manifest } else { nil }
    }
}

/// A Repository opened with a kit's keys: every Key epoch they reach, its Writer registry verified along its chain with
/// the Repository signing keys derived from them (spec §2.1, §2.6, §3.3), and its chunk index. Reads chunks and trees,
/// verifying each against its ID (spec §2.4).
public final class OpenedRepository: @unchecked Sendable {
    public let store: Store
    public let entry: Kit.Entry
    /// Every Key epoch's key it reaches, oldest first; the last is the kit's.
    public let ring: [RepositoryKey]
    public let registry: WriterRegistry
    /// What a person should know that isn't wrong: Key epochs it doesn't reach, and why.
    public private(set) var notes: [String] = []
    /// Objects that don't verify, found while opening: index segments that don't open.
    public private(set) var problems: [String] = []
    let index: ChunkIndex
    private let lock = NSLock()
    private var packs: [(id: PackID, reader: PackReader)] = []
    static let packsKept = 4

    public var repositoryID: RepositoryID { entry.key.repositoryID }
    var idKey: IDKey { entry.key.idKey }
    /// The first Key epoch it reads: 1, or after an Owner change whose history the kit doesn't hold.
    public var historyFrom: UInt32 { ring.first?.keyEpoch ?? entry.key.keyEpoch }

    public static func open(_ store: Store, with entry: Kit.Entry) throws -> OpenedRepository {
        try OpenedRepository(store: store, entry: entry)
    }

    private init(store: Store, entry: Kit.Entry) throws {
        self.store = store
        self.entry = entry
        let key = entry.key
        var notes: [String] = []
        var problems: [String] = []

        // There's no configuration object (spec §3.2, ADR 0005). One added later is a compatible addition, which a reader that
        // predates it ignores, as it does any object it doesn't know: each object carries its own version, checked as it's read.
        if !(try store.list(Layout.configuration)).isEmpty {
            notes.append("\(store.location) has a configuration object (config/), which this reader predates: it reads the Repository without it")
        }

        // Key epochs: the records from the kit's epoch back, opened in turn (spec §2.6).
        var records: [UInt32: Data] = [:]
        var newest = key.keyEpoch
        for path in try store.list(Layout.keys) {
            guard let epoch = Layout.keyEpoch(ofRecord: path) else { continue }
            newest = max(newest, epoch)
            if epoch <= key.keyEpoch { records[epoch] = try store.get(path) }
        }
        if newest > key.keyEpoch {
            notes.append("The Repository is in Key epoch \(newest); the kit's key is epoch \(key.keyEpoch), so it doesn't open what was backed up after that")
        }
        let ring: [RepositoryKey]
        do {
            ring = try KeyEpoch.reachableKeyRing(key, records: records, histories: entry.histories, released: entry.released)
        } catch KeyEpochError.missingRecord(let epoch) {
            throw ReaderError.cannotOpen("The record that starts Key epoch \(epoch) (keys/epoch-\(String(format: "%010u", epoch)).rec) isn't there")
        } catch KeyEpochError.notThisChain {
            throw ReaderError.doesNotVerify("a Key epoch record isn't the one this kit's keys expect, or its signatures don't verify")
        } catch SealError.unsupportedVersion(let major, let minor) {
            throw ReaderError.notUnderstood("a Key epoch record is sealed object format \(major).\(minor)")
        }
        if let first = ring.first, first.keyEpoch > 1 {
            notes.append("What was backed up before Key epoch \(first.keyEpoch) was held back by an Owner change (ADR 0029): it isn't this kit's to read")
        }
        self.ring = ring

        // The Writer registry, along its chain, each version verified with the epoch it was signed in (spec §3.3).
        let signingKeys = ring.map { RepositorySigningKey(epochPrivateKey: $0.privateKey, repositoryID: $0.repositoryID, keyEpoch: $0.keyEpoch).publicKey }
        var versions: [Data] = []
        for path in try store.list(Layout.registries) where Layout.registryVersion(path) != nil {
            let stored = try store.get(path)
            let signed = try Self.unsealedIfSealed(stored, kind: .writerRegistry, ring: ring, repositoryID: key.repositoryID)
            if signingKeys.contains(where: { (try? WriterRegistry(verifying: signed, repositoryID: key.repositoryID, signingKey: $0)) != nil }) {
                versions.append(signed)
            }
        }
        guard !versions.isEmpty else {
            throw ReaderError.cannotOpen("No Writer registry here that this kit's keys verify (writers/): is \(store.location) the folder of the Repository this kit is for?")
        }
        do {
            registry = try WriterRegistry(newestOf: versions, after: nil, repositoryID: key.repositoryID, signingKeys: signingKeys,
                                          fromFirstVerified: ring.first?.keyEpoch != 1)
        } catch {
            throw ReaderError.doesNotVerify("the Writer registry's versions don't chain, or the newest isn't signed with the current Key epoch's key")
        }

        // The chunk index: every segment of an epoch it reaches (spec §3.6). It isn't authoritative, so one that doesn't
        // open is a problem to report, not a reason to stop.
        var segments: [IndexSegment] = []
        for path in try store.list(Layout.index) where Layout.isSegment(path) {
            let sealed = try store.get(path)
            let epoch: UInt32
            do {
                epoch = try IndexSegment.keyEpoch(ofSealed: sealed)
            } catch IndexError.unsupportedVersion(let major, let minor) {
                throw ReaderError.notUnderstood("index segment \(path) is format \(major).\(minor)")
            } catch {
                problems.append("\(path): not an index segment")
                continue
            }
            guard let indexKey = ring.first(where: { $0.keyEpoch == epoch })?.indexKey else { continue }
            do {
                segments.append(try IndexSegment(opening: sealed, indexKey: indexKey, repositoryID: key.repositoryID))
            } catch {
                problems.append("\(path): doesn't open with its Key epoch's index key, so it was altered or isn't this Repository's")
            }
        }
        index = ChunkIndex(segments: segments)
        self.notes = notes
        self.problems = problems
    }

    /// A Writer registry version as the apps store it, signed only, or sealed as well, as the spec has it (spec §3.1).
    static func unsealedIfSealed(_ stored: Data, kind: ObjectKind, ring: [RepositoryKey], repositoryID: RepositoryID) throws -> Data {
        guard stored.prefix(4) == Data("FCSO".utf8) else { return stored }
        do {
            let epoch = try SealedObject.keyEpoch(of: stored)
            guard let key = ring.first(where: { $0.keyEpoch == epoch }) else { return stored }
            return try SealedObject.open(stored, kind: kind, repositoryID: repositoryID, repositoryKey: key.privateKey)
        } catch SealError.unsupportedVersion(let major, let minor) {
            throw ReaderError.notUnderstood("a sealed object is format \(major).\(minor)")
        } catch {
            return stored
        }
    }

    // MARK: Snapshots

    /// Every Snapshot here, oldest first, each verified or refused (spec §3.3, §3.8).
    public func snapshots() throws -> [SnapshotListing] {
        var listings: [SnapshotListing] = []
        var opened: [(index: Int, signed: Data, sealedEpoch: UInt32)] = []
        for path in try store.list(Layout.snapshots) {
            guard let (seconds, id) = Layout.snapshot(path) else { continue }
            var listing = SnapshotListing(path: path, time: Timestamp(seconds: seconds, nanoseconds: 0), id: id, status: .rejected(""))
            let sealed = try store.get(path)
            do {
                let epoch = try SealedObject.keyEpoch(of: sealed)
                if epoch > entry.key.keyEpoch {
                    listing.status = .outOfReach("written in Key epoch \(epoch), after this kit's")
                } else if epoch < historyFrom {
                    listing.status = .outOfReach("written before an Owner change this kit wasn't given the history of")
                } else if let key = ring.first(where: { $0.keyEpoch == epoch }) {
                    do {
                        let signed = try SealedObject.open(sealed, kind: .manifest, repositoryID: repositoryID, repositoryKey: key.privateKey)
                        opened.append((listings.count, signed, epoch))
                    } catch {
                        listing.status = .rejected("doesn't open with its Key epoch's key: altered, or not this Repository's")
                    }
                } else {
                    listing.status = .outOfReach("written in Key epoch \(epoch), which this kit doesn't reach")
                }
            } catch SealError.unsupportedVersion(let major, let minor) {
                throw ReaderError.notUnderstood("Snapshot \(path) is sealed object format \(major).\(minor)")
            } catch {
                listing.status = .rejected("not a sealed object")
            }
            listings.append(listing)
        }
        let results = SnapshotManifest.verifyAll(opened.map(\.signed), registry: registry, repositoryID: repositoryID)
        for (item, result) in zip(opened, results) {
            switch result {
            case .success(let manifest):
                if let problem = mismatch(manifest, listing: listings[item.index], sealedEpoch: item.sealedEpoch) {
                    listings[item.index].status = .rejected(problem)
                    continue
                }
                let signer = try? SnapshotManifest.signerKeyID(of: item.signed, repositoryID: repositoryID)
                let writer = registry.writers.first { WriterRegistry.keyID(of: $0.publicKey) == signer }
                listings[item.index].time = manifest.time
                listings[item.index].status = .verified(manifest, writer: writer?.description ?? "?")
            case .failure(let error):
                listings[item.index].status = .rejected(Self.reason(error))
            }
        }
        return listings.sorted { a, b in
            (a.time, a.manifest?.writerSnapshotNumber ?? 0, a.path) < (b.time, b.manifest?.writerSnapshotNumber ?? 0, b.path)
        }
    }

    /// What a verified manifest says that its object doesn't: another name, another epoch, another backup source.
    private func mismatch(_ manifest: SnapshotManifest, listing: SnapshotListing, sealedEpoch: UInt32) -> String? {
        if manifest.snapshotID != listing.id || manifest.time.seconds != listing.time.seconds {
            return "its name doesn't match the Snapshot it holds"
        }
        if manifest.keyEpoch != sealedEpoch { return "sealed in another Key epoch than it says" }
        if let prefix = entry.prefix, manifest.sourceID.hex != prefix { return "it's another backup source's" }
        return nil
    }

    static func reason(_ error: Error) -> String {
        switch error {
        case SignatureError.notSigned: "not signed"
        case SignatureError.badSignature: "its signature doesn't verify"
        case ManifestError.unregisteredWriter: "signed by a key the Writer registry doesn't list"
        case ManifestError.outsideValidity: "signed outside its writer key's validity"
        case ManifestError.beyondRevocation: "numbered past the last Snapshot its revoked writer key may have signed"
        case ManifestError.duplicateNumber: "another, different Snapshot has the same writer key and number: possible tampering"
        case ManifestError.unknownCriticalField(let field): "needs a newer reader: it uses critical field \(field)"
        case ManifestError.notAManifest: "not a Snapshot manifest this reader understands"
        default: "\(error)"
        }
    }

    /// The Snapshot a command names: "latest", its ID or the start of it, or its time as its name has it
    /// (yyyyMMddTHHmmssZ). Only a verified one.
    public func snapshot(_ selector: String) throws -> SnapshotManifest {
        let all = try snapshots()
        let matches: [SnapshotListing]
        if selector == "latest" {
            matches = all.last { $0.manifest != nil && $0.manifest?.partial == false }.map { [$0] } ?? []
        } else if let seconds = Layout.seconds(selector) {
            matches = all.filter { $0.time.seconds == seconds }
        } else {
            let wanted = selector.lowercased()
            guard wanted.count >= 4, wanted.allSatisfy(\.isHexDigit) else {
                throw ReaderError.usage("Name a Snapshot by its ID, at least its first 4 hex digits, its time as `snapshots` lists it, or \"latest\"")
            }
            matches = all.filter { $0.id.hex.hasPrefix(wanted) }
        }
        guard !matches.isEmpty else { throw ReaderError.usage("No Snapshot here is \(selector)") }
        guard matches.count == 1 else {
            throw ReaderError.usage("\(selector) could be any of \(matches.map { $0.id.hex }.joined(separator: ", ")): give more of its ID")
        }
        switch matches[0].status {
        case .verified(let manifest, _): return manifest
        case .rejected(let reason):
            if reason.hasPrefix("needs a newer reader") { throw ReaderError.notUnderstood("Snapshot \(matches[0].id.hex) \(reason)") }
            throw ReaderError.doesNotVerify("Snapshot \(matches[0].id.hex): \(reason). It's refused, not read")
        case .outOfReach(let reason): throw ReaderError.cannotOpen("Snapshot \(matches[0].id.hex) isn't this kit's to read: \(reason)")
        }
    }

    // MARK: Chunks and trees

    /// A chunk, from the first pack the index names that holds it and verifies (spec §2.4, §3.6).
    public func chunk(_ id: ChunkID) throws -> Data {
        let locations = index.locations(of: id)
        for location in locations {
            let reader: PackReader
            do {
                reader = try pack(location.pack)
            } catch let error as ReaderError {
                // A pack of a format it doesn't know is refused loudly; one that's gone or doesn't open, tried elsewhere.
                if case .notUnderstood = error { throw error }
                continue
            } catch {
                continue
            }
            if let chunk = try? reader.chunk(id) { return chunk }
        }
        throw ReaderError.doesNotVerify(locations.isEmpty ? "a chunk no index segment locates is missing" : "a chunk is altered or missing from the packs that should hold it")
    }

    /// A pack, opened with the key of the Key epoch it was sealed in. Refuses one of a format it doesn't know.
    func pack(_ id: PackID) throws -> PackReader {
        if let open = lock.withLock({ packs.first { $0.id == id }?.reader }) { return open }
        let data = try store.get(Layout.path(of: id))
        let epoch = PackReader.keyEpoch(of: data)
        guard let key = ring.first(where: { $0.keyEpoch == epoch }) ?? (epoch == nil ? ring.last : nil) else {
            throw ReaderError.cannotOpen("pack \(id.bytes.hex) is of a Key epoch this kit doesn't reach")
        }
        let reader: PackReader
        do {
            reader = try PackReader(data, repositoryID: repositoryID, repositoryKey: key.privateKey, idKey: idKey)
        } catch PackError.unsupportedVersion(let major, let minor) {
            throw ReaderError.notUnderstood("pack \(id.bytes.hex) is format \(major).\(minor)")
        }
        lock.withLock {
            packs.append((id, reader))
            if packs.count > Self.packsKept { packs.removeFirst() }
        }
        return reader
    }

    /// A tree, from its pieces, each verified against its ID (spec §3.7).
    public func tree(_ reference: TreeReference) throws -> Tree {
        do {
            return try Tree(reference: reference, idKey: idKey) { try chunk($0) }
        } catch TreeError.unknownCriticalField(let field) {
            throw ReaderError.notUnderstood("a folder's tree uses critical field \(field)")
        } catch TreeError.notATree {
            throw ReaderError.notUnderstood("a folder's tree has an item of a kind this reader doesn't know, or isn't a tree")
        } catch let error as TreeError {
            throw ReaderError.doesNotVerify("a folder's tree: \(error)")
        }
    }
}
