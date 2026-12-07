import FileCellarFormat
import Foundation

/// What checking a Repository found.
public struct VerifyReport: Sendable {
    /// What was checked and held: "3 Snapshots verified".
    public var checked: [String] = []
    /// Each thing that doesn't verify. Empty when everything did.
    public var problems: [String] = []
    /// What isn't the kit's to read, which isn't damage.
    public var notes: [String] = []
}

extension OpenedRepository {
    /// Checks every signature and object (spec §2.4, §2.7, §3.3): the Key epoch records and the Writer registry, which
    /// opening already verified; every Snapshot manifest, or the one named; every pack, each of its chunks verified
    /// against its ID; and every chunk and tree piece each Snapshot checked needs, found through the index. With a path,
    /// in the Snapshot named: only the trees down to it and what it names, all of it, as a restore of that path reads, and
    /// no pack whole. That's what a Repository a Legal hold on a path kept holds (#550).
    public func verify(snapshot selector: String? = nil, path: String? = nil) throws -> VerifyReport {
        var report = VerifyReport()
        report.notes = notes
        report.problems = problems
        report.checked.append("Key epochs \(ring.first?.keyEpoch ?? 0) to \(entry.key.keyEpoch): their records' signatures verify")
        report.checked.append("Writer registry version \(registry.version): signed with the Repository signing key, its chain verified")

        var manifests: [SnapshotManifest] = []
        if let selector {
            manifests = [try snapshot(selector)]
        } else {
            for listing in try snapshots() {
                switch listing.status {
                case .verified(let manifest, _): manifests.append(manifest)
                case .rejected(let reason): report.problems.append("Snapshot \(listing.path): \(reason)")
                case .outOfReach(let reason): report.notes.append("Snapshot \(listing.path) not read: \(reason)")
                }
            }
        }
        report.checked.append("\(manifests.count) Snapshot\(manifests.count == 1 ? "" : "s"): signed by a registered writer, inside its validity")

        // One path in one Snapshot: the trees down to it, then it whole.
        if let path, let manifest = manifests.first {
            var verified = Set<ChunkID>()
            var items = 0
            switch try locate(path, in: manifest) {
            case .roots(let roots):
                for root in roots { try walk(root.tree, path: Self.text(root.path), verified: &verified, items: &items, problems: &report.problems) }
            case .root(let root):
                try walk(root.tree, path: Self.text(root.path), verified: &verified, items: &items, problems: &report.problems)
            case .item(let entry, let itemPath):
                items += 1
                try check(entry, path: itemPath, verified: &verified, problems: &report.problems)
                if case .directory(let child, _) = entry.kind {
                    try walk(child, path: itemPath, verified: &verified, items: &items, problems: &report.problems)
                }
            }
            report.checked.append("Snapshot \(manifest.snapshotID.hex) (\(Layout.display(manifest.time))), \(path): \(items) items, every chunk found and verified")
            return report
        }

        // Every pack whole, when checking the Repository rather than one Snapshot.
        if selector == nil {
            var packs = 0, chunks = 0
            for path in try store.list(Layout.packs) {
                guard let id = Layout.pack(path) else { continue }
                let reader: PackReader
                do {
                    reader = try pack(id)
                } catch let error as ReaderError {
                    if case .notUnderstood = error { throw error }
                    report.problems.append("\(path): \(error)")
                    continue
                } catch {
                    report.problems.append("\(path): its header or contents don't open: altered, or not this Repository's")
                    continue
                }
                packs += 1
                for chunk in reader.chunkIDs {
                    do {
                        _ = try reader.chunk(chunk)
                        chunks += 1
                    } catch {
                        report.problems.append("\(path): a chunk in it is altered")
                    }
                }
            }
            report.checked.append("\(packs) pack\(packs == 1 ? "" : "s"), \(chunks) chunks: each chunk's contents match its ID")
        }

        // Every Snapshot's trees and files, through the index, as a restore would find them. A chunk two Snapshots share
        // is checked once.
        var verified = Set<ChunkID>()
        for manifest in manifests {
            var items = 0
            for root in manifest.roots {
                try walk(root.tree, path: Self.text(root.path), verified: &verified, items: &items, problems: &report.problems)
            }
            report.checked.append("Snapshot \(manifest.snapshotID.hex) (\(Layout.display(manifest.time))): \(items) items, every chunk found and verified")
        }
        return report
    }

    private func walk(_ reference: TreeReference, path: String, verified: inout Set<ChunkID>, items: inout Int, problems: inout [String]) throws {
        let tree: Tree
        do {
            tree = try self.tree(reference)
        } catch let error as ReaderError {
            if case .notUnderstood = error { throw error }
            problems.append("\(path)/: \(error)")
            return
        }
        for entry in tree.entries {
            items += 1
            let itemPath = path + "/" + Self.text(entry.name)
            if case .directory(let child, _) = entry.kind { try walk(child, path: itemPath, verified: &verified, items: &items, problems: &problems) }
            try check(entry, path: itemPath, verified: &verified, problems: &problems)
        }
    }

    /// An item's own chunks: a file's content and its attributes stored as chunks.
    private func check(_ entry: Tree.Entry, path itemPath: String, verified: inout Set<ChunkID>, problems: inout [String]) throws {
        var needed: [ChunkID] = []
        if case .file(let content) = entry.kind { needed = content }
        for case .chunked(let chunks) in entry.attributes.values { needed += chunks }
        for id in needed where !verified.contains(id) {
            do {
                _ = try chunk(id)
                verified.insert(id)
            } catch let error as ReaderError {
                if case .notUnderstood = error { throw error }
                problems.append("\(itemPath): \(error)")
                break
            }
        }
    }
}
