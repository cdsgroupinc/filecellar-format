import FileCellarFormat
import Foundation

/// Finds where each Repository a kit opens is kept within a source: the folder or prefix itself, when it holds one
/// Repository; or a folder in it for each, named by its backup source's ID, as a bucket (spec §3.9), an export to a drive
/// and a drive's FileCellar folder have them.
public enum Locate {
    /// Each of the kit's Repositories found under `store`, with where it is. `device` narrows them to the one whose
    /// Device name, prefix or Repository ID it is.
    public static func repositories(in store: Store, for kit: Kit, device: String? = nil) throws -> [(entry: Kit.Entry, store: Store)] {
        var candidates: [(name: String?, store: Store)] = []
        if try Layout.isRepository(store) {
            candidates.append((nil, store))
        } else {
            for name in try store.subfolders() {
                let inner = store.descending(into: name)
                if try Layout.isRepository(inner) {
                    candidates.append((name, inner))
                } else if name == "FileCellar" {
                    // A drive's copies, in its FileCellar folder.
                    for innerName in try inner.subfolders() where try Layout.isRepository(inner.descending(into: innerName)) {
                        candidates.append((innerName, inner.descending(into: innerName)))
                    }
                }
            }
        }
        var entries = kit.entries
        if let device {
            entries = entries.filter { $0.device == device || $0.prefix == device.lowercased() || $0.repositoryID.bytes.hex == device.lowercased() }
            guard !entries.isEmpty else { throw ReaderError.usage("The kit opens no Device named \(device)") }
        }
        var found: [(Kit.Entry, Store)] = []
        for entry in entries {
            let named = candidates.first { $0.name != nil && $0.name == entry.prefix }
            if let named {
                found.append((entry, named.store))
            } else if let opens = candidates.first(where: { opensRegistry($0.store, with: entry) }) {
                found.append((entry, opens.store))
            }
        }
        return found
    }

    /// Whether a version of the Repository's Writer registry verifies with the kit's own Key epoch's signing key: it's
    /// the Repository the key is for.
    static func opensRegistry(_ store: Store, with entry: Kit.Entry) -> Bool {
        let key = entry.key
        let signingKey = RepositorySigningKey(epochPrivateKey: key.privateKey, repositoryID: key.repositoryID, keyEpoch: key.keyEpoch).publicKey
        guard let paths = try? store.list(Layout.registries) else { return false }
        return paths.contains { path in
            guard let stored = try? store.get(path),
                  let signed = try? OpenedRepository.unsealedIfSealed(stored, kind: .writerRegistry, ring: [key], repositoryID: key.repositoryID)
            else { return false }
            return (try? WriterRegistry(verifying: signed, repositoryID: key.repositoryID, signingKey: signingKey)) != nil
        }
    }
}
