import FileCellarFormat
import Foundation

/// What a path names in a Snapshot: its roots, a backed-up root, or an item inside one (spec §3.7, §3.8).
public enum Located: Sendable {
    /// The Snapshot's roots, when no path is given and it has several.
    case roots([SnapshotManifest.Root])
    /// A root: the folder that was backed up.
    case root(SnapshotManifest.Root)
    /// An item in a root, with its full path.
    case item(Tree.Entry, path: String)
}

extension OpenedRepository {
    /// Finds a path in a Snapshot. Paths are as they were backed up, from "/"; with one root, a path inside it may also
    /// be given relative to it. Names are matched as their bytes are, or as the same text in another Unicode form.
    public func locate(_ path: String?, in manifest: SnapshotManifest) throws -> Located {
        guard var path, !path.isEmpty, path != "/" || manifest.roots.contains(where: { $0.path == Data("/".utf8) }) else {
            return manifest.roots.count == 1 ? .root(manifest.roots[0]) : .roots(manifest.roots)
        }
        while path.count > 1, path.hasSuffix("/") { path.removeLast() }
        if !path.hasPrefix("/") {
            guard manifest.roots.count == 1 else {
                throw ReaderError.usage("This Snapshot backed up several folders: give the full path, from /")
            }
            path = Self.text(manifest.roots[0].path) + (path == "." ? "" : "/" + path)
        }
        // The root that holds it: the longest whose path it starts with.
        let holding = manifest.roots.filter { root in
            let rootPath = Self.text(root.path)
            return path == rootPath || path.hasPrefix(rootPath == "/" ? "/" : rootPath + "/")
        }.max { $0.path.count < $1.path.count }
        guard let root = holding else { throw ReaderError.usage("\(path) isn't in this Snapshot") }
        let rest = String(path.dropFirst(Self.text(root.path).count)).split(separator: "/").map(String.init)
        guard !rest.isEmpty else { return .root(root) }
        var tree = try self.tree(root.tree)
        var found: Tree.Entry?
        for (position, name) in rest.enumerated() {
            guard let entry = Self.entry(named: name, in: tree) else { throw ReaderError.usage("\(path) isn't in this Snapshot") }
            found = entry
            if position < rest.count - 1 {
                guard case .directory(let reference, _) = entry.kind else { throw ReaderError.usage("\(path) isn't in this Snapshot") }
                tree = try self.tree(reference)
            }
        }
        return .item(found!, path: path)
    }

    static func entry(named name: String, in tree: Tree) -> Tree.Entry? {
        let bytes = Data(name.utf8)
        return tree.entries.first { $0.name == bytes } ?? tree.entries.first { text($0.name) == name }
    }

    /// A name or path's bytes as text, for showing and matching. Bytes that aren't UTF-8 show as replacement characters.
    public static func text(_ bytes: Data) -> String {
        String(decoding: bytes, as: UTF8.self)
    }

    /// The lines `ls` prints for what a path names: a folder's items, or the item itself.
    public func listing(_ located: Located) throws -> [String] {
        switch located {
        case .roots(let roots):
            return roots.map { Self.line(forRoot: $0) }
        case .root(let root):
            return try self.tree(root.tree).entries.sorted { $0.name.lexicographicallyPrecedes($1.name) }.map(Self.line)
        case .item(let entry, _):
            if case .directory(let reference, _) = entry.kind {
                return try self.tree(reference).entries.sorted { $0.name.lexicographicallyPrecedes($1.name) }.map(Self.line)
            }
            return [Self.line(entry)]
        }
    }

    static func line(forRoot root: SnapshotManifest.Root) -> String {
        "folder  \(root.totals.files) files, \(root.totals.directories) folders, \(root.totals.bytes) bytes  \(text(root.path))/"
    }

    /// One item as `ls -l` would show it: its kind and permissions, size, time modified and name.
    static func line(_ entry: Tree.Entry) -> String {
        let name = text(entry.name)
        let (kind, size, shown): (Character, String, String) = switch entry.kind {
        case .file: ("-", String(entry.size), name)
        case .directory(_, let totals): ("d", String(totals.bytes), name + "/")
        case .symlink(let target): ("l", String(entry.size), "\(name) -> \(text(target))")
        case .cloudOnly(let provider, let folder): (folder ? "d" : "-", String(entry.size), "\(name)  (cloud only\(provider.map { ", \($0)" } ?? ""): not in the backup)")
        }
        return "\(kind)\(permissions(entry.mode))  \(size.leftPadded(to: 12))  \(Layout.display(entry.modified))  \(shown)"
    }

    static func permissions(_ mode: UInt16) -> String {
        let letters: [Character] = ["r", "w", "x"]
        return String((0..<9).map { bit in mode & (1 << (8 - bit)) != 0 ? letters[bit % 3] : "-" })
    }
}

extension String {
    func leftPadded(to width: Int) -> String {
        count >= width ? self : String(repeating: " ", count: width - count) + self
    }
}
