import Foundation

/// Where a Repository's objects are: a folder, or a prefix in a bucket. Paths are relative to the Repository's own folder
/// or prefix (spec §3.9), with "/" between parts.
public protocol Store: Sendable {
    /// A description for messages: the folder's path or the bucket URL.
    var location: String { get }
    /// Every object under `folder`, at any depth, as paths relative to the Repository: "packs/ab/ab12….pack".
    func list(_ folder: String) throws -> [String]
    func get(_ path: String) throws -> Data
    /// The folders right inside this one, by name, to find the Repositories a folder or prefix holds.
    func subfolders() throws -> [String]
    /// The same place, one folder down.
    func descending(into name: String) -> Store
}

/// A Repository in a folder on this computer: a drive's copy, or an export to a drive.
public struct FolderStore: Store {
    public let root: URL

    public init(_ root: URL) {
        self.root = root.standardizedFileURL
    }

    public var location: String { root.path }

    public func list(_ folder: String) throws -> [String] {
        let base = root.appendingPathComponent(folder, isDirectory: true)
        var isFolder: ObjCBool = false
        guard FileManager.default.fileExists(atPath: base.path, isDirectory: &isFolder), isFolder.boolValue else { return [] }
        guard let paths = FileManager.default.subpaths(atPath: base.path) else { throw ReaderError.unreadable(base.path) }
        return paths.sorted().compactMap { path in
            // Hidden files are a writer's temporaries (a file is linked into place once whole), or the system's.
            guard !path.split(separator: "/").contains(where: { $0.hasPrefix(".") }) else { return nil }
            var isFolder: ObjCBool = false
            FileManager.default.fileExists(atPath: base.appendingPathComponent(path).path, isDirectory: &isFolder)
            return isFolder.boolValue ? nil : folder + "/" + path
        }
    }

    public func get(_ path: String) throws -> Data {
        let url = root.appendingPathComponent(path)
        guard FileManager.default.fileExists(atPath: url.path) else { throw ReaderError.missing(url.path) }
        do {
            return try Data(contentsOf: url, options: .mappedIfSafe)
        } catch {
            throw ReaderError.unreadable(url.path)
        }
    }

    public func subfolders() throws -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: root.path)) ?? []
        return names.filter { name in
            var isFolder: ObjCBool = false
            return !name.hasPrefix(".") && FileManager.default.fileExists(atPath: root.appendingPathComponent(name).path, isDirectory: &isFolder)
                && isFolder.boolValue
        }.sorted()
    }

    public func descending(into name: String) -> Store {
        FolderStore(root.appendingPathComponent(name, isDirectory: true))
    }
}

/// Opens what a command names as its source: a folder's path, or `s3://bucket/prefix` with credentials from the environment.
public func openStore(_ location: String, environment: [String: String] = ProcessInfo.processInfo.environment) throws -> Store {
    if location.hasPrefix("s3://") {
        return try S3Store(url: location, environment: environment)
    }
    var isFolder: ObjCBool = false
    guard FileManager.default.fileExists(atPath: location, isDirectory: &isFolder), isFolder.boolValue else {
        throw ReaderError.usage("\(location) isn't a folder. Give the folder that holds the backup, or an s3:// URL")
    }
    return FolderStore(URL(fileURLWithPath: location, isDirectory: true))
}
