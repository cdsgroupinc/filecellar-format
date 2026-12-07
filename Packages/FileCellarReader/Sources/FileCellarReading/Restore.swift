import FileCellarFormat
import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// What a restore did, and what it couldn't put back as it was.
public struct RestoreReport: Sendable {
    public var files = 0
    public var folders = 0
    public var links = 0
    public var bytes: UInt64 = 0
    /// "path: what", for each detail it couldn't restore here, and each item it couldn't restore at all.
    public var notRestored: [String] = []
}

extension OpenedRepository {
    /// Restores what a path names in a verified Snapshot into `folder`, under its own name. Every chunk and tree piece is
    /// verified against its ID as it's read (spec §2.4), so a restore that finishes restored exactly what was signed for;
    /// one that finds something altered or missing stops and says so. It never writes over anything.
    public func restore(_ located: Located, into folder: URL) throws -> RestoreReport {
        var restorer = Restorer(repository: self)
        switch located {
        case .roots(let roots):
            for root in roots { try restorer.restore(root: root, into: folder) }
        case .root(let root):
            try restorer.restore(root: root, into: folder)
        case .item(let entry, let path):
            try restorer.restore(entry, at: folder.appendingPathComponent(Self.text(entry.name)).path, relative: path)
        }
        return restorer.report
    }
}

/// Writes items as a Snapshot recorded them: contents, then attributes, owner (only as root), permissions and times, in
/// that order, so no step undoes another.
struct Restorer {
    let repository: OpenedRepository
    var report = RestoreReport()
    /// The first path each hard link group was restored to (spec §4.3).
    var linked: [UInt64: String] = [:]
    /// What a backup stores a sparse file's holes as: a maximum chunk of zeros, left a hole rather than written.
    let zeroChunk: ChunkID

    init(repository: OpenedRepository) {
        self.repository = repository
        zeroChunk = ChunkID(of: Data(count: maximumChunkSize), idKey: repository.idKey)
    }

    mutating func restore(root: SnapshotManifest.Root, into folder: URL) throws {
        let rootPath = OpenedRepository.text(root.path)
        let name = rootPath.split(separator: "/").last.map(String.init) ?? "root"
        let path = folder.appendingPathComponent(name).path
        try makeFolder(path)
        let tree = try repository.tree(root.tree)
        for entry in tree.entries {
            try restore(entry, at: path + "/" + OpenedRepository.text(entry.name), relative: rootPath + "/" + OpenedRepository.text(entry.name))
        }
        // The root's own permissions are its folders' last, where they were recorded (spec §3.8).
        if let own = root.folders.last { chmod(path, mode_t(own.mode)) }
    }

    mutating func restore(_ entry: Tree.Entry, at path: String, relative: String) throws {
        switch entry.kind {
        case .file(let content):
            if let group = entry.hardlinkGroup, let first = linked[group] {
                guard link(first, path) == 0 else { throw failed(relative) }
                report.links += 1
                return
            }
            try write(content, size: entry.size, to: path, relative: relative)
            if let group = entry.hardlinkGroup { linked[group] = path }
            report.files += 1
            report.bytes += entry.size
            try details(entry, at: path, relative: relative)
        case .directory(let reference, _):
            try makeFolder(path)
            let tree = try repository.tree(reference)
            for child in tree.entries {
                let name = OpenedRepository.text(child.name)
                guard !name.isEmpty, name != ".", name != "..", !name.contains("/") else {
                    report.notRestored.append("\(relative)/\(name): not a name a file can have")
                    continue
                }
                try restore(child, at: path + "/" + name, relative: relative + "/" + name)
            }
            report.folders += 1
            try details(entry, at: path, relative: relative)
        case .symlink(let target):
            guard symlink(OpenedRepository.text(target), path) == 0 else { throw failed(relative) }
            report.links += 1
            if geteuid() == 0 { lchown(path, entry.owner.id, entry.group.id) }
            var times = [timespec(entry.accessed ?? entry.modified), timespec(entry.modified)]
            utimensat(AT_FDCWD, path, &times, AT_SYMLINK_NOFOLLOW)
        case .cloudOnly:
            report.notRestored.append("\(relative): cloud only when it was backed up, so it isn't in the backup")
        }
    }

    private mutating func makeFolder(_ path: String) throws {
        guard mkdir(path, 0o700) == 0 else { throw failed(path) }
    }

    /// The file's contents, chunk by chunk, each verified as it's read. A hole is left a hole.
    private func write(_ content: [ChunkID], size: UInt64, to path: String, relative: String) throws {
        let file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw failed(relative) }
        defer { close(file) }
        var written: UInt64 = 0
        var hole = false
        for id in content {
            if id == zeroChunk {
                guard lseek(file, off_t(maximumChunkSize), SEEK_CUR) >= 0 else { throw failed(relative) }
                written += UInt64(maximumChunkSize)
                hole = true
                continue
            }
            let chunk: Data
            do {
                chunk = try repository.chunk(id)
            } catch let error as ReaderError {
                if case .doesNotVerify(let why) = error { throw ReaderError.doesNotVerify("\(relative): \(why)") }
                throw error
            }
            try chunk.withUnsafeBytes { buffer in
                var offset = 0
                while offset < buffer.count {
                    #if canImport(Darwin)
                    let count = Darwin.write(file, buffer.baseAddress! + offset, buffer.count - offset)
                    #else
                    let count = Glibc.write(file, buffer.baseAddress! + offset, buffer.count - offset)
                    #endif
                    if count < 0, errno == EINTR { continue }
                    guard count > 0 else { throw failed(relative) }
                    offset += count
                }
            }
            written += UInt64(chunk.count)
            hole = false
        }
        if hole { guard ftruncate(file, off_t(written)) == 0 else { throw failed(relative) } }
        guard written == size else {
            throw ReaderError.doesNotVerify("\(relative): its chunks hold \(written) bytes, but the Snapshot says \(size)")
        }
    }

    /// Attributes, owner, permissions and times.
    private mutating func details(_ entry: Tree.Entry, at path: String, relative: String) throws {
        for (name, value) in entry.attributes.sorted(by: { $0.key < $1.key }) {
            guard let native = Self.nativeName(name) else {
                report.notRestored.append("\(relative): \(name)")
                continue
            }
            let bytes: Data
            switch value {
            case .inline(let inline): bytes = inline
            case .chunked(let chunks): bytes = try chunks.reduce(into: Data()) { $0 += try repository.chunk($1) }
            }
            if !Self.setAttribute(path, name: native, value: bytes) { report.notRestored.append("\(relative): \(name)") }
        }
        if geteuid() == 0 { chown(path, entry.owner.id, entry.group.id) }
        chmod(path, mode_t(entry.mode))
        // No access time recorded (spec §4.1): it's left as the restore left it.
        var times = [entry.accessed.map(timespec.init) ?? timespec(tv_sec: 0, tv_nsec: omitTime), timespec(entry.modified)]
        utimensat(AT_FDCWD, path, &times, 0)
    }

    /// The extended attribute an attribute of the format is written back as here, if any (spec §4.2). Never
    /// com.apple.macl or com.apple.decmpfs, which the system manages.
    static func nativeName(_ name: String) -> String? {
        let native: String
        switch name {
        case "macos.finderinfo": native = "com.apple.FinderInfo"
        case "macos.resourcefork": native = "com.apple.ResourceFork"
        default:
            guard name.hasPrefix("xattr.") else { return nil }
            native = String(name.dropFirst(6))
        }
        guard native != "com.apple.macl", native != "com.apple.decmpfs" else { return nil }
        #if canImport(Darwin)
        return native
        #else
        return native.hasPrefix("com.apple.") ? nil : native
        #endif
    }

    static func setAttribute(_ path: String, name: String, value: Data) -> Bool {
        value.withUnsafeBytes { buffer in
            #if canImport(Darwin)
            setxattr(path, name, buffer.baseAddress, buffer.count, 0, XATTR_NOFOLLOW) == 0
            #else
            Self.lsetxattr.map { $0(path, name, buffer.baseAddress, buffer.count, 0) == 0 } ?? false
            #endif
        }
    }

    #if !canImport(Darwin)
    /// glibc's `lsetxattr`, looked up by name: `<sys/xattr.h>` isn't part of Swift's Glibc module.
    typealias SetAttribute = @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafeRawPointer?, Int, Int32) -> Int32
    nonisolated(unsafe) static let lsetxattr = dlsym(nil, "lsetxattr").map { unsafeBitCast($0, to: SetAttribute.self) }
    #endif

    private func failed(_ relative: String) -> ReaderError {
        let reason = String(cString: strerror(errno))
        return errno == EEXIST ? .usage("\(relative) is already there: restore into an empty folder") : .storage("Couldn't write \(relative): \(reason)")
    }
}

/// The largest chunk (spec §2.5), which is also what a hole is stored as.
let maximumChunkSize = 8 * 1024 * 1024

#if canImport(Darwin)
let omitTime = Int(UTIME_OMIT)
#else
let omitTime = (1 << 30) - 2
#endif

extension timespec {
    init(_ time: Timestamp) {
        self.init(tv_sec: Int(time.seconds), tv_nsec: Int(time.nanoseconds))
    }
}
