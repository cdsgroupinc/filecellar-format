import FileCellarFormat
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The commands, as `filecellar-reader` runs them: arguments in, lines out, and an exit status.
///
///   0  done; verify found nothing wrong
///   1  something doesn't verify, or couldn't be read or written
///   2  the command was given something it can't use
///   3  refused: something the reader doesn't understand (spec §1.2)
public struct Commands {
    public var environment: [String: String]
    public var print: (String) -> Void
    /// Asks for the kit's secret when none was given; nil when there's no one to ask.
    public var askSecret: () -> String?
    /// Sends a request to a bucket a kit names and waits for its answer; a test answers instead.
    var transport: (@Sendable (URLRequest) throws -> (status: Int, body: Data))?

    public init(environment: [String: String] = ProcessInfo.processInfo.environment, print: @escaping (String) -> Void = { Swift.print($0) },
                askSecret: @escaping () -> String? = { nil }) {
        (self.environment, self.print, self.askSecret) = (environment, print, askSecret)
    }

    public static let usage = """
    filecellar-reader: list, verify and restore a FileCellar backup without FileCellar.

      filecellar-reader open <kit> [--secret <secret>]
          Checks a kit and lists the Repositories, by Device, it opens.
      filecellar-reader snapshots <source> --kit <kit> [--secret <secret>] [--device <name>]
          Lists the Snapshots: when, which writer signed them, and whether they verify.
      filecellar-reader ls <source> <snapshot> [<path>] --kit <kit> [--secret <secret>] [--device <name>]
          Lists a folder in a Snapshot.
      filecellar-reader restore <source> <snapshot> <path> --to <folder> --kit <kit> [--secret <secret>] [--device <name>]
          Restores a file or folder into <folder>, verifying everything it reads.
      filecellar-reader verify <source> [<snapshot> [<path>]] --kit <kit> [--secret <secret>] [--device <name>]
          Checks every signature and object, or one Snapshot's, or what one path in it needs, as a Legal hold on a path keeps.

    <kit> is an export kit (an Organization's, which opens all its Devices' backups) or a recovery kit (one Device's).
    Its secret is asked for when not given; FILECELLAR_KIT_SECRET also gives it.
    <source> is the folder that holds the backup (a drive's FileCellar folder, an export to a drive, or one Device's folder
    in either), or s3://bucket/prefix, with AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION and, for a provider other
    than AWS, AWS_ENDPOINT_URL in the environment. A recovery kit made for FileCellar-managed storage carries its cloud
    copy's place and a key that only reads it: give kit: as the source, or that bucket's s3:// URL with no AWS key set.
    <snapshot> is "latest", a Snapshot's ID or the start of it, or its time as `snapshots` lists it (quoted, "2026-11-30 00:53:20 UTC") or as yyyyMMddTHHmmssZ.
    <path> is as it was backed up, from /; or, in a Snapshot of one folder, from that folder.
    """

    public func run(_ arguments: [String]) -> Int32 {
        do {
            return try perform(arguments)
        } catch let error as ReaderError {
            print("filecellar-reader: \(error)")
            switch error {
            case .usage: return 2
            case .notUnderstood: return 3
            default: return 1
            }
        } catch {
            print("filecellar-reader: \(error)")
            return 1
        }
    }

    private func perform(_ arguments: [String]) throws -> Int32 {
        var options = Options(arguments)
        guard let command = options.positional.first else {
            print(Self.usage)
            return 2
        }
        options.positional.removeFirst()
        switch command {
        case "help", "--help", "-h":
            print(Self.usage)
            return 0
        case "open":
            guard options.positional.count == 1 else { throw ReaderError.usage("open <kit> [--secret <secret>]") }
            return try open(kit: try kit(options.positional[0], options))
        case "snapshots":
            guard options.positional.count == 1 else { throw ReaderError.usage("snapshots <source> --kit <kit>") }
            return try snapshots(try repositories(options))
        case "ls":
            guard (2...3).contains(options.positional.count) else { throw ReaderError.usage("ls <source> <snapshot> [<path>] --kit <kit>") }
            let repository = try one(try repositories(options))
            let manifest = try repository.snapshot(options.positional[1])
            for line in try repository.listing(try repository.locate(options.positional.count == 3 ? options.positional[2] : nil, in: manifest)) {
                print(line)
            }
            return 0
        case "restore":
            guard options.positional.count == 3, let to = options.values["to"] else {
                throw ReaderError.usage("restore <source> <snapshot> <path> --to <folder> --kit <kit>")
            }
            var isFolder: ObjCBool = false
            guard FileManager.default.fileExists(atPath: to, isDirectory: &isFolder), isFolder.boolValue else {
                throw ReaderError.usage("\(to) isn't a folder: make it first")
            }
            let repository = try one(try repositories(options))
            let manifest = try repository.snapshot(options.positional[1])
            let located = try repository.locate(options.positional[2], in: manifest)
            let report = try repository.restore(located, into: URL(fileURLWithPath: to, isDirectory: true))
            print("Restored \(report.files) files, \(report.folders) folders and \(report.links) links, \(report.bytes) bytes, every one verified, into \(to)")
            for line in report.notRestored { print("Not restored: \(line)") }
            return 0
        case "verify":
            guard (1...3).contains(options.positional.count) else { throw ReaderError.usage("verify <source> [<snapshot> [<path>]] --kit <kit>") }
            var status: Int32 = 0
            for repository in try repositories(options) {
                print("\(repository.entry.name) at \(repository.store.location)")
                let report = try repository.verify(snapshot: options.positional.count >= 2 ? options.positional[1] : nil,
                                                   path: options.positional.count == 3 ? options.positional[2] : nil)
                for line in report.checked { print("  Verified: \(line)") }
                for line in report.notes { print("  Note: \(line)") }
                for line in report.problems { print("  PROBLEM: \(line)") }
                if !report.problems.isEmpty { status = 1 }
                print(report.problems.isEmpty ? "  Everything checked verifies." : "  \(report.problems.count) problem\(report.problems.count == 1 ? "" : "s") found.")
            }
            return status
        default:
            throw ReaderError.usage("No command \(command). filecellar-reader help lists them")
        }
    }

    // MARK: The commands

    private func open(kit: Kit) throws -> Int32 {
        switch kit.kind {
        case .export(let organization, let madeAt):
            print("Export kit for Organization \(organization), made \(Layout.display(Timestamp(seconds: Int64(madeAt), nanoseconds: 0))).")
            print("It opens \(kit.entries.count) Repositor\(kit.entries.count == 1 ? "y" : "ies"):")
        case .recovery:
            print("Recovery kit. It opens 1 Repository:")
        }
        for entry in kit.entries {
            var line = "  \(entry.device ?? "A Device")  Repository \(entry.repositoryID.bytes.hex)  Key epoch \(entry.key.keyEpoch)"
            if let prefix = entry.prefix { line += "  folder \(prefix)" }
            if !entry.released.isEmpty { line += "  with the keys of epochs \(entry.released.keys.sorted().map(String.init).joined(separator: ", ")), before Owner changes" }
            if !entry.histories.isEmpty { line += "  with the history of epochs \(entry.histories.keys.sorted().map(String.init).joined(separator: ", "))" }
            print(line)
            if let storage = entry.storage {
                print("  Its cloud copy: s3://\(storage.bucket)/\(storage.prefix) at \(storage.endpoint), read with the key the kit carries (give kit: as the source)")
            }
        }
        return 0
    }

    private func snapshots(_ repositories: [OpenedRepository]) throws -> Int32 {
        for repository in repositories {
            print("\(repository.entry.name) at \(repository.store.location)")
            let listings = try repository.snapshots()
            if listings.isEmpty { print("  No Snapshots.") }
            for listing in listings {
                let start = "  \(Layout.display(listing.time))  \(listing.id.hex)  "
                switch listing.status {
                case .verified(let manifest, let writer):
                    print(start + "verified      by \(writer)" + (manifest.partial ? "  (partial: a checkpoint of a backup still going)" : ""))
                case .rejected(let reason):
                    print(start + "REJECTED      \(reason)")
                case .outOfReach(let reason):
                    print(start + "not readable  \(reason)")
                }
            }
            for note in repository.notes { print("  Note: \(note)") }
            for problem in repository.problems { print("  PROBLEM: \(problem)") }
        }
        return 0
    }

    // MARK: Kits and sources

    private func kit(_ path: String, _ options: Options) throws -> Kit {
        guard let data = FileManager.default.contents(atPath: path) else { throw ReaderError.usage("\(path) can't be read") }
        guard let secret = options.values["secret"] ?? environment["FILECELLAR_KIT_SECRET"] ?? askSecret() else {
            throw ReaderError.usage("The kit's secret is needed: give it with --secret, or in FILECELLAR_KIT_SECRET")
        }
        return try Kit.open(data, secret: secret)
    }

    private func repositories(_ options: Options) throws -> [OpenedRepository] {
        guard let kitPath = options.values["kit"] else { throw ReaderError.usage("Which kit opens it? Give --kit <kit>") }
        let kit = try kit(kitPath, options)
        let store = try source(options.positional[0], kit: kit)
        let found = try Locate.repositories(in: store, for: kit, device: options.values["device"])
        for entry in kit.entries where options.values["device"] == nil && !found.contains(where: { $0.entry.repositoryID == entry.repositoryID }) {
            print("Not found in \(store.location): \(entry.name)")
        }
        guard !found.isEmpty else {
            throw ReaderError.cannotOpen("Nothing in \(store.location) is a Repository this kit opens")
        }
        return try found.map { try OpenedRepository.open($0.store, with: $0.entry) }
    }

    /// The source a command names: `kit:`, the cloud copy the kit names, read with its key (#992); that bucket's s3:// URL
    /// with no AWS key in the environment, likewise; anything else as `openStore` opens it.
    private func source(_ location: String, kit: Kit) throws -> Store {
        let carried = kit.entries.lazy.compactMap(\.storage).first
        var store: S3Store?
        if location == "kit:" {
            guard let carried else {
                throw ReaderError.usage("This kit carries no key to its cloud copy: give the folder or s3:// URL that holds the backup")
            }
            store = try S3Store(kitStorage: carried)
        } else if location.hasPrefix("s3://"), let carried, environment["AWS_ACCESS_KEY_ID"] == nil,
                  location.dropFirst(5).prefix(while: { $0 != "/" }) == carried.bucket {
            store = try S3Store(kitStorage: carried, prefix: String(location.dropFirst(5).drop(while: { $0 != "/" })))
        }
        guard var store else { return try openStore(location, environment: environment) }
        if let transport { store.transport = transport }
        return store
    }

    private func one(_ repositories: [OpenedRepository]) throws -> OpenedRepository {
        guard repositories.count == 1 else {
            throw ReaderError.usage("The kit opens several Repositories here: name one with --device (\(repositories.map(\.entry.name).joined(separator: ", ")))")
        }
        return repositories[0]
    }
}

/// Arguments: positional ones in order, and --name value pairs.
struct Options {
    var positional: [String] = []
    var values: [String: String] = [:]

    init(_ arguments: [String]) {
        var iterator = arguments.makeIterator()
        while let argument = iterator.next() {
            if argument.hasPrefix("--"), argument.count > 2, !["--help"].contains(argument) {
                let name = String(argument.dropFirst(2))
                if let equals = name.firstIndex(of: "=") {
                    values[String(name[..<equals])] = String(name[name.index(after: equals)...])
                } else {
                    values[name] = iterator.next() ?? ""
                }
            } else {
                positional.append(argument)
            }
        }
    }
}
