@_spi(FileCellarWriter) import FileCellarFormat
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import FileCellarReading
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

// The reader against a small Repository FileCellar wrote (Fixture/): an export to a drive of one Device's folder
// /Users/anna/Documents, with the Organization's export kit, the Device's recovery kit, and their secret.
//
//   Report.txt and Report (link).txt   one file, hard linked, 17 bytes, with an extended attribute
//   Latest report                      a symbolic link to Report.txt
//   Photos/beach.jpg                   20,000 bytes that don't compress
//   Photos/notes.md                    40,000 bytes that do, mode 600
//   Empty/                             an empty folder
//   Budget.xlsx                        a OneDrive placeholder: cloud only, so not in the backup
struct ReaderTests {
    let fixture = Bundle.module.url(forResource: "Fixture", withExtension: nil)!
    var secret: String { try! String(contentsOf: fixture.appendingPathComponent("secret.txt"), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines) }
    var export: URL { fixture.appendingPathComponent("export") }
    var exportKit: URL { fixture.appendingPathComponent("export.filecellarexport") }
    var recoveryKit: URL { fixture.appendingPathComponent("recovery.filecellarkit") }

    func run(_ arguments: [String]) -> (status: Int32, output: String) {
        let lines = Lines()
        let status = Commands(environment: [:], print: { lines.append($0) }).run(arguments)
        return (status, lines.text)
    }

    func opened(_ folder: URL? = nil, kit: URL? = nil) throws -> OpenedRepository {
        let found = try Locate.repositories(in: FolderStore(folder ?? export), for: Kit.open(Data(contentsOf: kit ?? exportKit), secret: secret))
        try #require(found.count == 1)
        return try OpenedRepository.open(found[0].store, with: found[0].entry)
    }

    /// A copy of the export to change, as a test that tampers with it does.
    func copy() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("filecellar-reader-\(UUID().uuidString)")
        try FileManager.default.copyItem(at: export, to: folder)
        return folder
    }

    var repositoryFolder: String { "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c" }

    @Test func theExportKitOpensAndNamesItsDevice() throws {
        let (status, output) = run(["open", exportKit.path, "--secret", secret])
        #expect(status == 0)
        #expect(output.contains("Export kit for Organization"))
        #expect(output.contains("Anna's MacBook Pro") && output.contains("folder \(repositoryFolder)"))
        #expect(run(["open", recoveryKit.path, "--secret", secret]).output.contains("Recovery kit. It opens 1 Repository"))
    }

    @Test func bothKitsFindTheRepositoryAndItsOneVerifiedSnapshot() throws {
        for kit in [exportKit, recoveryKit] {
            let repository = try opened(kit: kit)
            let listings = try repository.snapshots()
            #expect(listings.count == 1)
            let manifest = try #require(listings.first?.manifest)
            #expect(manifest.snapshotID == Data(repeating: 0x5A, count: 16))
            #expect(manifest.roots.map(\.path) == [Data("/Users/anna/Documents".utf8)])
        }
        let (status, output) = run(["snapshots", export.path, "--kit", exportKit.path, "--secret", secret])
        #expect(status == 0)
        #expect(output.contains("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a  verified      by Mac, test"), "\(output)")
        #expect(output.contains("2026-11-30 00:53:20 UTC"), "\(output)")
    }

    @Test func aSnapshotIsNamedByItsTimeAsSnapshotsShowsItOrAsItsNameHasIt() throws {
        let repository = try opened(kit: exportKit)
        for selector in ["2026-11-30 00:53:20 UTC", "2026-11-30T00:53:20Z", "20261130T005320Z", "5a5a", "latest"] {
            #expect(try repository.snapshot(selector).snapshotID == Data(repeating: 0x5A, count: 16), "\(selector)")
        }
        #expect(throws: ReaderError.self) { try repository.snapshot("2026-11-30 00:53:21 UTC") }
    }

    @Test func lsListsAFolderAsItWasBackedUp() throws {
        let (status, output) = run(["ls", export.path, "latest", "Photos", "--kit", exportKit.path, "--secret", secret])
        #expect(status == 0)
        #expect(output.split(separator: "\n") == [
            "-rw-r--r--         20000  2026-05-28 20:26:40 UTC  beach.jpg",
            "-rw-------         40000  2026-07-25 17:20:00 UTC  notes.md",
        ])
        let top = run(["ls", export.path, "5a5a", "/Users/anna/Documents", "--kit", recoveryKit.path, "--secret", secret]).output
        #expect(top.contains("lrwxr-xr-x            10  2026-09-21 14:13:21 UTC  Latest report -> Report.txt"), "\(top)")
        #expect(top.contains("Budget.xlsx  (cloud only, OneDrive: not in the backup)"))
        #expect(run(["ls", export.path, "latest", "Nowhere", "--kit", exportKit.path, "--secret", secret]).status == 2)
    }

    @Test func aRestoreWritesBackExactlyWhatWasBackedUp() throws {
        let target = FileManager.default.temporaryDirectory.appendingPathComponent("filecellar-reader-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: target) }
        let (status, output) = run(["restore", export.path, "latest", "/Users/anna/Documents", "--to", target.path, "--kit", exportKit.path, "--secret", secret])
        #expect(status == 0, "\(output)")
        #expect(output.contains("Not restored: /Users/anna/Documents/Budget.xlsx: cloud only"))
        let documents = target.appendingPathComponent("Documents")
        func contents(_ path: String) throws -> Data { try Data(contentsOf: documents.appendingPathComponent(path)) }
        #expect(try contents("Report.txt") == Data("Quarterly report\n".utf8))
        #expect(try contents("Photos/beach.jpg") == pseudoRandom(count: 20_000, seed: 3))
        #expect(try contents("Photos/notes.md") == Data(repeating: 0x61, count: 40_000))
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: documents.appendingPathComponent("Latest report").path) == "Report.txt")
        #expect(try FileManager.default.contentsOfDirectory(atPath: documents.appendingPathComponent("Empty").path).isEmpty)
        #expect(!FileManager.default.fileExists(atPath: documents.appendingPathComponent("Budget.xlsx").path))

        var report = stat(), link = stat(), notes = stat()
        lstat(documents.appendingPathComponent("Report.txt").path, &report)
        lstat(documents.appendingPathComponent("Report (link).txt").path, &link)
        lstat(documents.appendingPathComponent("Photos/notes.md").path, &notes)
        #expect(report.st_ino == link.st_ino, "hard linked, as they were")
        #expect(notes.st_mode & 0o777 == 0o600)
        #if canImport(Darwin)
        #expect(notes.st_mtimespec.tv_sec == 1_785_000_000)
        #else
        #expect(notes.st_mtim.tv_sec == 1_785_000_000)
        #endif

        // Never over what's there.
        #expect(run(["restore", export.path, "latest", "Photos", "--to", documents.path, "--kit", exportKit.path, "--secret", secret]).status == 2)
    }

    @Test func verifyChecksEverythingAndFindsNothingWrong() throws {
        let (status, output) = run(["verify", export.path, "--kit", exportKit.path, "--secret", secret])
        #expect(status == 0, "\(output)")
        #expect(output.contains("1 pack, 6 chunks: each chunk's contents match its ID"))
        #expect(output.contains("Everything checked verifies."))
    }

    // One path in one Snapshot: what a Legal hold on a path keeps (#550), its trees down to it and everything under it, and
    // no pack whole.
    @Test func verifyChecksOnePathInOneSnapshot() throws {
        let (status, output) = run(["verify", export.path, "latest", "/Users/anna/Documents/Photos/", "--kit", exportKit.path, "--secret", secret])
        #expect(status == 0, "\(output)")
        #expect(output.contains("/Users/anna/Documents/Photos/: 3 items, every chunk found and verified"), "\(output)")
        #expect(!output.contains("pack,"))
        #expect(output.contains("Everything checked verifies."))
        #expect(run(["verify", export.path, "latest", "/Users/anna/Documents/Nowhere", "--kit", exportKit.path, "--secret", secret]).status == 2)
    }

    @Test func verifyFindsAnAlteredChunkAndARestoreStopsAtIt() throws {
        let folder = try copy()
        defer { try? FileManager.default.removeItem(at: folder) }
        let pack = folder.appendingPathComponent("\(repositoryFolder)/packs/ab/abababababababababababababababab.pack")
        var bytes = try Data(contentsOf: pack)
        bytes[92 + 2] ^= 0xFF  // in the first chunk, just past the 92-byte header
        try bytes.write(to: pack)
        let (status, output) = run(["verify", folder.path, "--kit", exportKit.path, "--secret", secret])
        #expect(status == 1)
        #expect(output.contains("PROBLEM: packs/ab/abababababababababababababababab.pack: a chunk in it is altered"), "\(output)")
    }

    @Test func anAlteredSnapshotIsRefused() throws {
        let folder = try copy()
        defer { try? FileManager.default.removeItem(at: folder) }
        let snapshot = folder.appendingPathComponent("\(repositoryFolder)/snapshots/20261130T005320Z-5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a.snap")
        var bytes = try Data(contentsOf: snapshot)
        bytes[bytes.count - 1] ^= 0x01
        try bytes.write(to: snapshot)
        let listed = run(["snapshots", folder.path, "--kit", exportKit.path, "--secret", secret])
        #expect(listed.output.contains("REJECTED      doesn't open with its Key epoch's key"), "\(listed.output)")
        #expect(run(["ls", folder.path, "5a5a", "--kit", exportKit.path, "--secret", secret]).status == 1)
        #expect(run(["verify", folder.path, "--kit", exportKit.path, "--secret", secret]).status == 1)
    }

    // What a newer FileCellar might write is refused, never guessed at (spec §1.2, ADR 0005).
    @Test func aPackOfANewerMajorVersionIsRefused() throws {
        let folder = try copy()
        defer { try? FileManager.default.removeItem(at: folder) }
        let pack = folder.appendingPathComponent("\(repositoryFolder)/packs/ab/abababababababababababababababab.pack")
        var bytes = try Data(contentsOf: pack)
        bytes[5] = 2
        try bytes.write(to: pack)
        let (status, output) = run(["ls", folder.path, "latest", "--kit", exportKit.path, "--secret", secret])
        #expect(status == 3)
        #expect(output.contains("Refused: pack abababababababababababababababab is format 2.0"), "\(output)")
    }

    // There's no configuration object (spec §3.2, ADR 0005): one added later is a compatible addition, which this reader
    // reads past and mentions.
    @Test func aConfigurationObjectIsIgnoredAndMentioned() throws {
        let folder = try copy()
        defer { try? FileManager.default.removeItem(at: folder) }
        let config = folder.appendingPathComponent("\(repositoryFolder)/config")
        try FileManager.default.createDirectory(at: config, withIntermediateDirectories: true)
        try Data("newer".utf8).write(to: config.appendingPathComponent("00000000000000000001.cfg"))
        let (status, output) = run(["snapshots", folder.path, "--kit", exportKit.path, "--secret", secret])
        #expect(status == 0)
        #expect(output.contains("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a  verified"))
        #expect(output.contains("Note: ") && output.contains("configuration object (config/), which this reader predates"), "\(output)")
    }

    @Test func aWrongSecretOrAFileThatIsntAKitIsRefused() throws {
        #expect(run(["open", exportKit.path, "--secret", "0000-0000-0000-0000-0000-0000-00"]).output.contains("That secret doesn't open this kit"))
        #expect(run(["open", exportKit.path, "--secret", "too short"]).status == 2)
        #expect(run(["open", fixture.appendingPathComponent("secret.txt").path, "--secret", secret]).status == 3)
        #expect(run(["snapshots", export.path, "--secret", secret]).status == 2, "no kit")
    }

    // AWS's own example of a signed GET (Signature Version 4, "Example: GET Object").
    @Test func s3RequestsAreSignedAsAWSSigns() {
        let signer = SigV4(accessKey: "AKIAIOSFODNN7EXAMPLE", secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", region: "us-east-1")
        let authorization = signer.authorization(
            method: "GET", path: "/test.txt", query: [],
            headers: ["Host": "examplebucket.s3.amazonaws.com", "Range": "bytes=0-9",
                      "x-amz-content-sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "x-amz-date": "20130524T000000Z"],
            payloadHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", date: Date(timeIntervalSince1970: 1_369_353_600)
        )
        #expect(authorization == "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            + "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
    }

    /// A bucket's answers, in turn, as a test gives them; and the pauses taken between them.
    final class Answers: @unchecked Sendable {
        private let lock = NSLock()
        private var answers: [Result<(status: Int, body: Data), Error>]
        private(set) var asked = 0
        private(set) var paused: [TimeInterval] = []
        init(_ answers: [Result<(status: Int, body: Data), Error>]) { self.answers = answers }
        func next(_ request: URLRequest) throws -> (status: Int, body: Data) {
            try lock.withLock {
                asked += 1
                return answers.count > 1 ? answers.removeFirst() : answers[0]
            }.get()
        }
        func pause(_ seconds: TimeInterval) { lock.withLock { paused.append(seconds) } }
    }

    func bucket(_ answers: Answers) -> S3Store {
        var store = S3Store(endpoint: URL(string: "https://bucket.s3.us-east-1.amazonaws.com")!, pathStyle: false, bucket: "bucket", prefix: "repo",
                            signer: SigV4(accessKey: "a", secretKey: "b", region: "us-east-1"), sessionToken: nil)
        store.transport = { try answers.next($0) }
        store.pause = { answers.pause($0) }
        return store
    }

    // #989: a request a bucket couldn't answer for now (a 503 asking to slow down, a 500, one that timed out) is asked
    // again after a pause that doubles, a few times, before the reader gives up; one it answered for good isn't.
    @Test func aBucketThatCantAnswerForNowIsAskedAgainAfterAPause() throws {
        let answers = Answers([.success((503, Data("SlowDown".utf8))), .failure(S3Store.Unreached(words: "timed out")), .success((500, Data())),
                               .success((200, Data("pack".utf8)))])
        #expect(try bucket(answers).get("packs/ab/ab12.pack") == Data("pack".utf8))
        #expect(answers.asked == 4)
        #expect(answers.paused == [0.5, 1, 2])

        let throttled = Answers([.success((429, Data()))])
        #expect(throws: ReaderError.self) { try bucket(throttled).get("packs/ab/ab12.pack") }
        #expect(throttled.asked == 5, "given up on after five tries")
        #expect(throttled.paused == [0.5, 1, 2, 4])

        let missing = Answers([.success((404, Data()))])
        #expect(throws: ReaderError.missing("s3://bucket/repo/packs/ab/ab12.pack")) { try bucket(missing).get("packs/ab/ab12.pack") }
        #expect(missing.asked == 1, "not there is an answer")
        #expect(bucket(missing).descending(into: "more").location == "s3://bucket/repo/more")
    }

    // #992: a Recovery kit made for managed storage carries its cloud copy's place and a key that only reads it, so the
    // reader alone fetches the backups: `kit:` as the source, or the bucket's s3:// URL with no AWS key of one's own.
    static let carried = KitStorage(endpoint: "https://s3.us-west-004.backblazeb2.com", region: "us-west-004", bucket: "fc-harbor",
                                    prefix: "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c", keyID: "004kitkey0001", secret: "K004kitsecret")

    /// The fixture's recovery kit sealed again with `storage`, as FileCellar seals one for managed storage: field 6, version 1.1.
    func kitCarrying(_ storage: KitStorage) throws -> URL {
        let opened = try RecoveryKit.openKit(Data(contentsOf: recoveryKit), secret: secret)
        let key = opened.key
        let nonce = AES.GCM.Nonce()
        let header = RecoveryKit.magic + Data([0, 1, 0, 1]) + Data.bigEndian(key.keyEpoch) + key.repositoryID.bytes + Data(nonce)
        let payload = CBOR.map([
            (.unsigned(0), .text("recovery-kit")), (.unsigned(1), .unsigned(1)), (.unsigned(2), .bytes(key.privateKey.rawRepresentation)),
            (.unsigned(3), .bytes(key.idKey.bytes)), (.unsigned(4), .bytes(key.indexKey.bytes)),
            (.unsigned(6), .map([(.unsigned(0), .text(storage.endpoint)), (.unsigned(1), .text(storage.region)), (.unsigned(2), .text(storage.bucket)),
                                 (.unsigned(3), .text(storage.prefix)), (.unsigned(4), .text(storage.keyID)), (.unsigned(5), .text(storage.secret))])),
        ]).encoded()
        let sealed = try AES.GCM.seal(payload, using: RecoveryKit.key(secret: RecoveryKit.bytes(of: secret), repositoryID: key.repositoryID,
                                                                     keyEpoch: key.keyEpoch), nonce: nonce, authenticating: header)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("carrying-\(UUID().uuidString).filecellarkit")
        try (header + sealed.ciphertext + sealed.tag).write(to: url)
        return url
    }

    /// Managed storage as the reader asks it: the fixture's export as the bucket `fc-harbor`, answering only requests
    /// signed with the kit's key, at the kit's endpoint, path-style.
    final class ManagedBucket: @unchecked Sendable {
        let root: URL
        private let lock = NSLock()
        private(set) var requests: [URLRequest] = []
        init(_ root: URL) { self.root = root }

        func answer(_ request: URLRequest) throws -> (status: Int, body: Data) {
            lock.withLock { requests.append(request) }
            guard request.url?.host == "s3.us-west-004.backblazeb2.com",
                  request.value(forHTTPHeaderField: "Authorization")?.contains("Credential=004kitkey0001/") == true else { return (403, Data()) }
            let components = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!
            let path = components.path
            guard path.hasPrefix("/fc-harbor/") else { return (403, Data()) }
            let key = String(path.dropFirst("/fc-harbor/".count))
            if !key.isEmpty {
                let file = root.appendingPathComponent(key)
                guard let data = FileManager.default.contents(atPath: file.path) else { return (404, Data()) }
                return (200, data)
            }
            let query = Dictionary(uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
            let prefix = query["prefix"] ?? ""
            var keys: [String] = [], folders = Set<String>()
            let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey])!
            for case let file as URL in walker where (try? file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true {
                let name = String(file.standardizedFileURL.path.dropFirst(root.standardizedFileURL.path.count + 1))
                guard name.hasPrefix(prefix) else { continue }
                if query["delimiter"] == "/", let slash = name.dropFirst(prefix.count).firstIndex(of: "/") {
                    folders.insert(String(name[..<name.index(after: slash)]))
                } else {
                    keys.append(name)
                }
            }
            let xml = "<ListBucketResult><IsTruncated>false</IsTruncated>" + keys.map { "<Contents><Key>\($0)</Key></Contents>" }.joined()
                + folders.sorted().map { "<CommonPrefixes><Prefix>\($0)</Prefix></CommonPrefixes>" }.joined() + "</ListBucketResult>"
            return (200, Data(xml.utf8))
        }
    }

    @Test func aKitForManagedStorageReadsItsCloudCopyWithTheKeyItCarries() throws {
        let kit = try kitCarrying(Self.carried)
        #expect(try Kit.open(Data(contentsOf: kit), secret: secret).entries[0].storage == Self.carried)
        let bucket = ManagedBucket(export)
        let lines = Lines()
        var commands = Commands(environment: [:], print: { lines.append($0) })
        commands.transport = { try bucket.answer($0) }
        #expect(commands.run(["snapshots", "kit:", "--kit", kit.path, "--secret", secret]) == 0, "\(lines.text)")
        #expect(lines.text.contains("verified"))
        #expect(lines.text.contains("s3://fc-harbor/\(repositoryFolder)"))
        #expect(!bucket.requests.isEmpty)
        #expect(bucket.requests.allSatisfy { $0.value(forHTTPHeaderField: "Authorization")?.contains("Credential=004kitkey0001/20") == true })

        // The bucket's own URL, with no AWS key in the environment, reads with the kit's key too; one given in the
        // environment is used instead.
        let more = Lines()
        var named = Commands(environment: [:], print: { more.append($0) })
        named.transport = { try bucket.answer($0) }
        #expect(named.run(["snapshots", "s3://fc-harbor", "--kit", kit.path, "--secret", secret]) == 0, "\(more.text)")
        #expect(more.text.contains("verified"))

        let open = Lines()
        #expect(Commands(environment: [:], print: { open.append($0) }).run(["open", kit.path, "--secret", secret]) == 0)
        #expect(open.text.contains("Its cloud copy: s3://fc-harbor/\(repositoryFolder)"))
        #expect(!open.text.contains("K004kitsecret"))
    }

    @Test func aKitMadeBeforeStillOpensAndCarriesNoKey() throws {
        let opened = try Kit.open(Data(contentsOf: recoveryKit), secret: secret)
        #expect(opened.entries[0].storage == nil)
        #expect(Array(try Data(contentsOf: recoveryKit)[4..<8]) == [0, 1, 0, 0])
        let (status, output) = run(["snapshots", "kit:", "--kit", recoveryKit.path, "--secret", secret])
        #expect(status == 2)
        #expect(output.contains("carries no key to its cloud copy"))
    }

    @Test func anS3SourceNeedsCredentials() {
        #expect(throws: ReaderError.self) { try openStore("s3://bucket/prefix", environment: [:]) }
        let store = try? openStore("s3://bucket/some/prefix/", environment: ["AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "b"])
        #expect(store?.location == "s3://bucket/some/prefix")
    }
}

/// Deterministic bytes that don't compress (SplitMix64), as the fixture's were made.
func pseudoRandom(count: Int, seed: UInt64) -> Data {
    var state = seed
    var words = [UInt64](repeating: 0, count: (count + 7) / 8)
    for index in words.indices {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        words[index] = z ^ (z >> 31)
    }
    return words.withUnsafeBytes { Data($0.prefix(count)) }
}

/// What a command printed, line by line.
final class Lines: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []
    func append(_ line: String) { lock.withLock { lines.append(line) } }
    var text: String { lock.withLock { lines.joined(separator: "\n") } }
}
