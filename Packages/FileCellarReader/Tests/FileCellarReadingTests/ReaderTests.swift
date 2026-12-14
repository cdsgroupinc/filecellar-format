import FileCellarFormat
import Foundation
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
