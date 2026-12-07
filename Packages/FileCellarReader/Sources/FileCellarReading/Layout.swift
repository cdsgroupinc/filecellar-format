import FileCellarFormat
import Foundation

/// Where each kind of object is kept within a Repository's folder or prefix (spec §3.9), and what its name says:
///
///   writers/<registry version, 20 digits>.reg
///   keys/epoch-<Key epoch, 10 digits>.rec           keys/<kind>-….wrap (Key wrappings, which this reader doesn't need)
///   snapshots/<yyyyMMdd'T'HHmmss'Z'>-<Snapshot ID, 32 hex>.snap
///   index/<writer key ID, 64 hex>-<sequence, 20 digits>.seg
///   packs/<first 2 hex of pack ID>/<pack ID, 32 hex>.pack
///   locators/…                                      (a phone's shortcut to the index, which this reader doesn't need)
///   config/…                                        (no configuration object is written, spec §3.2: ignored)
public enum Layout {
    public static let registries = "writers"
    public static let keys = "keys"
    public static let snapshots = "snapshots"
    public static let index = "index"
    public static let packs = "packs"
    public static let configuration = "config"

    /// Whether a folder or prefix holds a Repository itself, rather than Repositories in folders of their own.
    public static func isRepository(_ store: Store) throws -> Bool {
        let folders = Set(try store.subfolders())
        return folders.contains(snapshots) || folders.contains(registries) || folders.contains(packs)
    }

    /// The Key epoch a record's name says it starts.
    public static func keyEpoch(ofRecord path: String) -> UInt32? {
        let name = fileName(path)
        guard name.hasPrefix("epoch-"), name.hasSuffix(".rec") else { return nil }
        return UInt32(name.dropFirst(6).dropLast(4))
    }

    public static func registryVersion(_ path: String) -> UInt64? {
        let name = fileName(path)
        guard name.hasSuffix(".reg") else { return nil }
        return UInt64(name.dropLast(4))
    }

    /// A Snapshot manifest's name: its time to the second, and its Snapshot ID.
    public static func snapshot(_ path: String) -> (seconds: Int64, id: Data)? {
        let name = fileName(path)
        guard name.hasSuffix(".snap"), let dash = name.firstIndex(of: "-") else { return nil }
        guard let seconds = seconds(String(name[..<dash])), let id = Data(hex: String(name[name.index(after: dash)...].dropLast(5))) else { return nil }
        return (seconds, id)
    }

    public static func isSegment(_ path: String) -> Bool { fileName(path).hasSuffix(".seg") }

    /// A pack's ID, from its name.
    public static func pack(_ path: String) -> PackID? {
        let name = fileName(path)
        guard name.hasSuffix(".pack"), let bytes = Data(hex: String(name.dropLast(5))), bytes.count == 16 else { return nil }
        return PackID(bytes: bytes)
    }

    public static func path(of pack: PackID) -> String {
        let hex = pack.bytes.hex
        return "\(packs)/\(hex.prefix(2))/\(hex).pack"
    }

    static func fileName(_ path: String) -> String {
        String(path.split(separator: "/").last ?? "")
    }

    // MARK: Times, in UTC

    /// yyyyMMdd'T'HHmmss'Z', as Snapshot names and SigV4 have it.
    public static func stamp(_ seconds: Int64) -> String {
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: Date(timeIntervalSince1970: TimeInterval(seconds)))
        func two(_ value: Int?) -> String { String(format: "%02d", value ?? 0) }
        return String(format: "%04d", parts.year ?? 0) + two(parts.month) + two(parts.day) + "T" + two(parts.hour) + two(parts.minute) + two(parts.second) + "Z"
    }

    /// A time as a Snapshot's name has it (20261130T005320Z), or as `snapshots` shows it (2026-11-30 00:53:20 UTC, or
    /// with a T and a Z in ISO 8601's way).
    static func seconds(_ given: String) -> Int64? {
        var stamp = given.trimmingCharacters(in: .whitespaces)
        if stamp.hasSuffix(" UTC") { stamp = String(stamp.dropLast(4)) + "Z" }
        if stamp.count == 19 || stamp.count == 20, Array(stamp)[4] == "-" {
            stamp = stamp.replacingOccurrences(of: "-", with: "").replacingOccurrences(of: ":", with: "").replacingOccurrences(of: " ", with: "T")
            if !stamp.hasSuffix("Z") { stamp += "Z" }
        }
        let characters = Array(stamp)
        guard characters.count == 16, characters[8] == "T", characters[15] == "Z" else { return nil }
        func number(_ range: Range<Int>) -> Int? { Int(String(characters[range])) }
        guard let year = number(0..<4), let month = number(4..<6), let day = number(6..<8),
              let hour = number(9..<11), let minute = number(11..<13), let second = number(13..<15),
              let date = calendar.date(from: DateComponents(year: year, month: month, day: day, hour: hour, minute: minute, second: second))
        else { return nil }
        return Int64(date.timeIntervalSince1970)
    }

    /// A time as the reader shows it: 2026-12-06 14:05:09 UTC.
    public static func display(_ time: Timestamp) -> String {
        let stamp = stamp(time.seconds)
        let c = Array(stamp)
        return "\(String(c[0..<4]))-\(String(c[4..<6]))-\(String(c[6..<8])) \(String(c[9..<11])):\(String(c[11..<13])):\(String(c[13..<15])) UTC"
    }

    static let calendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar
    }()
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}
