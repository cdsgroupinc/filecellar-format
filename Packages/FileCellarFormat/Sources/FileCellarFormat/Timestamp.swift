import Foundation

/// A point in time as the format stores it: `[seconds, nanoseconds]` since 1970 (spec §3.7).
public struct Timestamp: Hashable, Comparable, Sendable {
    public var seconds: Int64
    public var nanoseconds: UInt32

    public init(seconds: Int64, nanoseconds: UInt32) {
        self.seconds = seconds
        self.nanoseconds = nanoseconds
    }

    public static func < (lhs: Timestamp, rhs: Timestamp) -> Bool {
        (lhs.seconds, lhs.nanoseconds) < (rhs.seconds, rhs.nanoseconds)
    }
}

extension Timestamp {
    init(_ items: [CBOR]) throws {
        guard items.count == 2, let nanoseconds = UInt32(exactly: try Fields.unsigned(items[1])), nanoseconds < 1_000_000_000 else {
            throw CBORError.malformed
        }
        seconds = try Fields.integer(items[0])
        self.nanoseconds = nanoseconds
    }
}
