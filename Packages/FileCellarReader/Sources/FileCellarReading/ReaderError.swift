import Foundation

/// What stops the reader, as it tells a person.
public enum ReaderError: Error, Equatable, CustomStringConvertible {
    /// The command was given something it can't use.
    case usage(String)
    case missing(String)
    case unreadable(String)
    /// Something the reader doesn't understand, refused rather than guessed at (spec §1.2, ADR 0005).
    case notUnderstood(String)
    /// The kit, its secret, or the keys in it don't open this.
    case cannotOpen(String)
    /// Checking found something that doesn't verify.
    case doesNotVerify(String)
    /// A request to the bucket failed.
    case storage(String)

    public var description: String {
        switch self {
        case .usage(let message): message
        case .missing(let path): "\(path) isn't there"
        case .unreadable(let path): "\(path) can't be read"
        case .notUnderstood(let message): "Refused: \(message). A newer filecellar-reader may read it; this one won't guess"
        case .cannotOpen(let message): message
        case .doesNotVerify(let message): "Doesn't verify: \(message)"
        case .storage(let message): message
        }
    }
}
