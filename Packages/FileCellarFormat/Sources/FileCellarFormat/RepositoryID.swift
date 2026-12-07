import Foundation

/// Identifies a Repository. Bound into every sealed pack key, so a pack can't be passed off as another Repository's.
public struct RepositoryID: Hashable, Sendable {
    public let bytes: Data

    public init(bytes: Data) {
        precondition(bytes.count == 16, "a Repository ID is 128 bits")
        self.bytes = bytes
    }
}
