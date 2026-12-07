import Foundation

// Tree encoding, object version 1 (spec §3.7, §3.10). A tree is a CBOR map:
//
//   0  type tag, "tree"            1  object version, 1          2  entries, array
//   3  critical (optional): the entry fields a reader must understand to read this tree (spec §1.2)
//
// Each entry is a map:
//
//   0  name, bytes                 1  kind: 0 file, 1 directory, 2 symlink, 3 Cloud-only item
//   2  size                        3  mode (permission bits)
//   4  modified  5 changed  6 accessed (optional)  7 born (optional): [seconds, nanoseconds]
//   8  owner  9 group: {0 numeric ID, 1 account name (optional), 2 directory-services UUID (optional)}
//   10 content: array of chunk IDs (files)
//   11 tree reference: array of piece IDs (directories)
//   12 totals: {0 files, 1 directories, 2 bytes} (directories)
//   13 target, bytes (symlinks)
//   14 attributes (optional): {name: bytes inline, or array of chunk IDs for a large value}
//   15 hardlink group (optional)
//   16 provider, text (Cloud-only items, optional)
//   17 folder: 1 for a Cloud-only folder (optional; absent for a file)

public enum TreeError: Error, Equatable {
    /// Not a tree: malformed CBOR, a missing or mistyped field, or an unknown kind.
    case notATree
    /// Not the deterministic encoding of its tree (spec §3.10), so its tree reference would be wrong.
    case notDeterministic
    /// Two entries have the same name bytes.
    case duplicateName
    /// The tree uses a field marked critical that this reader doesn't know (spec §1.2).
    case unknownCriticalField(UInt64)
    /// A piece's bytes don't match the ID its tree reference names.
    case pieceCorrupt
}

/// One directory's entries, as stored in a Snapshot (spec §3.7).
public struct Tree: Equatable, Sendable {
    /// In any order; a tree is always encoded with its entries sorted by name bytes.
    public var entries: [Entry]

    public init(entries: [Entry]) {
        self.entries = entries
    }

    public struct Entry: Equatable, Sendable {
        public var name: Data
        public var kind: Kind
        public var size: UInt64
        public var mode: UInt16
        public var modified: Timestamp
        public var changed: Timestamp
        /// Optional: reading a file to back it up changes it, so FileCellar's agent doesn't record it (spec §4.1).
        public var accessed: Timestamp?
        public var born: Timestamp?
        public var owner: Identity
        public var group: Identity
        /// Namespaced attributes (spec §4.2), such as "macos.resourcefork" or "xattr.com.apple.quarantine".
        public var attributes: [String: Attribute]
        /// Entries in one Snapshot with the same group are hard links to one file (spec §4.3).
        public var hardlinkGroup: UInt64?

        public init(
            name: Data, kind: Kind, size: UInt64, mode: UInt16,
            modified: Timestamp, changed: Timestamp, accessed: Timestamp? = nil, born: Timestamp? = nil,
            owner: Identity, group: Identity, attributes: [String: Attribute] = [:], hardlinkGroup: UInt64? = nil
        ) {
            self.name = name
            self.kind = kind
            self.size = size
            self.mode = mode
            self.modified = modified
            self.changed = changed
            self.accessed = accessed
            self.born = born
            self.owner = owner
            self.group = group
            self.attributes = attributes
            self.hardlinkGroup = hardlinkGroup
        }
    }

    public enum Kind: Equatable, Sendable {
        /// A file and the chunk IDs of its content, in order.
        case file(content: [ChunkID])
        /// A subdirectory: its tree and the totals of everything below it.
        case directory(TreeReference, Totals)
        case symlink(target: Data)
        /// A file or folder that was only a cloud placeholder on the Mac (spec §4.4): its size and times, but no content
        /// or listing, so it can't be restored from this Repository. The provider is the sync service, where known.
        case cloudOnly(provider: String?, folder: Bool = false)
    }

    /// What a subdirectory holds, all depths. For display only (spec §3.7).
    public struct Totals: Equatable, Sendable {
        public var files: UInt64
        public var directories: UInt64
        public var bytes: UInt64

        public init(files: UInt64, directories: UInt64, bytes: UInt64) {
            self.files = files
            self.directories = directories
            self.bytes = bytes
        }
    }

    public enum Attribute: Equatable, Sendable {
        case inline(Data)
        /// A large value, such as a resource fork, stored as chunks like file content.
        case chunked([ChunkID])
    }

    public typealias Timestamp = FileCellarFormat.Timestamp

    /// An owner or group (spec §4.1).
    public struct Identity: Equatable, Sendable {
        public var id: UInt32
        public var name: String?
        public var uuid: UUID?

        public init(id: UInt32, name: String? = nil, uuid: UUID? = nil) {
            self.id = id
            self.name = name
            self.uuid = uuid
        }
    }

    /// Decodes a tree, refusing any encoding but the deterministic one.
    public init(decoding data: Data) throws {
        do {
            try self.init(fields: Fields(CBOR.decode(data)))
        } catch CBORError.notDeterministic {
            throw TreeError.notDeterministic
        } catch is CBORError {
            throw TreeError.notATree
        }
    }

    private init(fields: Fields) throws {
        guard try fields.text(0) == "tree", try fields.unsigned(1) == 1 else { throw TreeError.notATree }
        for key in try fields.values[3].map(Fields.array) ?? [] {
            let key = try Fields.unsigned(key)
            guard Entry.knownFields.contains(key) else { throw TreeError.unknownCriticalField(key) }
        }
        entries = try fields.array(2).map { try Entry(Fields($0)) }
        for (previous, next) in zip(entries, entries.dropFirst()) {
            guard previous.name != next.name else { throw TreeError.duplicateName }
            guard previous.name.lexicographicallyPrecedes(next.name) else { throw TreeError.notDeterministic }
        }
    }

    /// This directory's totals for its parent's entry: its own entries plus every subdirectory's totals.
    /// Non-directories count as files; only file content counts as bytes.
    public var totals: Totals {
        entries.reduce(Totals(files: 0, directories: 0, bytes: 0)) { sum, entry in
            var sum = sum
            switch entry.kind {
            case .file:
                sum.files += 1
                sum.bytes += entry.size
            case .symlink, .cloudOnly(_, folder: false):
                sum.files += 1
            case .cloudOnly(_, folder: true):
                sum.directories += 1
            case .directory(_, let below):
                sum.directories += 1 + below.directories
                sum.files += below.files
                sum.bytes += below.bytes
            }
            return sum
        }
    }

    /// Reads a tree back from its pieces, verifying each against its ID before joining them.
    public init(reference: TreeReference, idKey: IDKey, piece: (ChunkID) throws -> Data) throws {
        var encoded = Data()
        for id in reference.pieces {
            let bytes = try piece(id)
            guard ChunkID(of: bytes, idKey: idKey) == id else { throw TreeError.pieceCorrupt }
            encoded += bytes
        }
        try self.init(decoding: encoded)
    }
}

extension Tree.Entry {
    static let knownFields: ClosedRange<UInt64> = 0...17
}

extension [ChunkID] {
    init(_ items: [CBOR]) throws {
        self = try items.map { try ChunkID(bytes: Fields.bytes($0, count: 32)) }
    }
}

extension Tree.Entry {
    init(_ fields: Fields) throws {
        name = try fields.bytes(0)
        size = try fields.unsigned(2)
        guard let mode = UInt16(exactly: try fields.unsigned(3)) else { throw TreeError.notATree }
        self.mode = mode
        modified = try Tree.Timestamp(fields.array(4))
        changed = try Tree.Timestamp(fields.array(5))
        accessed = try fields.values[6].map { try Tree.Timestamp(Fields.array($0)) }
        born = try fields.values[7].map { try Tree.Timestamp(Fields.array($0)) }
        owner = try Tree.Identity(Fields(fields.item(8)))
        group = try Tree.Identity(Fields(fields.item(9)))
        switch try fields.unsigned(1) {
        case 0:
            kind = .file(content: try [ChunkID](fields.array(10)))
        case 1:
            let totals = try Fields(fields.item(12))
            kind = .directory(
                TreeReference(pieces: try [ChunkID](fields.array(11))),
                Tree.Totals(files: try totals.unsigned(0), directories: try totals.unsigned(1), bytes: try totals.unsigned(2))
            )
        case 2:
            kind = .symlink(target: try fields.bytes(13))
        case 3:
            kind = .cloudOnly(provider: try fields.values[16].map {
                guard case .text(let provider) = $0 else { throw TreeError.notATree }
                return provider
            }, folder: try fields.values[17].map {
                // Written only for a folder.
                guard $0 == .unsigned(1) else { throw TreeError.notATree }
                return true
            } ?? false)
        default:
            throw TreeError.notATree
        }
        attributes = [:]
        if let item = fields.values[14] {
            guard case .map(let pairs) = item else { throw TreeError.notATree }
            for pair in pairs {
                guard case .text(let name) = pair.key else { throw TreeError.notATree }
                switch pair.value {
                case .bytes(let bytes): attributes[name] = .inline(bytes)
                case .array(let items): attributes[name] = .chunked(try [ChunkID](items))
                default: throw TreeError.notATree
                }
            }
        }
        hardlinkGroup = try fields.values[15].map(Fields.unsigned)
    }
}

extension Tree.Identity {
    init(_ fields: Fields) throws {
        guard let id = UInt32(exactly: try fields.unsigned(0)) else { throw TreeError.notATree }
        self.id = id
        name = try fields.values[1].map {
            guard case .text(let name) = $0 else { throw TreeError.notATree }
            return name
        }
        uuid = try fields.values[2].map {
            let bytes = try Fields.bytes($0, count: 16)
            return UUID(uuid: bytes.withUnsafeBytes { $0.loadUnaligned(as: uuid_t.self) })
        }
    }
}

/// A directory's tree: the IDs of the pieces its encoded tree was cut into, in order (spec §3.7).
public struct TreeReference: Hashable, Sendable {
    public let pieces: [ChunkID]

    public init(pieces: [ChunkID]) {
        self.pieces = pieces
    }
}

