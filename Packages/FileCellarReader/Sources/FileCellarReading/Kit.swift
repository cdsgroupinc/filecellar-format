import FileCellarFormat
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

/// What a kit opens: an export kit's every Repository of an Organization (spec §2.8, ADR 0051), or a recovery kit's one
/// (ADR 0015), each with the keys it carries.
public struct Kit: Sendable {
    public enum Kind: Sendable, Equatable {
        case export(organization: String, madeAt: UInt64)
        case recovery
    }

    /// One Repository the kit opens: its newest Key epoch's key, the keys of the epochs before each Owner change that an
    /// Emergency recovery released with it (ADR 0038), and the history keys an Owner was given (ADR 0029).
    public struct Entry: Sendable {
        /// Its Device's name, where the kit says it.
        public var device: String?
        /// Its folder or prefix in the bucket, where the kit says it (spec §3.9).
        public var prefix: String?
        public var key: RepositoryKey
        public var released: [UInt32: RepositoryKey]
        public var histories: [UInt32: Curve25519.KeyAgreement.PrivateKey]
        /// Where its cloud copy is in FileCellar-managed storage, and a key that only reads it: a recovery kit made since
        /// #992 for managed storage carries it (spec §2.8, field 6).
        public var storage: KitStorage? = nil

        public var repositoryID: RepositoryID { key.repositoryID }
        /// What a person calls it: the Device's name, or the Repository's ID.
        public var name: String { device ?? repositoryID.bytes.hex }
    }

    public var kind: Kind
    public var entries: [Entry]

    /// Opens a kit file with its secret. Refuses a file that's neither kind, or a version of either it doesn't know.
    public static func open(_ data: Data, secret: String) throws -> Kit {
        switch data.prefix(4) {
        case Data("FCEK".utf8):
            let kit: ExportKit
            do {
                kit = try ExportKit.open(data, secret: secret)
            } catch let error as ExportKitError {
                throw Self.problem(error)
            }
            return Kit(kind: .export(organization: kit.organization, madeAt: kit.madeAt), entries: kit.repositories.map {
                Entry(device: $0.device, prefix: $0.prefix, key: $0.newest, released: $0.released, histories: [:])
            })
        case Data("FCRK".utf8):
            do {
                let opened = try RecoveryKit.openKit(data, secret: secret)
                return Kit(kind: .recovery, entries: [Entry(device: nil, prefix: opened.storage?.prefix, key: opened.key, released: [:],
                                                            histories: opened.histories, storage: opened.storage)])
            } catch let error as RecoveryKitError {
                throw Self.problem(error)
            }
        default:
            throw ReaderError.notUnderstood("this isn't an export kit or a recovery kit")
        }
    }

    private static func problem(_ error: ExportKitError) -> ReaderError {
        switch error {
        case .notAKit, .nothingToSeal: .notUnderstood("the kit is a version this reader doesn't know, or isn't a kit")
        case .malformedSecret: .usage("A kit's secret is 26 characters, as XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX")
        case .wrongSecret: .cannotOpen("That secret doesn't open this kit, or the kit was changed")
        }
    }

    private static func problem(_ error: RecoveryKitError) -> ReaderError {
        switch error {
        case .notAKit: .notUnderstood("the kit is a version this reader doesn't know, or isn't a kit")
        case .malformedSecret: .usage("A kit's secret is 26 characters, as XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX")
        case .wrongSecret: .cannotOpen("That secret doesn't open this kit, or the kit was changed")
        }
    }
}
