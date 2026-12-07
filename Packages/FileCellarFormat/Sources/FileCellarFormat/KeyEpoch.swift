import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

// Key epoch record payload, object version 1 (spec §2.6), signed as COSE_Sign1 of kind "key-epoch":
//
//   0  type tag, "key-epoch"     1  object version, 1     2  the Key epoch it starts (N+1)
//   3  epoch N's private key (X25519, 32 bytes)           4  epoch N's index key (32 bytes)
//
// Signed with epoch N's Repository signing key, that COSE_Sign1 signed again with epoch N+1's, then sealed to epoch
// N+1's public key (§2.7): only a holder of epoch N+1's key, or a later one through the records after it, reads it. An
// Owner change on a Shared Device seals it to a history key instead (ADR 0029), which the new key doesn't hold.

public enum KeyEpochError: Error, Equatable {
    /// Not the record of the epoch after the one asked for, or one of its signatures doesn't verify.
    case notThisChain
    /// A record between the oldest epoch and the current one is missing.
    case missingRecord(epoch: UInt32)
    /// The record that started `epoch` doesn't open with this reader's keys: sealed to a history key it doesn't hold
    /// (ADR 0029), so what was backed up before isn't theirs to read. A record that can't be opened at all looks the
    /// same, and the spec has a reader say so, not that the Repository is damaged; one that opens is checked by its
    /// signatures.
    case historyNotAvailable(epoch: UInt32)
}

/// Key epochs (spec §2.6, ADR 0011): each rotation makes a new private key and index key, keeps the ID key so
/// deduplication survives, and writes a record that lets the new key open everything the old one could. A key from an
/// earlier epoch opens nothing written after it, which is how a recovery kit is retired (ADR 0016, #183). Reading the
/// records back is here; rotating is the writer's.
public enum KeyEpoch {
    @_spi(FileCellarWriter) public static let kind = "key-epoch"

    /// The key of the epoch before `key`, from the record that started `key`'s epoch: both its signatures verified, the
    /// outer with `key`'s own signing key and the inner with the earlier key it holds. A record an Owner change sealed
    /// to a history key opens with that key (ADR 0029).
    public static func previous(of key: RepositoryKey, record: Data, history: Curve25519.KeyAgreement.PrivateKey? = nil) throws -> RepositoryKey {
        guard key.keyEpoch > 1, (try? SealedObject.keyEpoch(of: record)) == key.keyEpoch else { throw KeyEpochError.notThisChain }
        let opened = [key.privateKey, history].compactMap { $0 }.lazy
            .compactMap { try? SealedObject.open(record, kind: .keyEpoch, repositoryID: key.repositoryID, repositoryKey: $0) }.first
        guard let opened else { throw KeyEpochError.historyNotAvailable(epoch: key.keyEpoch) }
        guard let outer = try? COSE.open(opened, kind: kind, repositoryID: key.repositoryID),
              (try? outer.verify(with: signingKey(key).publicKey)) != nil,
              let inner = try? COSE.open(outer.payload, kind: kind, repositoryID: key.repositoryID),
              let fields = try? Fields(CBOR.decode(inner.payload)),
              (try? fields.text(0)) == kind, (try? fields.unsigned(1)) == 1, (try? fields.unsigned(2)) == UInt64(key.keyEpoch),
              let privateKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: fields.bytes(3)),
              let indexKey = try? fields.bytes(4), indexKey.count == 32 else { throw KeyEpochError.notThisChain }
        let previous = RepositoryKey(repositoryID: key.repositoryID, keyEpoch: key.keyEpoch - 1, privateKey: privateKey, idKey: key.idKey,
                                     indexKey: IndexKey(bytes: indexKey))
        guard (try? inner.verify(with: signingKey(previous).publicKey)) != nil else { throw KeyEpochError.notThisChain }
        return previous
    }

    /// Every epoch's key, oldest first, back to epoch 1 from `current` through the records, by the epoch each starts,
    /// and the history keys held for the epochs an Owner change started.
    public static func keyRing(_ current: RepositoryKey, records: [UInt32: Data],
                               histories: [UInt32: Curve25519.KeyAgreement.PrivateKey] = [:]) throws -> [RepositoryKey] {
        var ring = [current]
        while let newest = ring.first, newest.keyEpoch > 1 {
            guard let record = records[newest.keyEpoch] else { throw KeyEpochError.missingRecord(epoch: newest.keyEpoch) }
            ring.insert(try previous(of: newest, record: record, history: histories[newest.keyEpoch]), at: 0)
        }
        return ring
    }

    /// The epochs this reader may open, oldest first: back to epoch 1, or to the newest Owner change whose history key
    /// it doesn't hold, the epochs before which aren't its to read (ADR 0029). Or past it, with `released`: the key of the
    /// epoch just before such a change, as an Emergency recovery releases it with the newest (#419, ADR 0038).
    public static func reachableKeyRing(_ current: RepositoryKey, records: [UInt32: Data],
                                        histories: [UInt32: Curve25519.KeyAgreement.PrivateKey] = [:],
                                        released: [UInt32: RepositoryKey] = [:]) throws -> [RepositoryKey] {
        var ring = [current]
        while let newest = ring.first, newest.keyEpoch > 1 {
            guard let record = records[newest.keyEpoch] else { throw KeyEpochError.missingRecord(epoch: newest.keyEpoch) }
            do {
                ring.insert(try previous(of: newest, record: record, history: histories[newest.keyEpoch]), at: 0)
            } catch KeyEpochError.historyNotAvailable {
                guard let before = released[newest.keyEpoch - 1], before.keyEpoch == newest.keyEpoch - 1, before.repositoryID == newest.repositoryID else { break }
                ring.insert(before, at: 0)
            }
        }
        return ring
    }

    @_spi(FileCellarWriter) public static func signingKey(_ key: RepositoryKey) -> RepositorySigningKey {
        RepositorySigningKey(epochPrivateKey: key.privateKey, repositoryID: key.repositoryID, keyEpoch: key.keyEpoch)
    }
}
