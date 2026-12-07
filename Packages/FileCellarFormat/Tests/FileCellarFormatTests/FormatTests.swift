import Foundation
import Testing
@_spi(FileCellarWriter) import FileCellarFormat
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

// The read side against bytes made from the spec alone: what a reader takes, and what it refuses.
struct FormatTests {
    /// Spec §3.7's example: one empty file "a", mode 0644, all three times 1700000000.0, owner 501, group 20.
    static let exampleTree = Data(hex: """
        a30064747265650101028\
        1aa0041610100020003\
        1901a404821a6553f1000005821a6553f1000006821a6553f10000\
        08a1001901f509a100140a80
        """)

    @Test func theSpecsExampleTreeDecodes() throws {
        let tree = try Tree(decoding: Self.exampleTree)
        let time = Timestamp(seconds: 1_700_000_000, nanoseconds: 0)
        #expect(tree == Tree(entries: [Tree.Entry(name: Data("a".utf8), kind: .file(content: []), size: 0, mode: 0o644, modified: time,
                                                  changed: time, accessed: time, owner: Tree.Identity(id: 501), group: Tree.Identity(id: 20))]))
    }

    @Test func aTreeThatIsntTheOneDeterministicEncodingIsRefused() throws {
        // The size, 0, written in two bytes where one will do.
        var longer = Self.exampleTree
        let size = try #require(longer.range(of: Data([0x02, 0x00, 0x03])))
        longer.replaceSubrange(size, with: Data([0x02, 0x18, 0x00, 0x03]))
        #expect(throws: TreeError.notDeterministic) { try Tree(decoding: longer) }
    }

    @Test func aTreeWithACriticalFieldThisReaderDoesntKnowIsRefused() throws {
        // The example with field 3, critical: [99].
        var critical = Self.exampleTree
        critical[0] = 0xA4
        critical += Data([0x03, 0x81, 0x18, 0x63])
        #expect(throws: TreeError.unknownCriticalField(99)) { try Tree(decoding: critical) }
    }

    @Test func aChunksIDIsItsKeyedHash() {
        let key = SymmetricKey(data: Data(repeating: 7, count: 32))
        let id = ChunkID(of: Data("hello".utf8), idKey: IDKey(bytes: Data(repeating: 7, count: 32)))
        #expect(id.bytes == Data(HMAC<SHA256>.authenticationCode(for: Data("hello".utf8), using: key)))
    }

    @Test func aKitsSecretIsReadHoweverItWasTyped() throws {
        let secret = "7Q9V-RTWE-K3MN-HJ2P-XB5C-AZ0D-G4"
        let bytes = try RecoveryKit.bytes(of: secret)
        #expect(bytes.count == 16)
        #expect(try RecoveryKit.bytes(of: "7q9vrtwek3mnhj2pxb5caz0dg4") == bytes)
        #expect(try RecoveryKit.bytes(of: "7Q9V RTWE K3MN HJ2P XB5C AZOD G4") == bytes, "O for 0")
        #expect(throws: RecoveryKitError.malformedSecret) { try RecoveryKit.bytes(of: "7Q9V-RTWE-K3MN-HJ2P-XB5C-AZ0D") }
        #expect(throws: RecoveryKitError.malformedSecret) { try RecoveryKit.bytes(of: "UQ9V-RTWE-K3MN-HJ2P-XB5C-AZ0D-G4") }
    }

    // A manifest signed by hand, as spec §2.7 and §3.8 describe it, verifies against a registry that lists its key; with a
    // critical field the reader doesn't know, it's refused; signed by another key, it's unregistered.
    @Test func aManifestSignedAsTheSpecSaysVerifies() throws {
        let repositoryID = RepositoryID(bytes: Data(repeating: 1, count: 16))
        let writer = P256.Signing.PrivateKey()
        let registry = WriterRegistry(version: 1, previous: nil, writers: [
            .init(publicKey: writer.publicKey, description: "Mac", validFrom: Timestamp(seconds: 0, nanoseconds: 0)),
        ])
        func manifest(critical: [UInt64] = [], signedBy key: P256.Signing.PrivateKey = writer) throws -> Data {
            var fields: [(key: CBOR, value: CBOR)] = [
                (.unsigned(0), .text("manifest")), (.unsigned(1), .unsigned(1)), (.unsigned(2), .bytes(Data(repeating: 9, count: 16))),
                (.unsigned(3), .array([.unsigned(1_800_000_000), .unsigned(0)])), (.unsigned(4), .unsigned(1)), (.unsigned(5), .unsigned(1)),
                (.unsigned(6), .array([])), (.unsigned(7), .bytes(Data(repeating: 2, count: 16))), (.unsigned(8), .unsigned(1)),
            ]
            if !critical.isEmpty { fields.append((.unsigned(10), .array(critical.map { .unsigned($0) }))) }
            let payload = CBOR.map(fields).encoded()
            let protected = CBOR.map([(.unsigned(1), .integer(-7)), (.unsigned(3), .text("manifest")),
                                      (.unsigned(4), .bytes(WriterRegistry.keyID(of: key.publicKey)))]).encoded()
            let signature = try key.signature(for: COSE.toBeSigned(protected: protected, kind: "manifest", repositoryID: repositoryID, payload: payload))
            return CBOR.array([.bytes(protected), .map([]), .bytes(payload), .bytes(signature.rawRepresentation)]).encoded()
        }
        let verified = try SnapshotManifest(verifying: manifest(), registry: registry, repositoryID: repositoryID)
        #expect(verified.snapshotID == Data(repeating: 9, count: 16))
        #expect(throws: ManifestError.unknownCriticalField(11)) {
            try SnapshotManifest(verifying: manifest(critical: [11]), registry: registry, repositoryID: repositoryID)
        }
        #expect(throws: ManifestError.unregisteredWriter) {
            try SnapshotManifest(verifying: manifest(signedBy: P256.Signing.PrivateKey()), registry: registry, repositoryID: repositoryID)
        }
        // Another Repository's: the external AAD binds the Repository ID.
        #expect(throws: SignatureError.badSignature) {
            try SnapshotManifest(verifying: manifest(), registry: registry, repositoryID: RepositoryID(bytes: Data(repeating: 3, count: 16)))
        }
    }

    @Test func aSealedObjectOfANewerMajorVersionIsRefused() {
        var sealed = Data("FCSO".utf8) + Data([0, 2, 0, 0, 0, 0, 0, 1])
        sealed += Data(count: 64)
        #expect(throws: SealError.unsupportedVersion(major: 2, minor: 0)) { try SealedObject.keyEpoch(of: sealed) }
    }
}

extension Data {
    init(hex: String) {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}

enum TestKeys {
    static let idKey = IDKey(bytes: Data(hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
}
