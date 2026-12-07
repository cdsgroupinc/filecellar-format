import Foundation
import Testing
import FileCellarFormat
import libzstd
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

// A reader refuses an encoded chunk it can't safely decode (spec §2.3, ADR 0013). The packs here are
// built by hand from the spec, since a writer never produces them.
struct ChunkCodecTests {
    let repositoryID = RepositoryID(bytes: Data(hex: "8f1d2c3b4a5968778695a4b3c2d1e0f1"))
    let repositoryKey = Curve25519.KeyAgreement.PrivateKey()

    /// A one-chunk pack whose chunk's encoded form is `encoded`, filed under `id` (spec §2.2, §2.3, §3.4).
    func handBuiltPack(encoded: Data, id: ChunkID) throws -> Data {
        var header = Data("FCPK".utf8)
        header += Data([0, 1, 0, 0, 0, 0, 0, 1])
        let packKey = SymmetricKey(size: .bits256)
        var info = Data("filecellar pack v1".utf8)
        info += repositoryID.bytes
        info += Data([0, 0, 0, 1])
        var sender = try HPKE.Sender(
            recipientKey: repositoryKey.publicKey,
            ciphersuite: HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256), info: info
        )
        let sealedKey = try sender.seal(packKey.withUnsafeBytes { Data($0) }, authenticating: header)
        var pack = header
        pack += sender.encapsulatedKey
        pack += sealedKey

        func derive(_ label: String, _ suffix: Data) throws -> (SymmetricKey, AES.GCM.Nonce) {
            var info = Data(label.utf8)
            info += suffix
            let output = HKDF<SHA256>.deriveKey(inputKeyMaterial: packKey, info: info, outputByteCount: 44).withUnsafeBytes { Data($0) }
            return (SymmetricKey(data: output.prefix(32)), try AES.GCM.Nonce(data: output.suffix(12)))
        }
        let (chunkKey, chunkNonce) = try derive("filecellar chunk v1", Data([0, 0, 0, 0]))
        let chunk = try AES.GCM.seal(encoded, using: chunkKey, nonce: chunkNonce, authenticating: id.bytes)
        let offset = pack.count
        pack += chunk.ciphertext
        pack += chunk.tag

        var contents = Data([0, 0, 0, 1])
        contents += id.bytes
        contents += withUnsafeBytes(of: UInt64(offset).bigEndian) { Data($0) }
        contents += withUnsafeBytes(of: UInt32(chunk.ciphertext.count + 16).bigEndian) { Data($0) }
        let (contentsKey, contentsNonce) = try derive("filecellar pack contents v1", Data())
        let sealedContents = try AES.GCM.seal(contents, using: contentsKey, nonce: contentsNonce, authenticating: header)
        pack += sealedContents.ciphertext
        pack += sealedContents.tag
        pack += withUnsafeBytes(of: UInt32(sealedContents.ciphertext.count + 16).bigEndian) { Data($0) }
        return pack
    }

    func read(_ encoded: Data, as chunk: Data) throws -> Data {
        let id = ChunkID(of: chunk, idKey: TestKeys.idKey)
        let pack = try handBuiltPack(encoded: encoded, id: id)
        return try PackReader(pack, repositoryID: repositoryID, repositoryKey: repositoryKey, idKey: TestKeys.idKey).chunk(id)
    }

    static func zstdFrame(_ data: Data, recordSize: Bool) -> Data {
        let context = ZSTD_createCCtx()!
        defer { ZSTD_freeCCtx(context) }
        if recordSize { ZSTD_CCtx_setPledgedSrcSize(context, UInt64(data.count)) }
        ZSTD_CCtx_setParameter(context, ZSTD_c_contentSizeFlag, recordSize ? 1 : 0)
        var output = Data(count: ZSTD_compressBound(data.count) + 64)
        let written = output.withUnsafeMutableBytes { out in
            data.withUnsafeBytes { inp in
                var input = ZSTD_inBuffer(src: inp.baseAddress, size: data.count, pos: 0)
                var buffer = ZSTD_outBuffer(dst: out.baseAddress, size: out.count, pos: 0)
                _ = ZSTD_compressStream2(context, &buffer, &input, ZSTD_e_end)
                return buffer.pos
            }
        }
        return output.prefix(written)
    }

    @Test func aHandBuiltZstdChunkReadsBack() throws {
        // Confirms the hand-built packs below are right, so their refusals are the reader's doing.
        let chunk = Data(repeating: 7, count: 100_000)
        #expect(try read(Data([1]) + Self.zstdFrame(chunk, recordSize: true), as: chunk) == chunk)
        #expect(try read(Data([0]) + chunk, as: chunk) == chunk)
    }

    @Test func aChunkWithAnUnknownCodecIsRefused() throws {
        let chunk = Data(repeating: 7, count: 1000)
        #expect(throws: PackError.chunkCorrupt) { try read(Data([2]) + chunk, as: chunk) }
    }

    @Test func aFrameThatWouldDecompressPastTheMaximumChunkIsRefused() throws {
        // 64 MiB of zeros compresses to a few kilobytes: the reader must refuse it without decompressing.
        let bomb = Data(count: 64 << 20)
        #expect(throws: PackError.chunkCorrupt) { try read(Data([1]) + Self.zstdFrame(bomb, recordSize: true), as: bomb) }
    }

    @Test func aFrameWithoutItsContentSizeIsRefused() throws {
        let chunk = Data(repeating: 7, count: 100_000)
        #expect(throws: PackError.chunkCorrupt) { try read(Data([1]) + Self.zstdFrame(chunk, recordSize: false), as: chunk) }
    }

    @Test func aFrameFollowedByAnotherIsRefused() throws {
        // zstd itself would accept a second, empty frame after the first; the format allows one frame.
        let chunk = Data(repeating: 7, count: 100_000)
        let twoFrames = Data([1]) + Self.zstdFrame(chunk, recordSize: true) + Self.zstdFrame(Data(), recordSize: true)
        #expect(throws: PackError.chunkCorrupt) { try read(twoFrames, as: chunk) }
    }
}
