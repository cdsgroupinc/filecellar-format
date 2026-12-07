import Foundation
import libzstd

/// A chunk's encoded form, what a pack encrypts (spec §2.3, ADR 0013): a codec byte, then the chunk
/// stored (0) or as one zstd frame with its content size recorded (1). How a writer chooses between them
/// is its own business, not the format's.
@_spi(FileCellarWriter) public enum ChunkEncoding {
    public static let stored: UInt8 = 0
    public static let zstd: UInt8 = 1
    /// The largest chunk the format allows (spec §2.5): no frame may decompress to more.
    public static let maximumChunkSize = 8 * 1024 * 1024

    /// The chunk back from its encoded form. Refuses an unknown codec, a frame without a content size,
    /// trailing bytes, or a frame larger than the maximum chunk size, before decompressing it.
    public static func decode(_ encoded: Data) -> Data? {
        guard let codec = encoded.first else { return nil }
        let body = encoded.dropFirst()
        switch codec {
        case stored:
            return Data(body)
        case zstd:
            return body.withUnsafeBytes { input -> Data? in
                guard let source = input.baseAddress else { return nil }
                let size = ZSTD_getFrameContentSize(source, input.count)
                guard size != ZSTD_CONTENTSIZE_UNKNOWN, size != ZSTD_CONTENTSIZE_ERROR, size <= UInt64(maximumChunkSize),
                      ZSTD_findFrameCompressedSize(source, input.count) == input.count else { return nil }
                var chunk = Data(count: Int(size))
                let written = chunk.withUnsafeMutableBytes { output in
                    ZSTD_decompress(output.baseAddress, Int(size), source, input.count)
                }
                guard ZSTD_isError(written) == 0, written == Int(size) else { return nil }
                return chunk
            }
        default:
            return nil
        }
    }
}
