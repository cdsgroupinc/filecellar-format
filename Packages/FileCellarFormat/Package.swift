// swift-tools-version: 6.0
import PackageDescription

// The read side of the FileCellar Repository format (docs/format/spec.md): everything a reader needs to open, verify and
// restore a Repository, and nothing a writer chooses. FileCellar's own apps build on it, so the open-source reader
// (ADR 0005) reads exactly what they write. Builds on macOS with CryptoKit and on Linux with swift-crypto, which has
// the same API. Chunks are decompressed with zstd (ADR 0013), pinned to an exact release.
let package = Package(
    name: "FileCellarFormat",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "FileCellarFormat", targets: ["FileCellarFormat"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.0.1"),
        .package(url: "https://github.com/facebook/zstd.git", exact: "1.6.0"),
    ],
    targets: [
        .target(
            name: "FileCellarFormat",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
                .product(name: "libzstd", package: "zstd"),
            ]
        ),
        .testTarget(name: "FileCellarFormatTests", dependencies: [
            "FileCellarFormat",
            .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            .product(name: "libzstd", package: "zstd"),
        ]),
    ]
)
