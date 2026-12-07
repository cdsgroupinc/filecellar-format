// swift-tools-version: 6.0
import PackageDescription

// filecellar-reader: lists, verifies and restores a FileCellar Repository without FileCellar (ADR 0005), given its export
// kit or a recovery kit and the kit's secret. It builds on FileCellarFormat alone, the same code FileCellar's apps read
// and write with, and reads a folder holding a Repository (a drive's copy, or an export to a drive) or an S3-compatible
// bucket. macOS and Linux.
let package = Package(
    name: "FileCellarReader",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .executable(name: "filecellar-reader", targets: ["filecellar-reader"]),
        .library(name: "FileCellarReading", targets: ["FileCellarReading"]),
    ],
    dependencies: [
        .package(path: "../FileCellarFormat"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.0.1"),
    ],
    targets: [
        .target(
            name: "FileCellarReading",
            dependencies: [
                .product(name: "FileCellarFormat", package: "FileCellarFormat"),
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            ]
        ),
        .executableTarget(name: "filecellar-reader", dependencies: ["FileCellarReading"]),
        .testTarget(
            name: "FileCellarReadingTests",
            dependencies: ["FileCellarReading", .product(name: "FileCellarFormat", package: "FileCellarFormat")],
            resources: [.copy("Fixture")]
        ),
    ]
)
