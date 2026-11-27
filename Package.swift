// swift-tools-version: 6.0

import PackageDescription

#if canImport(Darwin)
let anisettePackageDeps: [Package.Dependency] = [
    .package(url: "https://github.com/lekhanh9/AnisetteToolkit.git", branch: "master")
]
let anisetteTargetDeps: [Target.Dependency] = [
    "AnisetteToolkit"
]
#else
let anisettePackageDeps: [Package.Dependency] = []
let anisetteTargetDeps: [Target.Dependency] = []
#endif

let package = Package(
    name: "SideSign",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
        .tvOS(.v15),
        .watchOS(.v8),
        .visionOS(.v1)
    ],

    products: [
        .library(
            name: "SideSign",
            type: .static,
            targets: ["SideSign"]
        ),
        .library(
            name: "SideSign-Dynamic",
            type: .dynamic,
            targets: ["SideSign"]
        ),
        .executable(
            name: "sidesign",
            targets: ["SideSignCLI"]
        ),
    ],

    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git",    exact: "4.3.1"),
        .package(url: "https://github.com/mahee96/CodeSignKit.git",   branch: "main"),
        .package(url: "https://github.com/mahee96/GSACryptoKit.git",  branch: "main"),
        .package(url: "https://github.com/SideStore/libdeflate",      branch: "master"),
    ] + anisettePackageDeps,

    targets: [
        .target(
            name: "SideSign",
            dependencies: [
                .product(name: "libdeflate", package: "libdeflate"),
                .product(name: "Crypto", package: "swift-crypto"),
                "CodeSignKit",
                "GSACryptoKit"
            ] + anisetteTargetDeps,
            path: "Sources"
        ),
        .executableTarget(
            name: "SideSignCLI",
            dependencies: [
                "SideSign",
                "CodeSignKit",
                "GSACryptoKit",
                .product(name: "Crypto", package: "swift-crypto")
            ],
            path: "CLI"
        ),
        .testTarget(
            name: "SideSignTests",
            dependencies: [
                "SideSign",
                "CodeSignKit",
                "GSACryptoKit"
            ],
            path: "Tests/SideSignTests"
        )
    ],

    swiftLanguageModes: [.v6],
    cLanguageStandard: .gnu11
)
