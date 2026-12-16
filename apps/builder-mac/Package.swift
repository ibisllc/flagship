// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "FlagshipBuilder",
    platforms: [
        .macOS("15.0")
    ],
    products: [
        .executable(name: "FlagshipBuilder", targets: ["FlagshipBuilder"]),
        .executable(name: "FlagshipBuilderHelper", targets: ["FlagshipBuilderHelper"]),
        .library(name: "FlagshipBuilderCore", targets: ["FlagshipBuilderCore"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "FlagshipBuilderCore",
            path: "Sources/FlagshipBuilderCore",
            resources: [
                // The single canonical preseed/user-data generator, run via
                // JavaScriptCore. GENERATED — a verbatim copy of
                // packages/flagship-builder/engine/preseed-engine.js. Must stay in
                // sync; PreseedEngineTests asserts byte-identity against the
                // canonical source AND against the shared Node golden vectors.
                .copy("Resources/preseed-engine.js"),
                // The recipe trust-chain verifier (pq-suites.md §31.9), also a verbatim copy of
                // packages/flagship-builder/engine/recipe-verify.js; RecipeChainTests checks it.
                .copy("Resources/recipe-verify.js")
            ]
        ),
        .executableTarget(
            name: "FlagshipBuilder",
            dependencies: ["FlagshipBuilderCore"],
            path: "Sources/FlagshipBuilder"
        ),
        .executableTarget(
            name: "FlagshipBuilderHelper",
            dependencies: ["FlagshipBuilderCore"],
            path: "Sources/FlagshipBuilderHelper"
        ),
        .testTarget(
            name: "FlagshipBuilderTests",
            dependencies: ["FlagshipBuilderCore"],
            path: "Tests/FlagshipBuilderTests",
            resources: [
                // Shared cross-platform golden vectors (Node-produced). The
                // engine test asserts JavaScriptCore reproduces these exactly.
                .copy("Resources/preseed-vectors.json"),
                // qemu-img-written qcow2 images (compressed v3 split in two
                // parts, plain v2 with 4 KiB clusters) for Qcow2ExpanderTests.
                .copy("Resources/qcow2"),
                // A browser-made recipe under test roots (packages/flagship-builder/tests/loadBlobChain.test.ts).
                .copy("Resources/recipe-chain.json")
            ]
        )
    ]
)
