// swift-tools-version:5.7
import PackageDescription

// VouchCore: the Vouch Protocol Swift SDK.
//
// A thin, idiomatic layer over the UniFFI bindings to the canonical Rust core
// (`vouch-core`), so iOS and macOS verify credentials with the exact same bytes
// as every other platform. The native code ships as an XCFramework built by
// `build-xcframework.sh`; the generated UniFFI binding (`vouch_core.swift`)
// imports its `vouch_coreFFI` module.
let package = Package(
    name: "VouchCore",
    platforms: [
        .iOS(.v13),
        .macOS(.v12),
    ],
    products: [
        .library(name: "VouchCore", targets: ["VouchCore"]),
    ],
    targets: [
        // The compiled Rust core + the C FFI module header, built locally by
        // build-xcframework.sh (run on macOS or CI). The hosted release below is
        // produced by .github/workflows/swift-xcframework.yml, so consumers need
        // no local Mac. To rebuild locally, swap back to a `path:` binaryTarget.
        .binaryTarget(
            name: "vouch_coreFFI",
            url: "https://github.com/vouch-protocol/vouch/releases/download/swift-v5.1.1/vouch_coreFFI.xcframework.zip",
            checksum: "3ac5ca57cd76438e9ceae2d2cf265e44252d6c44f22c08b45a054c161a817ec7"
        ),
        .target(
            name: "VouchCore",
            dependencies: ["vouch_coreFFI"],
            path: "Sources/VouchCore",
            // The core keeps a saved identity's lock in the macOS Keychain,
            // through Apple's Security framework, so an app that links the
            // static core links these too.
            linkerSettings: [
                .linkedFramework("Security", .when(platforms: [.macOS])),
                .linkedFramework("CoreFoundation", .when(platforms: [.macOS])),
            ]
        ),
        .testTarget(
            name: "VouchCoreTests",
            dependencies: ["VouchCore"],
            path: "Tests/VouchCoreTests",
            // The shared cross-language robotics interop fixture, bundled so the
            // curated-robotics interop tests load it via Bundle.module. The file
            // is a symlink to the canonical test-vectors/robotics/vector.json.
            // flat.json links test-vectors/delegation-chain/flat.json the same way,
            // composite-refusal.json links test-vectors/hybrid-eddsa-mldsa44/vector.json,
            // slhdsa128.json links test-vectors/slhdsa128-jcs-2024/vector.json,
            // all-suites.json links test-vectors/proof-set/all-suites.json,
            // proof-set-issuer.json links test-vectors/proof-set/issuer.json,
            // exact-numbers.json links test-vectors/exact-numbers/vector.json,
            // names.json links test-vectors/names/names.json,
            // identity-chain-pins.json links test-vectors/identity-chain-pins/vector.json,
            // agent-verify.json links test-vectors/agent-verify/vector.json,
            // revoked-list-edit.json links test-vectors/revoked-list-edit/vector.json,
            // replica-identity.json links test-vectors/replica-identity/vector.json,
            // live-cosign.json links test-vectors/live-cosign/vector.json,
            // delegatee-keys.json links test-vectors/delegatee-keys/vector.json,
            // did-webvh.json links test-vectors/did-webvh/vector.json,
            // guard-audit.json links test-vectors/guard-audit/vector.json,
            // heartbeat-vitals.json, heartbeat-vitals-random.json and
            // heartbeat-vitals-both-signatures.json link vector.json,
            // random.json and both-signatures.json in test-vectors/heartbeat-vitals,
            // heartbeat-agent.json links test-vectors/heartbeat-agent/vector.json,
            // budget.json links test-vectors/limits/budget.json,
            // reputation.json links test-vectors/reputation/vector.json,
            // governor.json links test-vectors/governor/vector.json,
            // pacing.json links test-vectors/pacing/vector.json, each
            // pacing-<part>.json links test-vectors/pacing/<part>.json,
            // gemini-robotics.json links test-vectors/gemini-robotics/vector.json,
            // gemini-robotics-declarations.json links
            // test-vectors/gemini-robotics/declarations.json and
            // job-<name>.json links test-vectors/job/<name>.json (wire, suggest,
            // text, counter and edge). job-pass.json links
            // test-vectors/job/job-pass.json and job-session-proof.json links
            // test-vectors/job/session-proof.json.
            resources: [
                .process("Resources/vector.json"),
                .process("Resources/flat.json"),
                .process("Resources/composite-refusal.json"),
                .process("Resources/slhdsa128.json"),
                .process("Resources/all-suites.json"),
                .process("Resources/proof-set-issuer.json"),
                .process("Resources/exact-numbers.json"),
                .process("Resources/names.json"),
                .process("Resources/agent-verify.json"),
                .process("Resources/revoked-list-edit.json"),
                .process("Resources/guard-audit.json"),
                .process("Resources/trust-wrappers.json"),
                .process("Resources/time.json"),
                .process("Resources/attenuation.json"),
                .process("Resources/root-of-trust.json"),
                .process("Resources/identity-chain-pins.json"),
                .process("Resources/status-list.json"),
                .process("Resources/replica-identity.json"),
                .process("Resources/live-cosign.json"),
                .process("Resources/delegatee-keys.json"),
                .process("Resources/did-webvh.json"),
                .process("Resources/mt-vec1.json"),
                .process("Resources/mt-vec2.json"),
                .process("Resources/heartbeat-vitals.json"),
                .process("Resources/heartbeat-vitals-random.json"),
                .process("Resources/heartbeat-vitals-both-signatures.json"),
                .process("Resources/heartbeat-agent.json"),
                .process("Resources/budget.json"),
                .process("Resources/reputation.json"),
                .process("Resources/governor.json"),
                .process("Resources/pacing.json"),
                .process("Resources/pacing-ordering.json"),
                .process("Resources/pacing-recursion.json"),
                .process("Resources/pacing-fuse.json"),
                .process("Resources/pacing-dissent.json"),
                .process("Resources/pacing-prereg.json"),
                .process("Resources/pacing-redline.json"),
                .process("Resources/pacing-disclosure.json"),
                .process("Resources/pacing-oversight.json"),
                .process("Resources/pacing-custody.json"),
                .process("Resources/pacing-restraint.json"),
                .process("Resources/gemini-robotics.json"),
                .process("Resources/gemini-robotics-declarations.json"),
                .process("Resources/job-wire.json"),
                .process("Resources/job-suggest.json"),
                .process("Resources/job-text.json"),
                .process("Resources/job-counter.json"),
                .process("Resources/job-edge.json"),
                .process("Resources/job-pass.json"),
                .process("Resources/job-session-proof.json"),
            ]
        ),
    ]
)
