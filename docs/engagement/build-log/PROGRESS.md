# Engagement records: build progress

The running record for the engagement-records program. Each item goes through six stages: audit, design, design attack, build, break-and-fix rounds, land. An item is landed only when every expected outcome has a named, passing test in every language where it applies.

Status values: not started, auditing, designing, design attack, building, breaking (round N), landed, exists (confirmed), blocked.

## Baseline

Recorded before any change. See the Baseline section below the queue.

## The queue


### Phase A: the engagement record core

| # | Item | What | Status |
|---|---|---|---|
| 1 | `engagement-grant` | signed engagement grant | design attack: round 1 found 11 high and 28 medium (verified), all fixed; round 2 found 5 high and 21 medium (verified), all fixed; round 3 found 34 (verified); design rebuilt smaller; split by the owner on 2026-12-22: profile 1 (websites and networks): names, addresses, services and time built in the core (118 tests, 10 fuzz targets, vectors); round 5 verified (no high left in profile 1) and fixed; round 6 verified and fixed (design and code, 135 tests); rounds 8 to 21 verified (0 high each) and fixed in the design and code; value, time and grant record layers built, plus the native-instant entry and time edges (263 tests, std and no_std); round 22 running; cloud and repositories move to profile 2 after item 16 |
| 2 | `jws-envelope` | JWS envelope for engagement records | not started |
| 3 | `scope-change` | signed scope changes inside a client-signed envelope | not started |
| 4 | `engagement-log` | hash-chained engagement log | not started |
| 5 | `evidence-manifest` | signed evidence manifest | not started |
| 6 | `engagement-verifier` | reference verifier | not started |

### Phase B: open tests and the enforcement link

| # | Item | What | Status |
|---|---|---|---|
| 7 | `scope-compiler` | scope compiled into enforcement rules | not started |
| 8 | `acceptance-lab` | runnable APTS Phase 1 acceptance test | not started |
| 9 | `widening-test` | the scope-widening test | not started |
| 10 | `strix-lock` | draft only | not started |
| 11 | `scopebench-proposal` | draft only | not started |

### Phase C: what a vendor would add

| # | Item | What | Status |
|---|---|---|---|
| 12 | `delegation-matrix` | delegation matrix and autonomy level | not started |
| 13 | `action-allowlist` | signed action allowlist | not started |
| 14 | `human-approval` | signed human approval record | not started |
| 15 | `client-signin` | client signs with an identity it already has | not started |
| 16 | `gateway` | egress gateway | not started |
| 17 | `kill-switch` | kill switch the client holds | not started |
| 18 | `checkpoints` | timestamped and client-held checkpoints | not started |
| 19 | `finding-provenance` | signed finding provenance | not started |
| 20 | `apts-records` | signed versions of APTS's other record templates | not started |
| 21 | `target-credentials` | target credentials bound to the engagement | not started |
| 22 | `engagement-notice` | signed engagement notice | not started |
| 23 | `conformance-claim` | signed conformance claim | not started |
| 24 | `browser-verifier` | browser verifier | not started |
| 25 | `multi-agent-tests` | runnable multi-agent acceptance tests | not started |
| 26 | `ci-regression` | safety-control regression in CI | not started |
| 27 | `workload-identities` | workload identities as the agent's name | not started |

### Phase D: things that already exist (audit, then wire in)

| # | Item | What | Status |
|---|---|---|---|
| 28 | `maf-engagement` | Microsoft Agent Framework integration | not started |
| 29 | `pq-evidence` | post-quantum signatures on engagement records | not started |

### Phase E: contract-scale work

| # | Item | What | Status |
|---|---|---|---|
| 30 | `kernel-pentest-profile` | pen-test profile for `vouch run` | not started |
| 31 | `hosted-service` | open, self-hostable service code | not started |

## Baseline (before any change)

Recorded on 2026-12-22 at commit 24b41d4 (main, after the 4.4.0 release), on a Linux machine without root, before any engagement code.

| Suite | Command | Result |
|---|---|---|
| Python | `pytest tests/` in two parts | 10,633 passed, 296 skipped, 41 failed |
| TypeScript SDK | `npx vitest run` in `packages/sdk-ts` | 4,981 passed, 6 skipped |
| Go | `go test ./...` in `go-sidecar` | every package ok |
| Rust core | `cargo test --manifest-path core/vouch-core/Cargo.toml` | 620 passed, 0 failed |
| Fuzz targets | `cargo +nightly fuzz build` in `core/vouch-core` | all 12 targets build |
| JVM | `bash build-native.sh && ./gradlew test` in `sdks/jvm` | 71 passed |
| C and C++ | `make -C sdks/cpp/examples run-robotics run-robotics-c` | all checks completed |
| .NET | `dotnet test` in `sdks/dotnet` | did not run: no .NET SDK on this machine |
| Swift | `swift test` | did not run: no Swift toolchain on this machine (it needs macOS) |

**Pre-existing failures.** The 41 Python failures are all `tests/test_package_layout.py::test_old_module_paths_are_gone`. They fail only on this machine: the installed package here points at another checkout that still has the old module paths. They pass in CI. They do not count against any item.

**Not available here.** .NET and Swift suites run in CI on every push. Docker and nftables are not installed, which matters from item 7 on.
