# Grant star vectors

What `delegate` does when a grant's resource holds a `*`. In a grant, `*` and
`**` are ordinary characters: a grant for `reports/**` would cover only that
text and never `reports/q3`. Wildcards belong in policy rules. A grant already
covers everything under its resource, so `delegate` refuses the grant and says
what to grant instead.

```
PYTHONPATH=. python test-vectors/grant-star/generate.py          # write it
PYTHONPATH=. python test-vectors/grant-star/generate.py --check  # is it up to date?
```

Each case is one `delegate` call with `resource`, in every language's own
`delegate`. `{"error": text}`: it fails with these words and makes no grant.
The .NET, Java, Swift and C++ SDKs pass on the core's error, which puts
`json error: ` before them. `{"granted": true}`: it makes the grant.

A resource that is a tool's arguments (a JSON object) keeps a `*` in a value
as it is.

| Language | Test |
|---|---|
| Python | `tests/test_grant_star_resource.py` |
| Rust core | `core/vouch-core/tests/interop_grant_star.rs` |
| TypeScript | `packages/sdk-ts/tests/grant-star.test.ts` |
| Go | `go-sidecar/signer/grant_star_test.go` |
| .NET | `sdks/dotnet/VouchCore.Tests/GrantStarTests.cs` |
| Java | `sdks/jvm/src/test/java/com/vouchprotocol/core/GrantStarTest.java` |
| Swift | `sdks/swift/Tests/VouchCoreTests/GrantStarTests.swift` |
| C++ | `sdks/cpp/test/grant_star_test.cpp` |
