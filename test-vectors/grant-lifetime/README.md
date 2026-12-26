# Grant lifetime vectors

The cross-language contract for `credential.maxGrantLifetime`, the policy
option that limits how long a grant may last. Every implementation reads
`cases.json`, runs each case through its own check, and must name the same
grant.

| Language | Where it runs |
|---|---|
| Python | `pytest tests/test_grant_lifetime.py` (`vouch.policy.grant_too_long`) |
| TypeScript | `cd packages/sdk-ts && npx vitest run src/policy/grant-lifetime.test.ts` (`grantTooLong`) |
| Go | `cd go-sidecar && go test ./signer/ -run GrantLifetime` (`signer.GrantTooLong`) |

The loader errors for the option itself (out of bounds, not a duration) are in
`tests/policy_files/error_vectors.json`, which all three loaders already run.

## The shape of a case

```json
{
  "name": "short last grant under a long middle one",
  "limit": "7d",
  "windows": [
    ["2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z"],
    ["2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z"],
    ["2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z"]
  ],
  "expect": 1
}
```

- `limit`: the option as a policy file writes it, or `null` for no limit.
- `windows`: one `[validFrom, validUntil]` pair per grant, root first. `null`
  stands for a missing value.
- `expect`: the index of the first grant that lasts longer than the limit, or
  whose start or end is missing or not a protocol time. `null` when every grant
  keeps the limit. A grant that lasts exactly the limit keeps it.
