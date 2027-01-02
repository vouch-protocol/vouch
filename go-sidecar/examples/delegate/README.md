# Hand a smaller permission to a second agent

This example makes two identities in memory. The first agent may read all of `reports`, and hands the second a grant for `reports/q3` only with `AgentIdentity.Delegate`. The second agent signs an action under that grant, and `signer.VerifyDelegatedChain` checks the handed-over chain.

Run the commands below from `go-sidecar`. Build the native core once first:

```sh
bash build-native.sh
go run ./examples/delegate
```

It prints one allowed and one refused result:

```text
allowed: the helper may read reports/q3 on files
refused: Delegation violates resource-narrowing rule: child resource 'reports' is not a sub-resource of parent 'reports/q3'. You asked to sign for 'reports', and the grant you sign under covers only 'reports/q3'. Sign for a resource inside the grant, or ask whoever gave you the grant for a wider one
```

The refusal comes from `Sign`: the second agent cannot sign for a resource wider than its grant.

A grant covers everything under its resource, so all reports is written `reports`. `*` has no special meaning in a grant, and `Delegate` refuses `reports/*`.
