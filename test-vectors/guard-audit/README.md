# guard-audit

What a guard writes in its audit trail for one decision, and where the trail
is, in every SDK (new in the next release). Every guard records each decision, allowed or
refused, before its answer goes back. The entry and the place come from the
Rust core (`core/vouch-core/src/guard_audit.rs`), so the bytes are the same in
every language.

- `generate.py` asks the core for each case and writes `vector.json`. Run it
  from the repository root: `PYTHONPATH=. python test-vectors/guard-audit/generate.py`
  (`--check` says whether `vector.json` is up to date).
- `vector.json` holds the cases.

## Entries

Each case in `entries` is a request to the core's `guard_audit` rule `entry`:
`now`, `policyId`, `call` and `decision`. `entry` is what it gives. `line` is
the first line of a trail that holds it, as the trail writer writes it (rule
`record`, or Python's `AuditTrail`), without its newline.

An entry never holds the call's arguments: a tool call says what its log may
show in `logResource`, and with no resource template that is null, so the
entry has no `resource`. A refusal's detail and note are never written. Text
from a caller is cut to 256 characters and kept on one line.

## Places

Each case in `places` is a request to the rule `place`: `policy` (JSON text),
`policyFile` (null here: the rules were given in code), `folder` (the current
folder) and `given` (the setting in code). `path`, `required`, `named` and
`policyId` are what it gives. `policyId` is null when the setting in code
turns recording off, because the policy is then not read.
