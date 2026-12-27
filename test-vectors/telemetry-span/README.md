# Telemetry span vectors

What a Vouch Protocol SDK may put on a trace, and in which words. The names are
in `docs/observability/opentelemetry.md`. The Python SDK (`vouch/telemetry.py`)
made the file:

```
PYTHONPATH=. python test-vectors/telemetry-span/generate.py          # write it
PYTHONPATH=. python test-vectors/telemetry-span/generate.py --check  # is it up to date?
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_guard_extra_vectors.py -k span` |
| TypeScript | `cd packages/sdk-ts && npx vitest run tests/telemetry-span-vector.test.ts` |

## The words

| List | What it says |
|---|---|
| `reasons` | How the text of a refusal goes on a span (`shown`). |
| `details` | How a guard's `detail` goes on its span. Null: it does not. |
| `texts` | How a text the caller chose goes on a span: as an action, and as another text, with `<session>` in its place when it cannot be shown. Null: nothing goes on. |
| `suites` | The proof suites of a credential, as one text. Null: none can be shown. |
| `partners` | A list of partners to name when they are refused, and whether it is taken. |

## spans

Each case has a `kind` and what happened, and `span` is the whole span: its
`name`, its `attributes` and its `events`. There is nothing else on it.

| `kind` | What it has |
|---|---|
| `guard` | `decision` (as in `guard-decision`), `call` (`action`, and `tier` when the call names one), `transport`, and maybe `recordRefusedIssuers`: the partners to name. |
| `sign`, `delegate` | `did`, `intent` and the signed `credential`. It is `delegate` when the intent has a `delegatee`. |
| `verify` | `credential` as text, `trustedRoots` and `now`, and what the check says: `valid` and `reason`. |
| `live_pass.verify` | `live_pass`, `vitalsKey` and `now`, and what the check says: `valid` and `reason`. |
