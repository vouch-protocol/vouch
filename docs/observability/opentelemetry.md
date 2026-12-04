# OpenTelemetry

**Applies to:** `vouch.telemetry` (Python), `telemetry.ts` (TypeScript SDK), `vouch-sidecar --otel-endpoint` (Go)
**Install:** `pip install "vouch-protocol[tracing]"` (Python 3.10 or later); in TypeScript, bring your own `@opentelemetry/api`

## Why

When an agent's call is refused, the first question is usually "why, and where?" A trace answers that. It shows the sign, the verify and the guard decision as steps in the same request, with the reason for any refusal.

So I added spans to Vouch Protocol's own operations. They are off until you turn them on.

## Turning it on

Python:

```python
import vouch.telemetry
vouch.telemetry.enable()                          # the global tracer provider
vouch.telemetry.enable(tracer_provider=provider)  # or your own
```

TypeScript:

```ts
import { trace } from '@opentelemetry/api';
import { enableTelemetry } from '@vouch-protocol-official/sdk';

enableTelemetry(trace.getTracer('my-service'));
```

The TypeScript SDK imports nothing from OpenTelemetry. It uses the tracer you hand it.

Go: the sidecar already sends one span per signing request with `--otel-endpoint` (or `OTEL_EXPORTER_OTLP_ENDPOINT`). Its spans use the same attribute names as below.

Without the call, nothing is imported and nothing is recorded. Each operation pays one check of a flag.

## What goes on a span, and what never does

A span carries what an operator needs to see a decision: who signed or was verified, the action's name, the credential's id, the proof suite, the decision, and the refusal reason.

A span never carries the call's arguments, the intent's resource, keys, proof values, or anything fetched from the network.

Refusal reasons are fixed words, with one safety step on top. Any DID inside a reason is replaced with `<did>`. Text in brackets, and anything after a reason code's colon, is dropped. So `voucher_unverified:no validator key supplied` becomes `voucher_unverified`. Anything that still does not look like a short plain sentence becomes `refused`.

The action's name goes on a span only when it is plain printable text of at most 160 characters. Anything else, such as a name with a line break in it or a very long one, is replaced with `<action>`. A caller picks the action name, and it should not be able to write extra lines or megabytes into your traces. The guard's log line follows the same rule: an action, issuer or detail that is not printable text is logged as `<unprintable>`, so one call is always one line.

For a refused call, the issuer DID is left off. Before verification it is only a claim, and anyone can claim anything. The guard's refusal detail goes on the span only when it is one of the fixed details. The detail of `untrusted issuer` is the claimed DID, so it is left off too.

## Seeing refusals from known partners

Sometimes you do want to know who was refused. Say a partner's agent starts failing after they rotate a key: "which partner?" is the first question.

You can name the partners you care about. When the guard refuses a credential whose claimed issuer is exactly one of those DIDs, the span carries it as `vouch.refusal.issuer`. Any other refused issuer is still left off, so a stranger cannot get their text into your traces by claiming a DID.

Python:

```python
vouch.telemetry.enable(
    tracer_provider=provider,
    record_refused_issuers=["did:web:partner.example.com", "did:key:z6Mk..."],
)
```

TypeScript:

```ts
enableTelemetry(trace.getTracer('my-service'), {
  recordRefusedIssuers: ['did:web:partner.example.com', 'did:key:z6Mk...'],
});
```

It is off by default (no DIDs named). Each call to `enable` or `enableTelemetry` replaces the list, and turning telemetry off forgets it. Every entry must be a DID of plain printable text, or the call is refused. The match is exact: no prefixes, no patterns.

The DID is still only a claim. A refused credential that names your partner may not come from your partner, so read the attribute as "a credential claiming to be this partner was refused".

A refusal does not mark the span as an error. Refusing is the protocol working. Only an operation that failed with an exception gets error status, with the exception's type name and nothing from its message.

## The spans

| Span | When | Python | TypeScript | Go sidecar |
|---|---|---|---|---|
| `vouch.sign` | a credential is issued | yes | yes | `POST /sign`, `POST /sign/hybrid` |
| `vouch.delegate` | a grant (an intent with a `delegatee`) is issued | yes | yes | |
| `vouch.verify` | a credential is verified | yes | yes | |
| `vouch.guard` | a guard decides a call | yes | yes | |
| `vouch.heartbeat` | a validator checks one heartbeat | yes | | |
| `vouch.voucher.verify` | a session voucher is checked | yes | yes | |

A guard's span has the verify span inside it.

## The attributes

This table is the one place the names are written down. The three SDKs use these names and no others.

| Attribute | Type | On | Meaning |
|---|---|---|---|
| `vouch.operation` | string | every span | `sign`, `delegate`, `verify`, `guard`, `heartbeat` or `voucher.verify` |
| `vouch.did` | string | sign, delegate: always. verify, guard, heartbeat, voucher: only when allowed | the signer's DID, or the verified issuer or agent |
| `vouch.intent.action` | string | sign, delegate, verify (allowed), guard | the action's name (a tool name, never its arguments), or `<action>` when it is not plain printable text of at most 160 characters |
| `vouch.credential.id` | string | sign, delegate, verify and guard (allowed) | the credential's `id` |
| `vouch.proof` | string | sign, delegate, verify (allowed) | `eddsa-jcs-2022`, or a proof set's suites joined with `+` |
| `vouch.decision` | string | verify, guard, heartbeat, voucher, Go sidecar | `allow` or `refuse` |
| `vouch.refusal.reason` | string | any refusal | the fixed reason, made safe as above |
| `vouch.refusal.detail` | string | guard refusals with a fixed detail | the fixed detail |
| `vouch.refusal.issuer` | string | guard refusals, only with `record_refused_issuers` / `recordRefusedIssuers` | the claimed issuer, when it is one of the partner DIDs you named |
| `vouch.delegation.delegatee` | string | delegate | the DID the grant is for |
| `vouch.guard.transport` | string | guard | `mcp`, `http`, `function`, `hasura`, `a2a` or `openai` |
| `vouch.guard.rule_id` | string | guard (allowed) | the policy rule that allowed the call |
| `vouch.guard.tier` | string | guard | the freshness tier the call asked for |
| `vouch.heartbeat.session_id` | string | heartbeat, voucher (allowed) | the heartbeat session |
| `vouch.heartbeat.interval_index` | int | heartbeat | the heartbeat's interval |
| `vouch.heartbeat.validator` | string | heartbeat | the validator's DID |

The Go sidecar also sets the standard `http.request.method`, `url.path` and `http.response.status_code`.

## The events

| Event | On | Attributes |
|---|---|---|
| `vouch.decision` | every span that decides | `vouch.decision`, and for a refusal `vouch.refusal.reason` (and `vouch.refusal.detail`) |
| `vouch.voucher.issued` | heartbeat | none |
| `vouch.heartbeat.equivocation` | heartbeat | none: the validator proved the agent's key is held twice and froze it |

## Testing it

Both SDKs are tested with OpenTelemetry's in-memory exporter: `tests/test_telemetry.py` and `packages/sdk-ts/tests/telemetry.test.ts`. The tests also check that the call's arguments, a secret in the resource and the proof value never appear on any span.

The versions used are exact releases: `opentelemetry-api` and `opentelemetry-sdk` 1.45.2 for Python, `@opentelemetry/api` 1.9.1 and `@opentelemetry/sdk-trace-base` 2.12.1 for the TypeScript tests.
