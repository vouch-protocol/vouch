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

Refusal reasons are fixed words, with one safety step on top. Any DID inside a reason is replaced with `<did>`. Text in brackets, and anything after a reason code's colon, is dropped. So `live_pass_unverified:no vitals key supplied` becomes `live_pass_unverified`. Anything that still does not look like a short plain sentence becomes `refused`.

The action's name goes on a span only when it is plain printable text of at most 160 characters. Anything else, such as a name with a line break in it or a very long one, is replaced with `<action>`. The same goes for every other text on a span: a DID that is not plain text is `<did>`, a credential id `<credential>`, a session id `<session>`.

### A refused call

Traces never show text a caller chose on a refused call. The caller picks the tool name, the action and the resource, and may write a DID or anything else there. So on a refused call:

- The action is always `<action>`. The span still says which guard refused it, and why.
- The issuer DID is left off. Before verification it is only a claim, and anyone can claim anything.
- The credential id and the session id are left off. A refused heartbeat shows its reason, and not the interval, the agent or the session it claims.
- The guard's refusal detail goes on the span only when it is one of the fixed details. The detail of `untrusted issuer` is the claimed DID, so it is left off too.

The guard's log line follows the same rule. For a refused call, the claimed issuer, the action (the tool name) and the resource are each shown as a short digest: `sha256:` and the first 16 hex digits of the SHA-256 of the text. The same text always gives the same digest, so you can still see that one caller keeps trying the same thing. To check a guess, work out its digest:

```
printf '%s' 'read_file' | sha256sum | cut -c1-16
```

An issuer your policy names (in `trust.issuers`, `trust.keys` or `trust.roots`) is your own text, so the line shows it as written. The detail in brackets and the note in square brackets are in fixed words too:

- A detail that would repeat the caller's text is left out or said in fixed words. `untrusted issuer` shows no detail (the issuer's digest is already on the line), or `(with no grant from a trusted root)`. A claimed intent that differs from the call shows `(intent.action differs)` or `(intent.target differs)`.
- A note shows a code, an error's type name or a count as written, such as `[grant_epoch_stale:link=1,grant=3,current=4]`. A grant whose epoch is ahead of the one the guard knows shows the guard's own number only, such as `[grant_epoch_ahead:link=1,current=4]`. Any other part of a note, such as a URL, is a digest.

For example, from a guarded MCP server whose policy names the agent:

```
ALLOW  did:key:z6Mkt8AJ...  read_file  reports/q3.txt args=sha256:8eaed9be67cd4415
DENY   did:key:z6Mkt8AJ...  sha256:c9f8123bd2726fc2  sha256:01bfcb1bdc4d00ce args=sha256:4517fe3264c7cc74  resource outside scope
DENY   -  sha256:c9f8123bd2726fc2  sha256:5f896c8de32d4a15 args=sha256:8eaed9be67cd4415  no credential
```

Here `sha256:c9f8123bd2726fc2` is `read_file` and `sha256:01bfcb1bdc4d00ce` is `secrets/keys.txt`. On an MCP server or a guarded function, the digest of the call's arguments (`args=sha256:...`) follows the resource's digest, as on an allowed line. It is a digest already, so it shows none of the arguments.

The line for an allowed call shows the resource as written, and on an MCP server or a guarded function the arguments' digest after it. Each line is one line: text that is not printable is logged as `<unprintable>`, and a resource longer than 300 characters is cut.

Python, the TypeScript SDK, the TypeScript MCP guard and the Go guard write the same digest for the same text. The Go sidecar's `refused` log line does the same for the action. It gives the reason in fixed words, as on a span: a reason that would repeat the caller's words, such as the name of an unknown field, shows only its fixed first words (`unknown field in the request`), or `refused`.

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

A refusal does not mark the span as an error. Refusing is the protocol working. Only an operation that failed gets error status. In Python and TypeScript that is one that raised or threw: `error.type` is the error's type name, and nothing from its message goes on the span. So a signing that fails shows up as a `vouch.sign` or `vouch.delegate` span with error status. In the Go sidecar it is a signing request that failed in the sidecar itself (status 500 or above): `error.type` is the status code, such as `500`.

## The spans

| Span | When | Python | TypeScript | Go sidecar |
|---|---|---|---|---|
| `vouch.sign` | a credential is issued | yes | yes | `POST /sign`, `POST /sign/hybrid` |
| `vouch.delegate` | a grant (an intent with a `delegatee`) is issued | yes | yes | |
| `vouch.verify` | a credential is verified | yes | yes | |
| `vouch.guard` | a guard decides a call | yes | yes | |
| `vouch.heartbeat` | a vitals service checks one heartbeat | yes | | |
| `vouch.live_pass.verify` | a live pass is checked | yes | yes | |

A guard checks the credential inside its own span and opens no `vouch.verify` span. So each guarded call gives one span, and a refused call shows only what the guard span shows.

## The attributes

This table is the one place the names are written down. The three SDKs use these names and no others.

| Attribute | Type | On | Meaning |
|---|---|---|---|
| `vouch.operation` | string | every span | `sign`, `delegate`, `verify`, `guard`, `heartbeat` or `live_pass.verify` |
| `vouch.did` | string | sign, delegate: always. verify, guard, heartbeat, live pass: only when allowed | the signer's DID, or the verified issuer or agent, or `<did>` when it is not plain printable text of at most 160 characters |
| `vouch.intent.action` | string | sign, delegate, verify (allowed), guard, Go sidecar | the action's name (a tool name, never its arguments), or `<action>` when it is not plain printable text of at most 160 characters. Always `<action>` on a refused guard call, a refused Go sidecar request, and a sign or delegate that failed |
| `vouch.credential.id` | string | sign, delegate, verify and guard (allowed) | the credential's `id`, or `<credential>` when it is not plain printable text of at most 160 characters |
| `vouch.proof` | string | sign, delegate, verify (allowed) | `eddsa-jcs-2022`, or a proof set's suites joined with `+` |
| `vouch.decision` | string | verify, guard, heartbeat, live pass, Go sidecar | `allow` or `refuse` |
| `vouch.refusal.reason` | string | any refusal, Go sidecar too | the fixed reason, made safe as above |
| `vouch.refusal.detail` | string | guard refusals with a fixed detail | the fixed detail |
| `vouch.refusal.issuer` | string | guard refusals, only with `record_refused_issuers` / `recordRefusedIssuers` | the claimed issuer, when it is one of the partner DIDs you named |
| `vouch.delegation.delegatee` | string | delegate | the DID the grant is for, or `<did>` when it is not plain printable text of at most 160 characters or the grant failed to sign |
| `vouch.guard.transport` | string | guard | `mcp`, `http`, `function`, `hasura`, `a2a` or `openai`, or `<transport>` when it is not plain printable text of at most 160 characters |
| `vouch.guard.rule_id` | string | guard (allowed) | the policy rule that allowed the call, or `<rule>` when it is not plain printable text of at most 160 characters |
| `vouch.guard.tier` | string | guard | the freshness tier the call asked for, or `<tier>` when it is not plain printable text of at most 160 characters |
| `vouch.heartbeat.session_id` | string | heartbeat and live pass (allowed) | the heartbeat session, or `<session>` when it is not plain printable text of at most 160 characters |
| `vouch.heartbeat.interval_index` | int | heartbeat (allowed) | the heartbeat's interval |
| `vouch.heartbeat.vitals` | string | heartbeat | the vitals service's DID |

The Go sidecar also sets the standard `http.request.method`, `url.path` and `http.response.status_code`, and `error.type` (the status code) when a signing request failed in the sidecar. The method is one of the standard HTTP methods, or `_OTHER` for any other.

## The events

| Event | On | Attributes |
|---|---|---|
| `vouch.decision` | every span that decides | `vouch.decision`, and for a refusal `vouch.refusal.reason` (and `vouch.refusal.detail`) |
| `vouch.live_pass.issued` | heartbeat | none |
| `vouch.heartbeat.equivocation` | heartbeat | none: the vitals service proved the agent's key is held twice and froze it |

## Testing it

Both SDKs are tested with OpenTelemetry's in-memory exporter: `tests/test_telemetry.py` and `packages/sdk-ts/tests/telemetry.test.ts`. The tests also check that the call's arguments, a secret in the resource and the proof value never appear on any span, and that a refused call whose tool name, action or resource is a DID or other chosen text puts none of it on a span. The Go sidecar's spans are tested against a stand-in collector in `go-sidecar/cmd/vouch-sidecar/telemetry_test.go`.

The log lines for a refused call are tested in `tests/test_guard_log_caller_text.py`, `packages/sdk-ts/tests/guard-log.test.ts`, `packages/vouch-mcp-ts/src/refused-log.test.ts`, `go-sidecar/signer/guard_test.go`, `go-sidecar/signer/guard_log_test.go` and `go-sidecar/signer/guard_log_spiffe_test.go`.

The versions used are exact releases: `opentelemetry-api` and `opentelemetry-sdk` 1.45.2 for Python, `@opentelemetry/api` 1.9.1 and `@opentelemetry/sdk-trace-base` 2.12.1 for the TypeScript tests.
