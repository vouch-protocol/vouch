# Heartbeat route vectors

The validator's nine web routes: method, path, headers and body in; status,
chosen headers and body out. The Python reference made `vector.json` with
`scripts/gen_heartbeat_vectors.py`, through its own web server. Python runs it
with `pytest tests/test_heartbeat_vectors.py`.

| Route | What it does |
|---|---|
| `GET /healthz` | What the validator says about itself |
| `POST /heartbeat` | Takes a heartbeat; answers with a signed voucher or the reasons |
| `GET /sessions/...` | One session's status |
| `GET /vouchers/...` | The latest voucher, with an ETag |
| `POST /revoke` | The operator revokes an agent |
| `POST /reset` | The operator resets a session, a key after a freeze, or authority records |
| `POST /authority-state` | Anyone pushes a newer authority state |
| `GET /equivocations/...` | The proofs that a key is held twice |
| `GET /lineage/...` | An agent's chain head and frozen keys |

## The shape of a case

- `settings` and `agentKeys`: as in `heartbeat-validator`.
- `server`: `signer` (the name of the validator's key in `keys`),
  `revokeToken` (the operator's token, or `null` for none), `allowedHosts`,
  `loopbackOnly`, and `revocation` (`memory`, or `unavailable` when revocation
  cannot be asked).
- Each step: `now`, then `request` (`method`, `path`, `headers`, and `body` as
  text or `null`), then `expect` (`status`, `body`, and the `etag` and
  `cache-control` headers when the answer has them).
- A very large body is written short, as `fill`: either `text` repeated
  `count` times, or the JSON object `json` with its member `list` set to
  `item` repeated `count` times, written with no spaces.

The requests go to the host `validator.example`. The operator's checks
(`isOperator` in the design) are the token in `revokeToken`.

## What is compared

The status, the body and the chosen headers, whole, except the paths a step
lists in `loose`. They are the parts made from a random voucher id: the id,
the proof value signed over it, and the ETag made from it. For those, check
that they are there, and that the proof verifies under the validator's key.

## Waiting cases

`waiting` lists cases that will be added after the change on branch
`fix/heartbeat-recovery` lands, by name, with what each one will show.

## Not in this file

The limit of refused pushes for each client (429) and TLS belong to the web
server around the validator.
