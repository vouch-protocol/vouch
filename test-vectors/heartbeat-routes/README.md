# Heartbeat route vectors

The vitals service's nine web routes: method, path, headers and body in; status,
chosen headers and body out. The Python reference made `vector.json` with
`scripts/gen_heartbeat_vectors.py`, through its own web server. Python runs it
with `pytest tests/test_heartbeat_vectors.py`.

| Route | What it does |
|---|---|
| `GET /healthz` | What the vitals service says about itself |
| `POST /heartbeat` | Takes a heartbeat; answers with a signed live pass or the reasons |
| `GET /sessions/...` | One session's status |
| `GET /live-passes/...` | The latest live pass, with an ETag |
| `POST /revoke` | The operator revokes an agent |
| `POST /reset` | The operator resets a session, a key after a freeze, or authority records |
| `POST /authority-state` | Anyone pushes a newer authority state |
| `GET /equivocations/...` | The proofs that a key is held twice |
| `GET /lineage/...` | An agent's chain head and frozen keys |

## The shape of a case

- `settings` and `agentKeys`: as in `heartbeat-vitals`.
- `server`: `signer` (the name of the vitals service's key in `keys`),
  `revokeToken` (the operator's token, or `null` for none), `allowedHosts`,
  `loopbackOnly`, and `revocation` (`memory`, or `unavailable` when revocation
  cannot be asked).
- Each step: `now`, then `request` (`method`, `path`, `headers`, and `body` as
  text or `null`), then `expect` (`status`, `body`, and the `etag` and
  `cache-control` headers when the answer has them).
- A very large body is written short, as `fill`: either `text` repeated
  `count` times, or the JSON object `json` with its member `list` set to
  `item` repeated `count` times, written with no spaces.

The requests go to the host `vitals.example`. The operator check is the
token in `revokeToken`: `POST /revoke` and `POST /reset` ask for it before
they look at the body.

## What is compared

The status, the body and the chosen headers, whole, except the paths a step
lists in `loose`. They are the parts made from a random live pass id: the id,
the proof value signed over it, and the ETag made from it. For those, check
that they are there, and that the proof verifies under the vitals service's key.

## Not in this file

The limit of refused pushes for each client (429) and TLS belong to the web
server around the vitals service.
