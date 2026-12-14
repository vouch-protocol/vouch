# Heartbeats and session chains

A credential says who an agent was when it signed. A heartbeat says it is still there. The agent sends a small signed heartbeat at every interval. A validator checks its signature, its place in the sequence and a chain of commit-and-reveal canary values, and answers with a short-lived session voucher. Trust decays with time and is renewed only by a live, in-order agent.

```python
import base64
import json
from datetime import datetime, timezone

import vouch
from vouch.autosign import resolve_signer
from vouch.credential import sign_session_voucher
from vouch.crypto import multikey
from vouch.heartbeat.lineage import AgentLineageStore
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.trust import compute_trust_at
from vouch.heartbeat.validator import HeartbeatValidator

agent = resolve_signer()

# A validator is an identity of its own. For a local trial, make a throwaway did:key.
keys = vouch.generate_identity()
raw = base64.urlsafe_b64decode(json.loads(keys.public_key_jwk)["x"] + "==")
validator_signer = vouch.Signer(
  private_key=keys.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
)
validator = HeartbeatValidator(
  validator_did=validator_signer.did, interval_seconds=60, max_missed_intervals=2
)

# The agent keeps its session chain on disk, so a restart continues where it left off.
session = HeartbeatSession(
  subject_did=agent.did, signer=agent, lineage_store=AgentLineageStore(agent.did)
)

now = datetime.now(timezone.utc)
session.record_action(b"read:calendar")              # what the agent did since the last beat
beat = session.build_request(now=now)
result = validator.validate(beat.to_dict())
voucher = sign_session_voucher(result.session_voucher, validator_signer)
print(result.ok, round(compute_trust_at(voucher, now), 2))
```

In production the agent sends `beat.to_dict()` to a validator over HTTPS (`HeartbeatScheduler` calls your send function at every interval, resends a lost heartbeat and keeps the latest voucher), and the validator is `vouch validator --policy vouch-policy.json` (`pip install "vouch-protocol[validator]"`). It reads what it accepts from `heartbeat.validator` in the policy. For a local trial, set `"heartbeat": {"validator": {"acceptAnyDidKey": true}}` and run `vouch validator --policy vouch-policy.json --dev --did did:web:localhost`. A guard that wants a live session for a consequence tier names its validators and the tier in the same file:

```json
{
  "heartbeat": { "trustedValidators": ["did:web:validator.example.com"] },
  "freshness": { "tiers": { "sensitive": { "requireSession": true, "trustThreshold": 0.8 } } }
}
```

Each new session names the one it follows, so a validator holds a chain per agent. Two sessions that follow the same session prove that a key was copied, and the validator freezes that key and shows a proof anyone can check. `vouch init` starts the chain at `genesis` when it makes an identity, `AgentLineageStore` keeps it on disk, and `session.start_new_session()` continues it. Running copies of one agent use replica identities, so each has its own chain under one grant.
