#!/usr/bin/env bash
# Start the validator image tagged heartbeat-check, send it one signed
# heartbeat and check the voucher.
set -e

# With no agent named, the default command must refuse to start.
if docker run --rm heartbeat-check; then
  echo "the validator started with no agent named" >&2
  exit 1
fi
# A policy that accepts heartbeats from any did:key agent.
mkdir -p "$RUNNER_TEMP/heartbeat-policy"
echo '{"version": 1, "heartbeat": {"validator": {"acceptAnyDidKey": true}}}' \
  > "$RUNNER_TEMP/heartbeat-policy/vouch-policy.json"
# The validator refuses a policy file other users can change, so it
# belongs to root and only root can write it.
chmod 755 "$RUNNER_TEMP/heartbeat-policy"
chmod 644 "$RUNNER_TEMP/heartbeat-policy/vouch-policy.json"
sudo chown -R 0:0 "$RUNNER_TEMP/heartbeat-policy"
docker run -d --name heartbeat-check -p 127.0.0.1:8088:8088 \
  -v "$RUNNER_TEMP/heartbeat-policy:/etc/vouch:ro" heartbeat-check \
  --host 0.0.0.0 --create-identity
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8088/healthz; then break; fi
  sleep 1
done
docker logs heartbeat-check
curl -fsS http://127.0.0.1:8088/healthz | grep -q '"validator":"did:key:'
# A did:key agent sends one signed heartbeat naming the validator. The
# voucher that comes back must verify with the key of the validator's
# own did:key.
docker exec -i heartbeat-check python - <<'EOF'
import json
import urllib.error
import urllib.request

from vouch import Signer, generate_identity
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.voucher import verify_session_voucher

URL = "http://127.0.0.1:8088"
with urllib.request.urlopen(URL + "/healthz", timeout=10) as response:
    validator = json.load(response)["validator"]
identity = generate_identity()
agent = Signer(private_key=identity.private_key_jwk, did=identity.did)
session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=validator)
beat = session.build_request().to_dict()
request = urllib.request.Request(
    URL + "/heartbeat",
    data=json.dumps(beat).encode(),
    headers={"Content-Type": "application/json"},
)
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        body = json.load(response)
except urllib.error.HTTPError as refused:
    raise SystemExit(f"refused {refused.code}: {refused.read().decode()}")
assert body["ok"] is True, body
ok, reason = verify_session_voucher(body["session_voucher"], validator[len("did:key:") :])
assert ok, reason
print("the voucher from", validator, "verifies")
EOF
docker rm -f heartbeat-check
