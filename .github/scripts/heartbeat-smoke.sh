#!/usr/bin/env bash
# Start the vitals service image tagged heartbeat-check, send it one signed
# heartbeat and check the live pass.
set -e

# With no agent named, the default command must refuse to start.
if docker run --rm heartbeat-check; then
  echo "the vitals service started with no agent named" >&2
  exit 1
fi
# A policy that accepts heartbeats from any did:key agent.
mkdir -p "$RUNNER_TEMP/heartbeat-policy"
echo '{"version": 1, "heartbeat": {"vitalsService": {"acceptAnyDidKey": true}}}' \
  > "$RUNNER_TEMP/heartbeat-policy/vouch-policy.json"
# The vitals service refuses a policy file other users can change, so it
# belongs to root and only root can write it.
chmod 755 "$RUNNER_TEMP/heartbeat-policy"
chmod 644 "$RUNNER_TEMP/heartbeat-policy/vouch-policy.json"
sudo chown -R 0:0 "$RUNNER_TEMP/heartbeat-policy"
# The agent: a did:key with both keys. It is made before the service starts,
# because the service must be told the agent's ML-DSA key (--mldsa-key
# DID=KEY). Its identity file comes out as text, for use in the service's
# container.
docker run --rm -i --entrypoint python heartbeat-check - > "$RUNNER_TEMP/agent.json" <<'PY'
import json, os, tempfile
from vouch import Signer, generate_identity
from vouch.keys import KeyManager
folder = tempfile.mkdtemp()
identity = generate_identity()
KeyManager(key_dir=folder).save_identity(identity, plain=True)
(name,) = os.listdir(folder)
with open(os.path.join(folder, name)) as f:
    text = f.read()
line = f"{identity.did}={Signer.from_keypair(identity).public_key_mldsa_multikey()}"
print(json.dumps({"line": line, "file": text}))
PY
agent_line=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["line"])' "$RUNNER_TEMP/agent.json")
agent_file=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["file"])' "$RUNNER_TEMP/agent.json")
docker run -d --name heartbeat-check -p 127.0.0.1:8088:8088 \
  -v "$RUNNER_TEMP/heartbeat-policy:/etc/vouch:ro" heartbeat-check \
  --host 0.0.0.0 --create-identity --mldsa-key "$agent_line"
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8088/healthz; then break; fi
  sleep 1
done
docker logs heartbeat-check
curl -fsS http://127.0.0.1:8088/healthz | grep -q '"vitals":"did:key:'
# The service's own ML-DSA key, from the line it prints when it starts.
vitals_mldsa=$(docker logs heartbeat-check 2>/dev/null | python3 -c '
import json, sys
for line in sys.stdin:
    try:
        said = json.loads(line)
    except ValueError:
        continue
    if isinstance(said, dict) and said.get("msg") == "vitals service listening":
        print(said["mldsaKey"])
')
test -n "$vitals_mldsa"
# A did:key agent sends one signed heartbeat naming the vitals service. The
# live pass that comes back must verify with the key of the vitals service's
# own did:key.
docker exec -i -e AGENT_FILE="$agent_file" -e VITALS_MLDSA="$vitals_mldsa" heartbeat-check python - <<'EOF'
import json
import os
import tempfile
import urllib.error
import urllib.request

from vouch import Signer
from vouch.keys import load_identity_file
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.live_pass import verify_live_pass

URL = "http://127.0.0.1:8088"
with urllib.request.urlopen(URL + "/healthz", timeout=10) as response:
    vitals = json.load(response)["vitals"]
path = os.path.join(tempfile.mkdtemp(), "agent.json")
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, os.environ["AGENT_FILE"].encode())
os.close(fd)
agent = Signer.from_keypair(load_identity_file(path))
session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=vitals)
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
ok, reason = verify_live_pass(
    body["livePass"], vitals[len("did:key:") :], mldsa_public_key=os.environ["VITALS_MLDSA"]
)
assert ok, reason
print("the live pass from", vitals, "verifies")
EOF
docker rm -f heartbeat-check
