#!/usr/bin/env bash
# Fresh-install journey, command line: what a new user types after
# `pip install vouch-protocol`, in an empty home folder.
#
#   bash cli_journey.sh            # uses `vouch` on PATH
#   VOUCH_CLI="python -m vouch.cli" bash cli_journey.sh
#   JOURNEY_SIDECAR=0 bash cli_journey.sh    # skip the sidecar download
#
# init, whoami, sign, verify, tamper refused, delegate, sign under the grant,
# verify with the root trusted, out-of-grant refused, then `vouch sidecar`
# downloads the release binary (checked against its SHA-256), runs it, signs
# through it, and the CLI verifies what it signed. Exits 1 on the first
# answer a user would not expect. Taken from the demo guide's CLI check.
set -uo pipefail

VOUCH=${VOUCH_CLI:-vouch}
PY=${PYTHON:-python}
WORK=$(mktemp -d)
export HOME="$WORK/home"
mkdir -p "$HOME"
cd "$WORK" || exit 1
fail() { echo "!! $*"; exit 1; }
step() { echo "== $*"; }
lead() { VOUCH_DIR="$WORK/lead" $VOUCH "$@"; }
helper() { VOUCH_DIR="$WORK/helper" $VOUCH "$@"; }
jsonget() { $PY -c "import json,sys; print(json.load(open(sys.argv[1]))$2)" "$1"; }

step "init and whoami"
lead init --yes > init.log 2>&1 || { cat init.log; fail "vouch init"; }
LEAD_DID=$(lead whoami 2>/dev/null | grep -o 'did:[a-z]*:[A-Za-z0-9._:%-]*' | head -1)
[ -n "$LEAD_DID" ] || fail "whoami printed no DID"
echo "lead $LEAD_DID"

step "sign and verify"
INTENT='{"action":"pay_invoice","target":"payments","resource":"vendors/acme"}'
lead sign --json "$INTENT" > cred.json || fail "vouch sign"
lead verify cred.json || fail "a fresh credential did not verify"

step "a tampered credential is refused"
$PY - <<'PY'
import json
c = json.load(open("cred.json"))
c["credentialSubject"]["intent"]["resource"] = "vendors/evil-corp"
json.dump(c, open("tampered.json", "w"))
PY
if lead verify tampered.json; then fail "a tampered credential verified"; fi

step "delegate to a second identity"
helper init --yes > helper-init.log 2>&1 || { cat helper-init.log; fail "second vouch init"; }
HELPER_DID=$(helper whoami 2>/dev/null | grep -o 'did:[a-z]*:[A-Za-z0-9._:%-]*' | head -1)
[ -n "$HELPER_DID" ] && [ "$HELPER_DID" != "$LEAD_DID" ] || fail "no second identity"
lead delegate --to "$HELPER_DID" --action pay_invoice --resource vendors/acme \
  --target payments --valid-for 10m --out grant.json || fail "vouch delegate"

step "sign under the grant, verify with the root trusted"
helper sign --json "$INTENT" --parent grant.json > hcred.json || fail "signing under the grant"
if helper verify hcred.json > untrusted.log 2>&1; then
  fail "a chain from an untrusted root verified"
fi
helper verify hcred.json --trust "$LEAD_DID" || fail "the chain did not verify with its root trusted"

step "out-of-grant requests are refused"
if helper sign --json '{"action":"close_account","target":"payments","resource":"vendors/acme"}' \
  --parent grant.json > out1.json 2>&1; then fail "signed an action outside the grant"; fi
if helper sign --json '{"action":"pay_invoice","target":"payments","resource":"vendors/globex"}' \
  --parent grant.json > out2.json 2>&1; then fail "signed a resource outside the grant"; fi

if [ "${JOURNEY_SIDECAR:-1}" = "1" ]; then
  step "the sidecar downloads, checks and runs"
  $VOUCH sidecar --help > sidecar-help.log 2>&1 || { cat sidecar-help.log; fail "vouch sidecar --help"; }
  cat > vouch-policy.json <<'POLICY'
{"version": 1, "target": "payments", "signing": {"allowAnyAction": true}}
POLICY
  PORT=${JOURNEY_SIDECAR_PORT:-18877}
  VOUCH_KEY=ephemeral $VOUCH sidecar --policy vouch-policy.json --port "$PORT" > sidecar.log 2>&1 &
  SIDECAR=$!
  trap 'kill $SIDECAR 2>/dev/null' EXIT
  for _ in $(seq 1 60); do
    curl -fsS "http://127.0.0.1:$PORT/health" > /dev/null 2>&1 && break
    sleep 1
  done
  curl -fsS "http://127.0.0.1:$PORT/health" || { cat sidecar.log; fail "the sidecar did not start"; }
  echo
  curl -fsS -X POST "http://127.0.0.1:$PORT/sign" -H 'Content-Type: application/json' \
    -d "{\"intent\": $INTENT}" > sidecar-cred.json || { cat sidecar.log; fail "the sidecar did not sign"; }
  $PY - <<'PY' || fail "the sidecar's answer holds no credential"
import json
a = json.load(open("sidecar-cred.json"))
c = a.get("credential", a)
assert c["proof"], a
json.dump(c, open("sidecar-only.json", "w"))
PY
  # The sidecar runs with a key of its own, so the verifier names it.
  SIDECAR_DID=$(jsonget sidecar-only.json '["issuer"]')
  lead verify sidecar-only.json --trust "$SIDECAR_DID" || fail "the sidecar's credential did not verify"
  if lead verify sidecar-only.json > unpinned.log 2>&1; then
    fail "a credential from a did:key nobody named verified"
  fi
  kill $SIDECAR 2>/dev/null
fi

echo "journey passed"
