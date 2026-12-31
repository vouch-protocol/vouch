#!/usr/bin/env bash
# Fresh-install journey, command line: what a new user types after
# `pip install vouch-protocol`, in an empty home folder.
#
#   bash cli_journey.sh            # uses `vouch` on PATH
#   VOUCH_CLI="python -m vouch.cli" bash cli_journey.sh
#   JOURNEY_SIDECAR=0 bash cli_journey.sh    # skip the sidecar download
#
# init, whoami, sign, verify, tamper refused, another machine refusing an
# unnamed did:key until `vouch trust`, a forged signer, expiry, delegate, sign under the grant,
# verify with the root trusted, out-of-grant refused, the grant from
# VOUCH_GRANT, the agent stopped with `vouch revoke`, then `vouch sidecar`
# downloads the release binary (checked against its SHA-256), runs it, signs
# through it, and the CLI verifies what it signed. Exits 1 on the first
# answer a user would not expect. Taken from the demo guide's CLI check.
set -uo pipefail

VOUCH=${VOUCH_CLI:-vouch}
PY=${PYTHON:-python}
WORK=$(mktemp -d)
REAL_HOME=$HOME
export HOME="$WORK/home"
mkdir -p "$HOME"
SIDECAR=
# Stop the sidecar, and on a Mac take out of the Keychain only the locks of the
# identities this run made.
tidy() {
  [ -z "$SIDECAR" ] || kill "$SIDECAR" 2>/dev/null
  [ "$(uname)" = "Darwin" ] || return 0
  $PY - "$WORK" <<'PY' | while read -r item; do
import glob, json, sys
for name in glob.glob(sys.argv[1] + "/*/keys/*.json"):
    params = json.load(open(name)).get("kdf", {}).get("params", {})
    if params.get("vault") == "keychain":
        print("lock-" + params["item"])
PY
    security delete-generic-password -s vouch-protocol -a "$item" > /dev/null 2>&1
  done
}
trap tidy EXIT
# A Mac finds the login Keychain through the home folder, and `vouch init`
# keeps each identity's lock there. So the empty home gets the real Keychain.
if [ "$(uname)" = "Darwin" ]; then
  mkdir -p "$HOME/Library"
  ln -s "$REAL_HOME/Library/Keychains" "$HOME/Library/Keychains"
fi
cd "$WORK" || exit 1
fail() { echo "!! $*"; exit 1; }
# A refusal counts only when it is for the reason the step is about.
refused_for() { tr "\n" " " < "$1" | grep -q "$2" || { cat "$1"; fail "refused, but not because: $2"; }; }
step() { echo "== $*"; }
lead() { VOUCH_DIR="$WORK/lead" $VOUCH "$@"; }
helper() { VOUCH_DIR="$WORK/helper" $VOUCH "$@"; }
# DID=KEY for --mldsa-key: the ML-DSA key of the identity in a folder. A did:key
# names only its Ed25519 key, so whoever checks its credentials pins this one too.
mldsa() { echo "$2=$(VOUCH_DIR="$WORK/$1" $VOUCH whoami --mldsa-key 2>/dev/null | grep -o '^u[A-Za-z0-9_-]*' | head -1)"; }
jsonget() { $PY -c "import json,sys; print(json.load(open(sys.argv[1]))$2)" "$1"; }

step "init and whoami"
lead init --yes > init.log 2>&1 || { cat init.log; fail "vouch init"; }
LEAD_DID=$(lead whoami 2>/dev/null | grep -o 'did:[a-z]*:[A-Za-z0-9._:%-]*' | head -1)
[ -n "$LEAD_DID" ] || fail "whoami printed no DID"
echo "lead $LEAD_DID"
LEAD_KEY=$(mldsa lead "$LEAD_DID")
[ "$LEAD_KEY" != "$LEAD_DID=" ] || fail "whoami --mldsa-key printed no key"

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

# The outreach walkthrough: a verifier on another machine, a forged signer,
# and a credential that runs out.
verifier() { VOUCH_DIR="$WORK/verifier" $VOUCH "$@"; }
step "another machine refuses an unnamed did:key until it is trusted"
if verifier verify cred.json --mldsa-key "$LEAD_KEY" > unnamed.log 2>&1; then fail "an unnamed did:key verified"; fi
refused_for unnamed.log "not pinned or listed"
verifier trust "$LEAD_DID" --mldsa-key "$LEAD_KEY" > trust.log 2>&1 || { cat trust.log; fail "vouch trust"; }
verifier verify cred.json || fail "the credential did not verify once its signer was trusted"
if verifier verify tampered.json; then fail "a tampered credential verified on the other machine"; fi

step "another agent signing in the trusted agent's name is refused"
VOUCH_DIR="$WORK/impostor" $VOUCH init --yes > impostor-init.log 2>&1 || { cat impostor-init.log; fail "impostor vouch init"; }
IMPOSTOR_DID=$(VOUCH_DIR="$WORK/impostor" $VOUCH whoami 2>/dev/null | grep -o 'did:[a-z]*:[A-Za-z0-9._:%-]*' | head -1)
[ -n "$IMPOSTOR_DID" ] || fail "the impostor's whoami printed no DID"
VOUCH_DIR="$WORK/impostor" $VOUCH sign --json "$INTENT" | sed "s/${IMPOSTOR_DID#did:key:}/${LEAD_DID#did:key:}/g" > forged.json || fail "impostor vouch sign"
if verifier verify forged.json > forged.log 2>&1; then fail "a credential forged in the trusted agent's name verified"; fi
refused_for forged.log "signature does not verify"

step "a credential that has run out is refused"
lead sign --json --valid-for 1s "$INTENT" > short.json || fail "vouch sign --valid-for 1s"
verifier verify short.json || fail "a fresh short-lived credential did not verify"
# Verifiers allow 30 seconds of clock difference, so wait past that.
sleep 35
if verifier verify short.json; then fail "an expired credential verified"; fi

step "delegate to a second identity"
helper init --yes > helper-init.log 2>&1 || { cat helper-init.log; fail "second vouch init"; }
HELPER_DID=$(helper whoami 2>/dev/null | grep -o 'did:[a-z]*:[A-Za-z0-9._:%-]*' | head -1)
[ -n "$HELPER_DID" ] && [ "$HELPER_DID" != "$LEAD_DID" ] || fail "no second identity"
HELPER_KEY=$(mldsa helper "$HELPER_DID")
lead delegate --to "$HELPER_DID" --action pay_invoice --resource vendors/acme \
  --target payments --valid-for 10m --out grant.json || fail "vouch delegate"

step "sign under the grant, verify with the root trusted"
helper sign --json "$INTENT" --parent grant.json > hcred.json || fail "signing under the grant"
if helper verify hcred.json > untrusted.log 2>&1; then
  fail "a chain from an untrusted root verified"
fi
helper verify hcred.json --trust "$LEAD_DID" --mldsa-key "$LEAD_KEY" --mldsa-key "$HELPER_KEY" || fail "the chain did not verify with its root trusted"

step "out-of-grant requests are refused"
if helper sign --json '{"action":"close_account","target":"payments","resource":"vendors/acme"}' \
  --parent grant.json > out1.json 2>&1; then fail "signed an action outside the grant"; fi
if helper sign --json '{"action":"pay_invoice","target":"payments","resource":"vendors/globex"}' \
  --parent grant.json > out2.json 2>&1; then fail "signed a resource outside the grant"; fi

step "one setting signs under the grant, and one command stops the agent"
mkdir server
(cd server && $VOUCH policy init --root "$LEAD_DID" --target payments) > policy.log 2>&1 || { cat policy.log; fail "vouch policy init"; }
$VOUCH trust "$LEAD_DID" --policy server/vouch-policy.json --mldsa-key "$LEAD_KEY" --mldsa-key "$HELPER_KEY" --yes \
  > pins.log 2>&1 || { cat pins.log; fail "vouch trust --policy"; }
VOUCH_GRANT=grant.json helper sign --json "$INTENT" > gcred.json || fail "signing with VOUCH_GRANT"
$VOUCH verify --policy server/vouch-policy.json gcred.json || fail "the server's policy did not accept the call"
(cd server && $VOUCH revoke "$HELPER_DID") > revoke.log 2>&1 || { cat revoke.log; fail "vouch revoke"; }
if $VOUCH verify --policy server/vouch-policy.json gcred.json; then fail "a stopped agent was let in"; fi
(cd server && $VOUCH revoke --undo "$HELPER_DID") > undo.log 2>&1 || { cat undo.log; fail "vouch revoke --undo"; }
$VOUCH verify --policy server/vouch-policy.json gcred.json || fail "the agent was not let in again"

if [ "${JOURNEY_SIDECAR:-1}" = "1" ]; then
  step "the sidecar downloads, checks and runs"
  $VOUCH sidecar --help > sidecar-help.log 2>&1 || { cat sidecar-help.log; fail "vouch sidecar --help"; }
  cat > vouch-policy.json <<'POLICY'
{"version": 1, "target": "payments", "signing": {"allowAnyAction": true}}
POLICY
  PORT=${JOURNEY_SIDECAR_PORT:-18877}
  VOUCH_KEY=ephemeral $VOUCH sidecar --policy vouch-policy.json --port "$PORT" > sidecar.log 2>&1 &
  SIDECAR=$!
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
  curl -fsS "http://127.0.0.1:$PORT/.well-known/did.json" > sidecar-did.json || fail "the sidecar gave no DID document"
  SIDECAR_KEY=$($PY -c 'import json; print(next(m["publicKeyMultibase"] for m in json.load(open("sidecar-did.json"))["verificationMethod"] if m["publicKeyMultibase"].startswith("u")))' | tr -d '\r')
  [ -n "$SIDECAR_KEY" ] || fail "the sidecar's DID document holds no ML-DSA key"
  lead verify sidecar-only.json --trust "$SIDECAR_DID" --mldsa-key "$SIDECAR_DID=$SIDECAR_KEY" || fail "the sidecar's credential did not verify"
  if lead verify sidecar-only.json --mldsa-key "$SIDECAR_DID=$SIDECAR_KEY" > unpinned.log 2>&1; then
    fail "a credential from a did:key nobody named verified"
  fi
  refused_for unpinned.log "not pinned or listed"
  kill $SIDECAR 2>/dev/null
fi

echo "journey passed"
