# Alice lets her AI assistant read reports. The AI assistant can pass on part of
# that, never more. Each party keeps its own key in its own folder.
VOUCH_DIR=alice vouch init --yes > /dev/null
VOUCH_DIR=assistant vouch init --yes > /dev/null
VOUCH_DIR=sub-agent vouch init --yes > /dev/null
ALICE=$(VOUCH_DIR=alice vouch whoami)
ASSISTANT=$(VOUCH_DIR=assistant vouch whoami)
SUB=$(VOUCH_DIR=sub-agent vouch whoami)
# Each signs with two proofs, Ed25519 and post-quantum ML-DSA. A did:key names
# the Ed25519 key alone, so the verifier pins each ML-DSA key.
PINS="--mldsa-key $ALICE=$(VOUCH_DIR=alice vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $ASSISTANT=$(VOUCH_DIR=assistant vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $SUB=$(VOUCH_DIR=sub-agent vouch whoami --mldsa-key)"

# 1. Alice grants her AI assistant "read" on reports, for one hour.
VOUCH_DIR=alice vouch delegate --to "$ASSISTANT" --action read --resource reports --valid-for 1h --out grant.json > /dev/null

# 2. The AI assistant reads reports/q3 under that grant. The verifier trusts only Alice.
VOUCH_DIR=assistant vouch sign '{"action": "read", "target": "reports-api", "resource": "reports/q3"}' --json --parent grant.json > read.json
vouch verify read.json --trust "$ALICE" $PINS > /dev/null
echo "AI assistant reads reports/q3: accepted"

# 3. Asking for more than the grant gives is refused before anything is signed.
if VOUCH_DIR=assistant vouch sign '{"action": "delete", "target": "reports-api", "resource": "reports/q3"}' --json --parent grant.json > delete.json 2> /dev/null; then echo "should have failed"; exit 1; fi
echo "AI assistant deletes reports/q3: refused (the action is broader than the grant)"
if VOUCH_DIR=assistant vouch sign '{"action": "read", "target": "reports-api", "resource": "payroll/q3"}' --json --parent grant.json > payroll.json 2> /dev/null; then echo "should have failed"; exit 1; fi
echo "AI assistant reads payroll/q3: refused (the resource is outside the grant)"

# 4. The AI assistant passes a smaller piece on: read reports/q3 only, for 30 minutes.
VOUCH_DIR=assistant vouch delegate --to "$SUB" --action read --resource reports/q3 --valid-for 30m --parent grant.json --out chain.json > /dev/null
VOUCH_DIR=sub-agent vouch sign '{"action": "read", "target": "reports-api", "resource": "reports/q3"}' --json --parent chain.json > sub-read.json
vouch verify sub-read.json --trust "$ALICE" $PINS > /dev/null
echo "sub-agent reads reports/q3 through the chain: accepted"

# 5. A verifier that does not trust Alice refuses the same chain.
if vouch verify sub-read.json $PINS > /dev/null; then echo "should have failed"; exit 1; fi
echo "same chain, verifier that does not trust Alice: refused (untrusted starting point)"

# 6. Someone edits the grant inside the credential to widen it. The signature breaks.
sed 's/"resource": *"reports"/"resource": "everything"/' read.json > edited.json
if vouch verify edited.json --trust "$ALICE" $PINS > /dev/null; then echo "should have failed"; exit 1; fi
echo "grant edited to cover everything: refused (signature does not match)"
