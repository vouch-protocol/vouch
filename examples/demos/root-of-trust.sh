# One root, one issuer it recognizes, one agent. A verifier pins only the
# root and checks the whole chain offline. Each party has its own key folder.
VOUCH_DIR=root vouch root init --name "Acme root" --yes --out root-of-trust.json > /dev/null
VOUCH_DIR=issuer vouch init --yes > /dev/null
VOUCH_DIR=agent vouch init --yes > /dev/null
ROOT=$(VOUCH_DIR=root vouch whoami)
ISSUER=$(VOUCH_DIR=issuer vouch whoami)
AGENT=$(VOUCH_DIR=agent vouch whoami)
# Each signs with two proofs, Ed25519 and post-quantum ML-DSA. A did:key names
# the Ed25519 key alone, so the verifier pins each ML-DSA key too.
PINS="--mldsa-key $ROOT=$(VOUCH_DIR=root vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $ISSUER=$(VOUCH_DIR=issuer vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $AGENT=$(VOUCH_DIR=agent vouch whoami --mldsa-key)"

# 1. The root recognizes the issuer for one action: vouching for agent identities.
VOUCH_DIR=root vouch root recognize --issuer "$ISSUER" --out recognition.json > /dev/null

# 2. The issuer binds the agent to its owner, model and capabilities.
VOUCH_DIR=issuer vouch root issue-identity --subject "$AGENT" --attr owner=did:web:acme.example \
  --attr model=orchestrator-v3 --attr capabilityClass=payments.readonly --out identity.json > /dev/null

# 3. The agent signs what it is about to do with its own key.
VOUCH_DIR=agent vouch sign '{"action": "read", "target": "payments-api", "resource": "invoices/42"}' --json > action.json

# 4. A verifier that pins only the root DID checks the chain and the action.
vouch root verify-chain --identity identity.json --recognition recognition.json --root "$ROOT" \
  --root-cred root-of-trust.json --action action.json $PINS > /dev/null
echo "genuine agent, chain back to the pinned root: accepted"

# 5. An impostor sets up its own root and recognizes the same issuer.
VOUCH_DIR=impostor vouch root init --yes --out impostor-root.json > /dev/null
VOUCH_DIR=impostor vouch root recognize --issuer "$ISSUER" --out forged.json > /dev/null
IMPOSTOR="--mldsa-key $(VOUCH_DIR=impostor vouch whoami)=$(VOUCH_DIR=impostor vouch whoami --mldsa-key)"
if vouch root verify-chain --identity identity.json --recognition forged.json --root "$ROOT" $PINS $IMPOSTOR > /dev/null 2>&1; then echo "should have failed"; exit 1; fi
echo "recognition from a root the verifier never trusted: refused (recognized_issuer_not_from_root)"

# 6. A different issuer, never recognized by the root, vouches for the agent.
VOUCH_DIR=stranger vouch init --yes > /dev/null
VOUCH_DIR=stranger vouch root issue-identity --subject "$AGENT" --attr owner=did:web:acme.example --out stranger-identity.json > /dev/null
STRANGER="--mldsa-key $(VOUCH_DIR=stranger vouch whoami)=$(VOUCH_DIR=stranger vouch whoami --mldsa-key)"
if vouch root verify-chain --identity stranger-identity.json --recognition recognition.json --root "$ROOT" $PINS $STRANGER > /dev/null 2>&1; then echo "should have failed"; exit 1; fi
echo "identity from an issuer the root never recognized: refused (identity_not_from_recognized_issuer)"
