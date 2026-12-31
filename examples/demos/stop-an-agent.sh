# A company lets an agent read reports. The agent passes a part of it on to a
# helper. Then the agent goes wrong, and the server stops it with one command.
# Each party keeps its own key in its own folder.
VOUCH_DIR=$PWD/company vouch init --yes > /dev/null
VOUCH_DIR=$PWD/agent vouch init --yes > /dev/null
VOUCH_DIR=$PWD/helper vouch init --yes > /dev/null
COMPANY=$(VOUCH_DIR=$PWD/company vouch whoami)
AGENT=$(VOUCH_DIR=$PWD/agent vouch whoami)
HELPER=$(VOUCH_DIR=$PWD/helper vouch whoami)

# 1. The company gives the agent "read" on reports. The agent passes on reports/q3.
VOUCH_DIR=$PWD/company vouch delegate --to "$AGENT" --action read --resource reports --out grant.json > /dev/null 2>&1
VOUCH_DIR=$PWD/agent vouch delegate --to "$HELPER" --action read --resource reports/q3 --parent grant.json --out part.json > /dev/null 2>&1

# 2. The server takes calls from anyone the company gave a grant to. Each
# party signs with two proofs, Ed25519 and post-quantum ML-DSA. A did:key
# names the Ed25519 key alone, so the server pins each ML-DSA key.
mkdir server
(cd server && vouch policy init --root "$COMPANY" > /dev/null)
for who in company agent helper; do
  DID=$(VOUCH_DIR=$PWD/$who vouch whoami)
  KEY=$(VOUCH_DIR=$PWD/$who vouch whoami --mldsa-key)
  (cd server && vouch trust --mldsa-key "$DID=$KEY" > /dev/null)
done

# Both sign a call by themselves, under the grant in the file VOUCH_GRANT names.
READ='{"action": "read", "target": "reports-api", "resource": "reports/q3"}'
VOUCH_DIR=$PWD/agent VOUCH_GRANT=grant.json vouch sign "$READ" --json > server/agent.json
VOUCH_DIR=$PWD/helper VOUCH_GRANT=part.json vouch sign "$READ" --json > server/helper.json

cd server
vouch verify agent.json > /dev/null && echo "the agent: let in"
vouch verify helper.json > /dev/null && echo "the helper: let in"

# 3. Stop the agent. The helper's part came from it, so the helper is stopped too.
vouch revoke "$AGENT" > /dev/null
if vouch verify agent.json > /dev/null; then echo "should have failed"; exit 1; fi
echo "the agent, after vouch revoke: refused"
if vouch verify helper.json > /dev/null; then echo "should have failed"; exit 1; fi
echo "the helper, after vouch revoke: refused"

# 4. Take it back, and both are let in again.
vouch revoke "$AGENT" --undo > /dev/null
vouch verify agent.json > /dev/null && echo "the agent, after --undo: let in"

# 5. Stop one grant instead of the agent. What was made from it stops with it.
vouch revoke ../part.json > /dev/null
if vouch verify helper.json > /dev/null; then echo "should have failed"; exit 1; fi
echo "the helper, after its grant was revoked: refused"
vouch verify agent.json > /dev/null && echo "the agent: still let in"

# 6. A damaged list lets nobody in.
echo "half a li" > vouch-revoked.json
if vouch verify agent.json > /dev/null 2>&1; then echo "should have failed"; exit 1; fi
echo "the agent, with a damaged list: refused"
