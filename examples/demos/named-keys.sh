# Your server knows Acme and nobody else. Acme's agent makes a helper, and the
# server checks the helper's call with keys it reads in the grants.
set -euo pipefail

# The server must refuse this call, and for this reason.
refused() {
  if SAID=$(vouch verify "$1" --policy vouch-policy.json); then echo "should have failed"; exit 1; fi
  case "$SAID" in *"$2"*) ;; *) echo "refused for another reason: $SAID"; exit 1 ;; esac
}

VOUCH_DIR=acme vouch init --yes > /dev/null
VOUCH_DIR=agent vouch init --yes > /dev/null
VOUCH_DIR=helper vouch init --yes > /dev/null
# Each file holds a name and its public keys. Nothing in it is secret.
VOUCH_DIR=acme vouch whoami --keys > acme.txt
VOUCH_DIR=agent vouch whoami --keys > agent.txt
VOUCH_DIR=helper vouch whoami --keys > helper.txt

# 1. The server is told Acme's keys, and no others.
vouch policy init --root acme.txt --target reports-api > /dev/null

# 2. Acme gives its agent a grant, and the agent gives its helper a smaller one.
#    Each grant names the keys of the one it is for.
VOUCH_DIR=acme vouch delegate --to agent.txt --action read --target reports-api --resource reports --valid-for 1h --out grant.json > /dev/null
VOUCH_DIR=agent vouch delegate --to helper.txt --action read --target reports-api --resource reports/q3 --valid-for 30m --parent grant.json --out chain.json > /dev/null

# 3. The helper signs its call with both of its keys, and the server takes it.
CALL='{"action": "read", "target": "reports-api", "resource": "reports/q3"}'
VOUCH_DIR=helper vouch sign "$CALL" --json --parent chain.json > call.json
vouch verify call.json --policy vouch-policy.json > /dev/null
echo "the helper reads reports/q3: accepted"

# 4. A call with one signature is refused.
VOUCH_DIR=helper vouch sign "$CALL" --json --parent chain.json --no-post-quantum > one.json
refused one.json "a post-quantum proof is required"
echo "the same call with one signature: refused"

# 5. A grant for the helper's name alone tells the server no second key.
HELPER=$(VOUCH_DIR=helper vouch whoami)
VOUCH_DIR=agent vouch delegate --to "$HELPER" --action read --target reports-api --resource reports/q3 --valid-for 30m --parent grant.json --out bare.json > /dev/null
VOUCH_DIR=helper vouch sign "$CALL" --json --parent bare.json > unnamed.json
refused unnamed.json "no ML-DSA key to check the post-quantum proof with"
echo "a grant that names no keys: refused"
