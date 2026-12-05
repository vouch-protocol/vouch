#!/bin/bash
# Vouch Protocol Demo Script
# Run this with: bash demo/vouch_demo.sh
# Record with: asciinema rec demo.cast && asciinema upload demo.cast
# Or convert to GIF: agg demo.cast demo.gif

set -e
DEMO_DIR=$(mktemp -d)
cd "$DEMO_DIR"
# Keep the demo identity in the temporary folder, away from your own keys
export VOUCH_DIR="$DEMO_DIR/.vouch"

# Colors
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo ""
echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║          ${GREEN}VOUCH PROTOCOL${CYAN} - AI Agent Identity Demo            ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""
sleep 2

# Step 1: Create Identity
echo -e "${YELLOW}━━━ Step 1: Create Agent Identity ━━━${NC}"
echo ""
echo "$ vouch init -y"
sleep 1

vouch init -y > /dev/null 2>&1
AGENT_DID=$(vouch whoami)

echo -e "${GREEN}✓ Generated DID: $AGENT_DID${NC}"
echo -e "${GREEN}✓ Ed25519 and ML-DSA-44 keys created${NC}"
echo ""
sleep 2

# Step 2: Sign an Action
echo -e "${YELLOW}━━━ Step 2: Sign an Agent Action ━━━${NC}"
echo ""
ACTION='{"action": "read_database", "target": "users", "resource": "users"}'
echo "Agent wants to execute:"
echo -e "${CYAN}$ACTION${NC}"
echo ""
sleep 1
echo "$ vouch sign '\$ACTION' --json > credential.json"
sleep 1

vouch sign "$ACTION" --json > credential.json
CREDENTIAL=$(cat credential.json)
echo ""
echo -e "${GREEN}✓ Signed Vouch Credential (eddsa-jcs-2022):${NC}"
echo "${CREDENTIAL:0:80}..."
echo ""
sleep 2

# Step 3: Verify
echo -e "${YELLOW}━━━ Step 3: Verify the Signed Action ━━━${NC}"
echo ""
echo "$ vouch verify credential.json"
sleep 1
echo ""
vouch verify credential.json
echo ""
sleep 1

echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}✓ Cryptographic proof that THIS agent authorized THIS action${NC}"
echo -e "${GREEN}✓ No central authority needed - the identity checks itself${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo "🔗 GitHub: https://github.com/vouch-protocol/vouch"
echo ""

# Cleanup
rm -rf "$DEMO_DIR"
