#!/usr/bin/env bash
# Vouch Protocol: the first five minutes, on the published package.
#
# An agent signs what it is about to do. A verifier on another machine checks it.
# Two folders stand in for the two machines: ./agent and ./verifier.
#
# Run it in an empty folder, inside a virtualenv that has vouch-protocol installed:
#     bash demo/vouch_demo.sh         (waits for Enter before each step, good for recording)
#     bash demo/vouch_demo.sh --fast  (no waiting)

FAST=0
[ "${1:-}" = "--fast" ] && FAST=1

if [ -t 1 ]; then
  bold=$(tput bold 2>/dev/null || true)
  dim=$(tput dim 2>/dev/null || true)
  off=$(tput sgr0 2>/dev/null || true)
else
  bold=""; dim=""; off=""
fi

say() { printf '\n%s%s%s\n' "$bold" "$1" "$off"; }

# Show a command, wait for Enter, run it, show its exit code.
run() {
  printf '%s$ %s%s\n' "$dim" "$1" "$off"
  if [ "$FAST" = 0 ]; then read -r _; fi
  eval "$1"
  printf '%s(exit code %s)%s\n' "$dim" "$?" "$off"
}

command -v vouch >/dev/null || { echo "vouch is not installed here. Run: pip install vouch-protocol"; exit 1; }
rm -rf ./agent ./verifier ./impostor credential.json tampered.json forged.json

PAYMENT='{"action": "pay", "target": "billing-api", "resource": "invoices/42", "amount": 50, "currency": "USD"}'

say "1. The agent gets an identity. Nothing is hosted, nothing is registered."
run 'VOUCH_DIR=./agent vouch init --yes | head -4'
AGENT=$(VOUCH_DIR=./agent vouch whoami)

say "2. The agent signs what it is about to do: pay 50 dollars against invoice 42."
run 'VOUCH_DIR=./agent vouch sign "$PAYMENT" --json --valid-for 30m > credential.json'
run 'python3 -m json.tool credential.json'

say "3. A verifier on another machine checks it. It has never heard of this agent, so it says no."
run 'VOUCH_DIR=./verifier vouch verify credential.json'

say "4. The verifier decides to trust this agent, by name. Now the same credential passes."
run 'VOUCH_DIR=./verifier vouch trust $AGENT'
run 'VOUCH_DIR=./verifier vouch verify credential.json'

say "5. Someone edits the amount on the way: 50 becomes 5000. Refused."
run "sed 's/\"amount\":50/\"amount\":5000/' credential.json > tampered.json"
run 'VOUCH_DIR=./verifier vouch verify tampered.json'

say "6. Another agent signs the same payment and writes the trusted agent's name on it. Refused."
VOUCH_DIR=./impostor vouch init --yes >/dev/null 2>&1
IMPOSTOR=$(VOUCH_DIR=./impostor vouch whoami)
run 'VOUCH_DIR=./impostor vouch sign "$PAYMENT" --json | sed "s/$IMPOSTOR/$AGENT/g" > forged.json'
run 'VOUCH_DIR=./verifier vouch verify forged.json'

say "Done. One genuine credential accepted, three bad ones refused."
