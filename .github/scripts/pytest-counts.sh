#!/usr/bin/env bash
# Run pytest on the given paths and print only the pass/fail counts.
#
# The repository's logs are public. A failing differential or property test
# names the input that broke it (one language accepting what another
# refuses), so its output stays in a temporary file that is deleted, and
# the log shows the summary line alone. Reproduce a failure locally.
set -uo pipefail

out="$(mktemp)"
trap 'rm -f "$out"' EXIT
python -m pytest "$@" -q --tb=no -p no:warnings -p no:cacheprovider -o console_output_style=classic >"$out" 2>&1
status=$?
# The last line of `pytest -q` is the summary ("12 passed, 1 failed in 3.2s").
summary="$(grep -E '^[0-9]+ (passed|failed|error|skipped|xfailed|xpassed|deselected)|no tests ran' "$out" | tail -n 1 | sed -E 's/ in [0-9.]+s.*$//')"
echo "${summary:-pytest printed no summary} (exit ${status})"
exit "$status"
