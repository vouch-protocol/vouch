#!/usr/bin/env bash
# Runs every Python example and fails if any of them fails.
#
#   bash examples/run_all.sh
#
# Each example runs from its own folder, with a temporary home folder (so no
# identity is read from or saved to your real keystore), no input, and a time
# limit. Set PYTHON to pick the interpreter and EXAMPLE_TIMEOUT to change the
# limit in seconds (default 60).
#
# The examples in SKIP are not run. Each one is listed with the reason, and is
# still checked for syntax errors. An entry ending in "/" covers a whole folder.
#
# An example that stops only because an optional module is not installed (one
# outside the base install, such as PIL or numpy) is reported as skipped, with
# the module's name. Set VOUCH_EXAMPLES_STRICT=1 to count that as a failure.

set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(dirname "$HERE")"
PYTHON="${PYTHON:-python3}"
TIMEOUT="${EXAMPLE_TIMEOUT:-60}"
STRICT="${VOUCH_EXAMPLES_STRICT:-0}"

# "path relative to examples/|reason"
SKIP=(
  "c2pa/c2pa_signing_example.py|needs an input image, a signing key and a certificate chain as arguments"
  "fastapi_credential_gate.py|starts a web server that runs until it is stopped"
  "fastapi_server.py|starts a web server that runs until it is stopped"
  "hasura/webhook.py|starts a web server that runs until it is stopped, needs Flask"
  "langchain_agent.py|needs langchain and an OpenAI API key"
  "langgraph_mcp/|the LangGraph and MCP demo, run in its own CI step with its own requirements"
  "mcp_server/server.py|MCP server that serves until it is stopped, needs the optional mcp package"
  "mcp_server_sqlite/server.py|MCP server that serves until it is stopped, needs the optional mcp package"
  "quickstart_5min.py|opens the identity vouch init saved; tests/test_quickstart_5min.py runs vouch init, then this"
)

skip_reason() {
  local rel="$1" entry path
  for entry in "${SKIP[@]}"; do
    path="${entry%%|*}"
    case "$path" in
      */) [ "${rel#"$path"}" != "$rel" ] || continue ;;
      *) [ "$path" = "$rel" ] || continue ;;
    esac
    printf '%s' "${entry#*|}"
    return 0
  done
  return 1
}

# The optional module a failed run was missing, read from its traceback: the
# run must have ended in ModuleNotFoundError or ImportError for a module
# outside Vouch Protocol itself. Prints nothing and fails for any other error,
# including "cannot import name" (a real API mismatch).
missing_optional_module() {
  local log="$1" last module
  last="$(grep -E '^[A-Za-z_][A-Za-z0-9_.]*(Error|Exception):' "$log" | tail -n 1)"
  case "$last" in
    ModuleNotFoundError:* | ImportError:*) ;;
    *) return 1 ;;
  esac
  case "$last" in
    *"cannot import name"*) return 1 ;;
  esac
  module="$(grep -oE "No module named '[^']+'" "$log" | tail -n 1)"
  module="${module#No module named \'}"
  module="${module%\'}"
  case "$module" in
    "" | vouch | vouch.*) return 1 ;;
  esac
  printf '%s' "$module"
}

WORK="$(mktemp -d)"
LOG="$WORK/example.log"
export PYTHONPATH="$REPO${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1

passed=0
skipped=0
failed=0
failed_list=""
n=0

while IFS= read -r file; do
  rel="${file#"$HERE"/}"
  if reason="$(skip_reason "$rel")"; then
    if "$PYTHON" -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$file"; then
      echo "SKIP  $rel ($reason)"
      skipped=$((skipped + 1))
    else
      echo "FAIL  $rel (skipped, but it has a syntax error)"
      failed=$((failed + 1))
      failed_list="$failed_list $rel"
    fi
    continue
  fi

  n=$((n + 1))
  mkdir -p "$WORK/home-$n"
  if (cd "$(dirname "$file")" && HOME="$WORK/home-$n" timeout "$TIMEOUT" "$PYTHON" "$(basename "$file")" </dev/null >"$LOG" 2>&1); then
    echo "PASS  $rel"
    passed=$((passed + 1))
  else
    code=$?
    if [ "$code" -ne 124 ] && [ "$STRICT" != "1" ] && module="$(missing_optional_module "$LOG")"; then
      echo "SKIP  $rel (needs the optional module $module)"
      skipped=$((skipped + 1))
      continue
    fi
    if [ "$code" -eq 124 ]; then
      echo "FAIL  $rel (no result within ${TIMEOUT}s)"
    else
      echo "FAIL  $rel (exit code $code)"
    fi
    tail -n 15 "$LOG" | sed 's/^/        /'
    failed=$((failed + 1))
    failed_list="$failed_list $rel"
  fi
done < <(find "$HERE" -name '*.py' -not -path '*/node_modules/*' | sort)

echo
echo "examples: $passed passed, $failed failed, $skipped skipped"
if [ "$failed" -ne 0 ]; then
  echo "failed:$failed_list"
  exit 1
fi
