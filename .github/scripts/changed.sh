#!/usr/bin/env bash
# Say which parts of the repository a run has to check.
#
#   changed.sh name='regex' [name='regex' ...]
#
# Writes name=true or name=false to $GITHUB_OUTPUT. On a pull request a name is
# true when a changed file matches its regex (with a leading !, when a changed
# file does not match it). Every other run (main, nightly,
# by hand) checks everything. The checkout needs fetch-depth: 2.
set -euo pipefail

files=""
filtered=false
if [ "${GITHUB_EVENT_NAME}" = "pull_request" ]; then
  # HEAD is the merge of the pull request into its base; the first parent is
  # the base. A rename lists both the old and the new path.
  files="$(git diff --name-only --no-renames HEAD^1 HEAD)"
  filtered=true
fi

for pair in "$@"; do
  name="${pair%%=*}"
  regex="${pair#*=}"
  invert=()
  if [ "${regex:0:1}" = "!" ]; then
    invert=(-v)
    regex="${regex:1}"
  fi
  value=true
  if [ "$filtered" = true ] && ! grep -qE "${invert[@]}" -- "$regex" <<<"$files"; then
    value=false
  fi
  echo "${name}=${value}" | tee -a "$GITHUB_OUTPUT"
done
