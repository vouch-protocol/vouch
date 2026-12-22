#!/usr/bin/env bash
# Run a test command. If it is still running after LIMIT seconds (default 720),
# print which test each test process is in and how much processor time it has
# used, then stop it and fail. Without this, a test that never finishes holds
# the job until its own time limit and leaves nothing in the log.
#
# A process with a lot of processor time is stuck in a loop; one with almost
# none is waiting for something that never comes.
#
# Each test process writes the test it is starting to $VOUCH_TEST_NOTES/<pid>
# (packages/sdk-ts/vitest.setup.ts). A live process with no note is still
# loading its test file.
set -u
set +m # no job control: the command below starts its own session in place
limit=${LIMIT:-720}
VOUCH_TEST_NOTES=$(mktemp -d)
export VOUCH_TEST_NOTES
trap 'rm -rf "$VOUCH_TEST_NOTES"' EXIT
setsid "$@" &
tests=$!
for _ in $(seq "$limit"); do
  if ! kill -0 "$tests" 2>/dev/null; then
    wait "$tests"
    exit $?
  fi
  sleep 1
done
echo "::error::The tests are still running after $limit seconds."
ps -o pid,etime,time,pcpu,stat,args -s "$tests" | cut -c1-200
for pid in $(ps -o pid= -s "$tests"); do
  if [ -e "$VOUCH_TEST_NOTES/$pid" ]; then
    echo "process $pid is in: $(cat "$VOUCH_TEST_NOTES/$pid")"
  fi
done
kill -TERM -- "-$tests" 2>/dev/null
sleep 5
kill -KILL -- "-$tests" 2>/dev/null
exit 1
