#!/usr/bin/env python3
"""Print the test files of one shard: ``shard.py INDEX TOTAL`` (INDEX from 1).

Every test file under tests/ lands in exactly one shard. Files are placed
longest first into the shard with the least time so far, using the seconds
recorded in .github/test-durations.json (a file that is not listed counts as
one second, so a new test file is picked up without any change here).
"""

import json
import sys
from pathlib import Path

# The media server suites need a C2PA signing setup CI does not have.
IGNORED = {"tests/test_bridge.py", "tests/test_audio_bridge.py"}


def shards(total):
    root = Path(__file__).resolve().parents[2]
    seconds = json.loads((root / ".github" / "test-durations.json").read_text())
    files = {
        path.relative_to(root).as_posix()
        for pattern in ("test_*.py", "*_test.py")
        for path in (root / "tests").rglob(pattern)
    } - IGNORED
    bins = [[0, []] for _ in range(total)]
    for name in sorted(files, key=lambda f: (-seconds.get(f, 1), f)):
        lightest = min(bins, key=lambda b: b[0])
        lightest[0] += seconds.get(name, 1)
        lightest[1].append(name)
    return [sorted(names) for _, names in bins]


if __name__ == "__main__":
    index, total = int(sys.argv[1]), int(sys.argv[2])
    print("\n".join(shards(total)[index - 1]))
