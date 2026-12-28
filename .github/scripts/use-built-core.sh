#!/usr/bin/env bash
# Use what the build job made: use-built-core.sh FOLDER
#
# Puts the compiled extension next to the source (tests import vouch from the
# checkout), the Go core library under go-sidecar/lib, and makes the sidecar
# binary runnable again (artifacts drop that bit).
set -euo pipefail
built="$1"
python -c 'import sys, zipfile
wheel = zipfile.ZipFile(sys.argv[1])
wheel.extractall(members=[n for n in wheel.namelist() if n.startswith("vouch/_core")], path=".")' "$built"/dist/*.whl
cp -r "$built/lib" go-sidecar/lib
chmod +x "$built/vouch-sidecar"
python -m pytest --version >/dev/null
python -c "import vouch._core; print(vouch._core.__file__, vouch._core.version())"
