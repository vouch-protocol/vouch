#!/usr/bin/env bash
# Publish one npm package, once.
#
# Usage: npm-publish-once.sh [package.tgz]
#
# With a tarball (made by `npm pack` in a job that holds no credentials), that
# tarball is published as it is: nothing is installed or built here. Without
# one, the package in the current directory is published.
#
# A version that is already on the registry is skipped. Any other publish
# error fails the step, and after a publish the step waits until the registry
# lists the new version, so a green run means the version is live.
set -euo pipefail

tarball="${1:-}"
# npm reads a bare relative path such as tarballs/x.tgz as a GitHub
# owner/repo shorthand, so give it an explicit path.
if [ -n "$tarball" ] && [ "${tarball#/}" = "$tarball" ] && [ "${tarball#./}" = "$tarball" ]; then
  tarball="./$tarball"
fi
if [ -n "$tarball" ]; then
  manifest=$(tar -xOzf "$tarball" package/package.json)
  name=$(node -e 'process.stdout.write(JSON.parse(process.argv[1]).name)' "$manifest")
  version=$(node -e 'process.stdout.write(JSON.parse(process.argv[1]).version)' "$manifest")
else
  name=$(node -p "require('./package.json').name")
  version=$(node -p "require('./package.json').version")
fi

listed() {
  [ "$(npm view "${name}@${version}" version 2>/dev/null || true)" = "${version}" ]
}

if listed; then
  echo "${name}@${version} is already on npm, skipping"
  exit 0
fi

if [ -n "$tarball" ]; then
  npm publish "$tarball" --access public --provenance --ignore-scripts
else
  npm publish --access public --provenance
fi

# The registry can take several minutes to list a new version.
for _ in $(seq 1 60); do
  if listed; then
    echo "${name}@${version} is live on npm"
    exit 0
  fi
  sleep 10
done
echo "::error::${name}@${version} was published but the registry does not list it after 10 minutes"
exit 1
