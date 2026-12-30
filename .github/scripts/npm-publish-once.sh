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
#
# A pre-release (6.0.0-rc.1) is published under the `next` tag, anything else
# under `latest`. A release lower than the current `latest` is refused, so an
# older line cannot move `latest` backwards.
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

# A hyphen before any build metadata marks a pre-release.
case "${version%%+*}" in
  *-*) tag=next ;;
  *) tag=latest ;;
esac

if [ "$tag" = latest ]; then
  # A package that was never published has no latest (E404). Any other
  # error stops here, so the check is never skipped by accident.
  if ! current=$(npm view "$name" version 2>&1); then
    case "$current" in
      *E404*) current="" ;;
      *)
        echo "$current" >&2
        echo "::error::could not read the latest version of ${name}"
        exit 1
        ;;
    esac
  fi
  if [ -n "$current" ] && ! node -e '
    const parse = (v) => {
      const [core, ...pre] = v.split("+")[0].split("-");
      return [...core.split(".").map(Number), pre.length ? 0 : 1];
    };
    const [a, b] = process.argv.slice(1).map(parse);
    const i = a.findIndex((n, k) => n !== b[k]);
    process.exit(i >= 0 && a[i] < b[i] ? 1 : 0);
  ' "$version" "$current"; then
    echo "::error::refusing to publish ${name}@${version}: latest is already ${current}"
    exit 1
  fi
fi

if [ -n "$tarball" ]; then
  npm publish "$tarball" --tag "$tag" --access public --provenance --ignore-scripts
else
  npm publish --tag "$tag" --access public --provenance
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
