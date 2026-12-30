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
  # A package that was never published has no latest (npm says "code E404"
  # on a line of its own). Any other error stops here, so the check is never
  # skipped by accident. Warnings go to stderr and never into the version.
  err=$(mktemp)
  if current=$(npm view "$name" version 2>"$err"); then
    :
  elif grep -qE '(^|[[:space:]])code E404[[:space:]]*$' "$err"; then
    current=""
  else
    cat "$err" >&2
    rm -f "$err"
    echo "::error::could not read the latest version of ${name}"
    exit 1
  fi
  rm -f "$err"
  current=$(printf '%s' "$current" | tr -d '[:space:]')
  semver='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
  if [ -n "$current" ] && ! printf '%s' "$current" | grep -qE "$semver"; then
    echo "::error::npm gave an unreadable latest version for ${name}: ${current}"
    exit 1
  fi
  # Semantic-version order: numbers first, then a release sorts above its
  # pre-releases, and pre-release parts compare number by number.
  if [ -n "$current" ] && ! node -e '
    const parse = (v) => {
      const s = v.split("+")[0];
      const i = s.indexOf("-");
      const core = i < 0 ? s : s.slice(0, i);
      return { n: core.split(".").map(Number), pre: i < 0 ? null : s.slice(i + 1).split(".") };
    };
    const part = (x, y) => {
      const a = /^[0-9]+$/.test(x), b = /^[0-9]+$/.test(y);
      if (a && b) return Number(x) - Number(y);
      if (a !== b) return a ? -1 : 1;
      return x < y ? -1 : x > y ? 1 : 0;
    };
    const cmp = (a, b) => {
      for (let k = 0; k < 3; k++) if (a.n[k] !== b.n[k]) return a.n[k] - b.n[k];
      if (!a.pre || !b.pre) return (a.pre ? -1 : 1) - (b.pre ? -1 : 1);
      for (let k = 0; k < Math.max(a.pre.length, b.pre.length); k++) {
        if (k >= a.pre.length) return -1;
        if (k >= b.pre.length) return 1;
        const c = part(a.pre[k], b.pre[k]);
        if (c) return c;
      }
      return 0;
    };
    const [a, b] = process.argv.slice(1).map(parse);
    process.exit(cmp(a, b) < 0 ? 1 : 0);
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
