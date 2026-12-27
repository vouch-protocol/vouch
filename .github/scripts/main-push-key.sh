# Let one workflow step push to main with the repository's deploy key.
#
#   MAIN_PUSH_DEPLOY_KEY: ${{ secrets.MAIN_PUSH_DEPLOY_KEY }}   (step env only)
#   . .github/scripts/main-push-key.sh
#   push_to_main docs/ website/src/data/contributors.json
#
# Source this file, do not run it. main only takes pull requests with passing
# checks, and the deploy key is the one thing allowed to push to it directly,
# so the bot steps that publish generated files push with it. A job that
# sources it downloads its artifacts outside the checkout, so no artifact can
# replace this file.
#
# The key goes to a private file under $RUNNER_TEMP that is removed when the
# step ends, and it is dropped from the environment right away, so nothing the
# step starts later sees it in its environment. origin is switched to SSH for
# the rest of this step, so fetch and push go through the key, and GitHub's
# host key is pinned rather than trusted on first use.
#
# Only a run on main may push: a run started by hand on another branch stops
# here, so it cannot put that branch's work on main.
#
# The key skips the pull request rules on main, so every push is checked
# first: it must be one commit on top of main, and that commit may change only
# the paths the caller names (an entry ending in "/" covers a folder). Nothing
# under .github/ is ever allowed, whatever the caller names.

if [ "${GITHUB_REF:-}" != "refs/heads/main" ]; then
  echo "::error::Only a run on main may push to main. This run is on ${GITHUB_REF:-an unknown ref}."
  exit 1
fi
if [ -z "${MAIN_PUSH_DEPLOY_KEY:-}" ]; then
  echo "::error::The MAIN_PUSH_DEPLOY_KEY secret is not set, so this step cannot push to main."
  exit 1
fi

main_push_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/main-push.XXXXXX")"
trap 'rm -rf "$main_push_dir"' EXIT
(
  umask 077
  key="$(printf '%s' "$MAIN_PUSH_DEPLOY_KEY" | tr -d '\r')"
  printf '%s\n' "$key" > "$main_push_dir/key"
)
unset MAIN_PUSH_DEPLOY_KEY

# github.com's SSH host key, as published at https://api.github.com/meta.
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' \
  > "$main_push_dir/known_hosts"

export GIT_SSH_COMMAND="ssh -i $main_push_dir/key -o IdentitiesOnly=yes -o IdentityAgent=none -o UserKnownHostsFile=$main_push_dir/known_hosts -o StrictHostKeyChecking=yes"
git remote set-url origin "git@github.com:${GITHUB_REPOSITORY}.git"

# Bring origin/main up to date, by name, so the check below and the replay in
# push_to_main always compare against the real tip of main.
fetch_main() {
  git fetch --quiet origin "+refs/heads/main:refs/remotes/origin/main"
}

# Check what HEAD would put on main. Arguments: the paths the commit may
# change. Fails, with the reason, when the push holds anything but one plain
# commit on top of main, or when that commit touches any other path.
main_push_check() {
  local commits count files file allowed ok
  if [ "$#" -eq 0 ]; then
    echo "::error::main_push_check needs the list of paths the commit may change."
    return 1
  fi
  commits="$(git rev-list HEAD --not refs/remotes/origin/main)"
  count="$(printf '%s\n' "$commits" | grep -c . || true)"
  if [ "$count" -ne 1 ]; then
    echo "::error::Refusing to push: expected exactly one new commit on top of main, found ${count}."
    return 1
  fi
  if [ "$(git rev-list --parents -n 1 "$commits" | wc -w)" -ne 2 ]; then
    echo "::error::Refusing to push: the new commit must have exactly one parent."
    return 1
  fi
  files="$(git diff-tree --no-commit-id --name-only -r "$commits")"
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    case "$file" in
      .github/*)
        echo "::error::Refusing to push: the commit changes ${file}, and bot pushes may not touch .github/."
        return 1
        ;;
    esac
    ok=0
    for allowed in "$@"; do
      case "$allowed" in
        */) case "$file" in "$allowed"*) ok=1 ;; esac ;;
        *) if [ "$file" = "$allowed" ]; then ok=1; fi ;;
      esac
    done
    if [ "$ok" -ne 1 ]; then
      echo "::error::Refusing to push: the commit changes ${file}, which this workflow does not publish."
      return 1
    fi
  done <<< "$files"
}

# Push HEAD to main. Arguments: the paths the commit may change (see
# main_push_check). When main moved on since the checkout, replay the commit
# onto the latest main and try again. Fails the step if it never gets in.
push_to_main() {
  local attempt
  for attempt in 1 2 3 4 5; do
    main_push_check "$@" || return 1
    if git push origin HEAD:main; then
      echo "Pushed to main on attempt ${attempt}."
      return 0
    fi
    echo "Push to main rejected on attempt ${attempt}; rebasing onto the latest main and retrying."
    fetch_main
    git rebase refs/remotes/origin/main
    sleep $((attempt * 3))
  done
  echo "::error::Could not push to main after 5 attempts."
  return 1
}
