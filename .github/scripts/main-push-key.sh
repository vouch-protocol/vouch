# Let one workflow step push to main with the repository's deploy key.
#
#   MAIN_PUSH_DEPLOY_KEY: ${{ secrets.MAIN_PUSH_DEPLOY_KEY }}   (step env only)
#   . .github/scripts/main-push-key.sh
#   push_to_main
#
# Source this file, do not run it. main only takes pull requests with passing
# checks, and the deploy key is the one thing allowed to push to it directly,
# so the bot steps that publish generated files push with it.
#
# The key goes to a private file under $RUNNER_TEMP that is removed when the
# step ends, and it is dropped from the environment right away, so nothing the
# step starts later sees it in its environment. origin is switched to SSH for
# the rest of this step, so fetch, pull and push all go through the key, and
# GitHub's host key is pinned rather than trusted on first use.
#
# Only a run on main may push: a run started by hand on another branch stops
# here, so it cannot put that branch's work on main.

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

# Push HEAD to main. When main moved on since the checkout, replay the commit
# onto the latest main and try again. Fails the step if it never gets in.
push_to_main() {
  local attempt
  for attempt in 1 2 3 4 5; do
    if git push origin HEAD:main; then
      echo "Pushed to main on attempt ${attempt}."
      return 0
    fi
    echo "Push to main rejected on attempt ${attempt}; rebasing onto the latest main and retrying."
    git pull --rebase origin main
    sleep $((attempt * 3))
  done
  echo "::error::Could not push to main after 5 attempts."
  return 1
}
