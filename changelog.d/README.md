# Changelog entries

Each change that a user would notice gets its own small file here, in place of
an edit to `CHANGELOG.md`. Two pull requests then never edit the same lines, so
they never clash.

Name the file after your branch or the change, such as `key-file-signer.md`.
The first line names the section. The rest is the bullet, in the same simple
words as the changelog:

```markdown
Fixed
- **The signer reads a key file that starts with a byte-order mark.** Before, it stopped with "not a key". Some Windows editors save files that way.
```

The section is one of: `Upgrading`, `Added`, `Changed`, `Removed`,
`Security-relevant behaviour`, `Fixed`. One file may hold several bullets, and
a bullet may have sub-bullets.

A bullet that promises a refusal or a rule is a security claim, the same as in
`CHANGELOG.md`: add it to `tests/claims/claims.json` with the tests that check
it, with `"source": "CHANGELOG.md"`. Run `python tests/claims/check_claims.py`
to see what is missing.

At release time, `python scripts/changelog/gather.py X.Y.Z` folds every file
here into `CHANGELOG.md` under the new release and deletes the files. Leave the
Unreleased part of `CHANGELOG.md` as it is: a pull request that edits it fails
the quick checks. Release branches (`release/...`) may edit it.
