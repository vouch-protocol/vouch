# Vouch Protocol attribution for Claude Code

Separate who wrote which line. When Claude Code and a human both edit a file,
git blame credits every line to the human who committed it. These hooks record
the AI assistant's edits as they happen, so the AI's lines can be attributed to
the AI's own key and the human's lines to the human's key. When a line later
causes an incident, you can show which of you wrote it.

This is the reference implementation of the per-region authorship attribution
described in [PAD-061](../../../docs/disclosures/README.md).

## What makes the attribution hold up

1. **Capture from the real edit channel.** The hooks fire on the AI assistant's
   actual `Edit`, `Write`, `MultiEdit` and `NotebookEdit` operations, and on
   its shell commands (`Bash`). For a shell command, a snapshot is taken just
   before it runs and the files it changed are recorded just after. AI lines
   come only from edits the AI assistant truly made, not from a label anyone
   chose afterward.
2. **A separate AI-session key, used only by the hook.** Each edit is attested
   at the moment it happens with an AI-session key that is distinct from the
   key you sign commits with. The key lives outside the repository, in
   `$VOUCH_DIR/attribution/` (`~/.vouch/attribution/` by default, written
   0600). Only the public key sits in the
   session folder.
3. **The human's step never touches that key.** `vouch attribute finalize`
   signs the manifest with the human key and carries the attestations the hook
   signed at edit time. Each AI region lists the SHA-256 of every line it
   claims, and those must be lines the AI attested writing. So a manifest
   cannot credit the AI with lines it did not write.
4. **The hook's own record is signed.** The per-file state the hook keeps
   (`state.json`) is signed with the AI-session key. A state file edited by
   hand is refused.
5. **The verifier pins the AI key.** `verify` checks the AI attestations
   against a key you give it (`--ai-key`, the AI session's `did:key`), or the
   key this machine kept for the session. It never trusts the key the manifest
   names.

The human's lines are the residual: anything that changed on disk that did not
arrive through the AI assistant's edit channel. Unchanged lines are marked
preexisting. Every region is bound to the exact bytes by a SHA-256 hash and a
JCS Data Integrity proof, so a region cannot be moved and the bytes cannot be
altered without breaking verification.

## What it cannot stop

The hook runs as your operating-system user, so that same user can read the
key file. Holding the AI key fully out of the human's reach needs a boundary
code cannot draw on its own: a separate OS user for the AI assistant, a keychain
entry only the AI assistant's process can use, or a signer outside the machine.

A shell command changes files without saying which lines it wrote, so any edit
you make by hand while a command runs is credited to the AI.

## Setup

```bash
pip install vouch-protocol
vouch git init          # configures your human signing identity
```

Merge the `hooks` block from [`settings.hooks.json`](settings.hooks.json) into
your `.claude/settings.json` (project) or `~/.claude/settings.json` (global).
Keep both the `PreToolUse` and the `PostToolUse` entries: the first is what
keeps your own edits from being credited to a shell command.

From then on, every AI assistant edit is recorded automatically.

## Using it

```bash
# After a session of mixed editing, before or at commit time:
vouch attribute finalize

# See who wrote what:
vouch attribute blame src/app.py

# Verify the manifest (signatures, region completeness, byte hashes).
# On another machine, pin the AI key with the session DID finalize printed:
vouch attribute verify --check-files --ai-key did:key:z6Mk...
```

`finalize` writes a signed manifest to
`.vouch/attribution/<session>/manifest.json`. Commit it alongside your code if
you want the attribution to travel with the repository.

## Honest degradation

Run `finalize` without the hook ever having recorded anything and the manifest
simply attributes everything to the human committer. The tool never invents AI
attribution it did not observe.
