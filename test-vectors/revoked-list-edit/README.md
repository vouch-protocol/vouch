# revoked-list-edit

How a server's revoked list file changes when an agent or a grant is put on it,
or taken off, in every SDK. `vouch revoke` writes these files, and so do
`Guard.revoke` and `Guard.unrevoke` in every language. The bytes must be the
same everywhere, so a list one program writes reads the same in every other.

- `generate.py` sets up each case in a folder and runs Python's
  `vouch.policy._revoked.change` on it. Run it from the repository root:
  `PYTHONPATH=. python test-vectors/revoked-list-edit/generate.py`
  (`--check` says whether `vector.json` is up to date).
- `vector.json` holds the cases.

## A case

The folder holds `vouch-policy.json` (`policy`, mode 0600) and the list,
`vouch-revoked.json`:

- `list`: its text, or null when there is none;
- `listMode`: its mode, when it is not 0600;
- `listLink`: `"nowhere"` for a link to a file that is not there, or `"file"`
  for a link to `real-list.json` in the same folder, which holds `list`.

More of the folder, for some cases:

- `grantFile`: a file of that name holds `grant` (as JSON, mode 0600). It is
  what is revoked, given as a file: in the language's path type, or
  `"grantFile"` in a request to `vouch_revoked_list_file`.
- `textFile`: a file of that name holds `grant`, and its whole path is given
  as text, in `what`. Text is never read as a file, so this is refused.
- `folderMode`: the folder's mode (set it back to 0700 afterwards).

Then `what` (a DID, a grant, or a grant's digest with `undo`) is revoked, or
taken off with `undo`, at the time `now`. `new` makes a list that the policy
names and that is not there. `entry` is what goes on the list for `what`, or
null when what is named is refused.

The grant is signed by `did:web:company.example`, whose key the policies pin
(`trust.keys`), so its signature is checked with no DID document fetched.

`expect`:

- `changed`: the list now differs;
- `list`: its text afterwards, read through a link, or null for none;
- `policy`: the policy's text afterwards. The first time a policy gets a list,
  it is made to name it, the rest of it as it was written;
- `error`: null, or the kind of refusal. Each SDK's message holds these words:
  - `gone`: "is not there" (the list the policy names is missing);
  - `link`: "leads nowhere";
  - `others`: "can be changed by other users";
  - `folder`: "other users can change files in this folder";
  - `unconfirmed`: "could not be confirmed as its issuer signed it" (a grant
    someone changed after it was signed);
  - `text`: "as a path" (a file's path given as text).

A refusal changes no file. A list owned by another user is refused like
`others`; only root could set one up, so there is no case for it.

## Who runs it

- Python: `tests/test_guard_revoke.py` (Python's writer, and the core's).
- Rust: `core/vouch-core/tests/interop_revoked_list_edit.rs`.
- Every other SDK runs it through its `Guard` or its binding to
  `vouch_revoked_list_file`; the TypeScript SDK in Node through the core's
  `revokedEntry` and `revokedChange` rules.
