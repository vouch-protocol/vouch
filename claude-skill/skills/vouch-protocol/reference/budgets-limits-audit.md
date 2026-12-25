# Budgets, Rate Limits and Audit Trails Reference

Three small modules keep an agent inside its limits and leave a record of what
happened. Use them when an agent spends money, calls a service often, or does
anything you may need to look back on later.

Each one has a snippet below that you can run. They need only
`pip install vouch-protocol`.

- `vouch.profiles.budgets` - spending limits an agent can't go over
- `vouch.tools.ratelimit` - how many calls a key may make in a window of time
- `vouch.accountability.audit_trail` - a hash-chained log with signed exports and heads

## Budgets

A budget caps what an agent may spend. Think of a company card with a limit per
purchase, per day and per shop.

It works like this:

1. A principal (the person or organisation the agent works for) signs a budget
   credential for an agent.
2. The credential sets limits per transaction, per day, per month and per
   counterparty (the party being paid).
3. A `BudgetVerifier` keeps the running total and says yes or no to each
   payment.

```python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.budgets import build_budget_credential, BudgetVerifier

principal = Signer.from_keypair(generate_did_key_identity())
agent = Signer.from_keypair(generate_did_key_identity())

credential = build_budget_credential(
    principal,
    subject_did=agent.did,
    currency="USD",
    per_transaction=50,
    daily=120,
    per_counterparty={"vendor-a": 80},
)

budget = BudgetVerifier(
    credential,
    public_key=principal.get_public_key_multikey(),   # the principal's key
    agent_did=agent.did,                              # the agent that pays
)

budget.check_and_record("40", counterparty="vendor-a", currency="USD").to_dict()
# {'allowed': True, 'reasons': []}
budget.check_and_record("45", counterparty="vendor-a", currency="USD").to_dict()
# {'allowed': False, 'reasons': ['over_counterparty:vendor-a:40+45>80']}
budget.check_and_record("60", counterparty="vendor-b", currency="USD").to_dict()
# {'allowed': False, 'reasons': ['over_per_transaction:60>50']}
budget.check_and_record("10", counterparty="vendor-b").to_dict()
# {'allowed': False, 'reasons': ['currency_missing']}
```

What to know:

- **What the verifier checks.** It needs the principal's public key and the
  paying agent's DID. It checks the credential's proof, that the credential is
  about that agent, and that it's inside its validity window. If any of that
  fails, every payment is denied with the reason.
- **Amounts.** Amounts are exact decimals above zero. Pass money as a string or
  an integer (`"40.25"`). These are refused: zero, a negative, a NaN, an
  out-of-range amount, and an amount with more than 30 decimal places. Running
  totals are added exactly, so an amount a hair over a limit is over it.
- **Currency and counterparty.** Every payment names its currency. When the
  budget has per-counterparty caps, every payment also names its counterparty.
- **How counterparty names are matched.** Names are cleaned up before they're
  compared, so the same party can't dodge its cap by spelling its name another
  way:
  - Compatibility forms (fullwidth letters, for example) are normalised.
  - Case is folded.
  - Ideographic full stops become ".".
  - Trailing dots are dropped, however many there are.
  - So "ACME.COM", "acme。com", "acme.com." and "acme.com.." all meet the same
    cap.
  - A domain name is compared in its ASCII form. So "bücher.example" and
    "xn--bcher-kva.example" meet the same cap. A label that doesn't convert
    cleanly ("xn--zz.com", "acme..com") is refused.
  - DIDs and other names with ":" or "/" are compared as written.
  - Letters from different scripts that only look alike stay different names.
    Where that matters, key a cap by DID.
- **Names that are refused** with `counterparty_invalid`:
  - a name with an invisible or formatting character in it, such as a soft
    hyphen or a zero-width space,
  - a name with a character that shows as blank space without being a space,
    such as the Braille blank U+2800 or a Hangul filler,
  - a name longer than 1024 characters,
  - a name with a space anywhere inside it ("acme .com"),
  - a name with a combining mark (an accent that attaches to the letter before
    it) placed to disguise a letter: one after a Latin, Greek, Cyrillic or
    ASCII character, a digit or punctuation ("acme" plus an accent mark), one
    that starts the name, or a run of more than three.
  - Devanagari, Thai and other scripts that write vowels and signs with
    combining marks are accepted, and each such name gets its own cap.
- **Scope.** Every payment names what it's for with `scope` (default
  `"payments"`). The credential lists the scopes it grants. A scope it doesn't
  list is refused with `scope_not_granted:<scope>`.
- **Which call to use.** Spend with `check_and_record`. It checks and records
  under one lock, so two payments at the same moment can't both use the same
  room under the limit. `check_payment` only checks, for a dry run.
  `record_payment` only records.
- **Where the total lives.** The running total lives in the process that holds
  the verifier.
- **Checking an outside mandate.**
  `verify_mandate_within_budget(credential, mandate, budget_public_key=..., agent_did=...)`
  checks one external payment mandate against the per-transaction and
  counterparty limits. The mandate is a dict with `amount`, `currency` and
  optionally `payee`.
  - `agent_did` is required: pass the agent you authenticated. A `payer` or
    `agent` field in the mandate must match it, or the check is refused with
    `mandate_payer_mismatch`.
  - A `payee` must be a string, or an object whose `id` is a string
    (`counterparty_invalid` otherwise).
  - Pass `scope=` to name what the payment is for.

## Rate limits

A rate limiter caps how many calls one key may make in a window of time. Use it
to stop one agent from flooding a service. The key can be a DID, an address or
anything else you count by.

```python
import asyncio
from vouch.tools.ratelimit import MemoryRateLimiter

async def main():
    limiter = MemoryRateLimiter()
    for i in range(4):
        r = await limiter.check_limit("did:key:z6MkExample", max_requests=3, window_seconds=60)
        print(i + 1, r.allowed, r.remaining, r.retry_after)

asyncio.run(main())
# 1 True 2 None
# 2 True 1 None
# 3 True 0 None
# 4 False 0 59.99... (about 60 seconds)
```

On the fourth call, `allowed` is False, and `retry_after` says how many seconds
to wait.

What to know:

- **One process.** `MemoryRateLimiter` uses a sliding window: at most
  `max_requests` in any `window_seconds`. It serves one process.
- **Many instances.** `RedisRateLimiter(client)` serves many instances. Trim,
  count and add run in one Lua script, so callers at the same moment can't all
  slip through the same gap.
  - If Redis can't be reached, it denies by default.
  - `fail_open=True` allows instead, for deployments where staying up matters
    more than the limit.
  - Keep the clocks of all instances in sync.
- **Valid settings.** `max_requests` is a whole number of 1 or more, and
  `window_seconds` is above zero. Anything else raises `ValueError`.
- **Reading and clearing.** `peek_limit` reads the state without counting a
  request. `reset(key)` clears a key.
- **Several limits at once.** `CompositeRateLimiter(base)` applies several named
  limits together, for example one per DID and one per address. `check_all`
  takes a key for every named limit, and a missing key is a denial. A request
  is counted only when every limit has room.

## Audit trails

An audit trail is a log you can only add to. Use it to keep a record of what an
agent did that nobody can quietly edit.

Each entry holds the hash (a fingerprint) of the entry before it. So if someone
changes or removes an entry in the middle, the chain breaks.

```python
import os, tempfile
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.accountability.audit_trail import (
    AuditTrail, signed_head, signed_export, verify_export, load_trail, verify_against_head,
)

signer = Signer.from_keypair(generate_did_key_identity())
key = signer.get_public_key_multikey()
path = os.path.join(tempfile.mkdtemp(), "audit.jsonl")

trail = AuditTrail(path)
trail.append("payment.approved", actor=signer.did, resource="invoice:42", decision="allow")
trail.append("payment.approved", actor=signer.did, resource="invoice:43", decision="allow")

trail = AuditTrail(path)                  # reopening verifies the file and continues from its head
trail.append("payment.denied", actor=signer.did, resource="invoice:44", decision="deny")
print(len(trail), trail.verify())         # 3 (True, None)

head = signed_head(trail, signer)         # store this where the writer cannot edit it
export = signed_export(trail, signer)
print(verify_export(export, key))         # (True, [])

# Someone cuts the last entry off the file.
lines = open(path).read().splitlines()
open(path, "w").write("\n".join(lines[:-1]) + "\n")

print(load_trail(path).verify())                                            # (True, None)
print(verify_against_head(load_trail(path).entries, head, key))             # (False, ['truncated'])
```

What to know:

- **Opening a trail.** Opening a path that already holds a trail checks it and
  carries on from its head (its latest entry). A file that doesn't check out
  raises `ValueError`.
- **Before each append.** The writer checks whether the file changed since its
  last write: its inode, size, times and last line. It reads the file again
  only when it did change.
  - It adopts entries another writer added.
  - It refuses with `ValueError`, writing nothing, when the file was cut short,
    rewritten or forked behind its back.
- **The file itself.** The path must name a regular file.
  - A symbolic link at the path, or another file swapped in after the trail was
    opened, is refused with `ValueError`.
  - On POSIX the file must also have exactly one hard link and belong to the
    user running the writer. This is checked at open and at every append.
  - Only the last part of the path is checked. A symbolic link in a parent
    folder is followed, so keep the trail in a folder only its writer can
    change.
- **Exact lines.** Every line must be exactly the line the writer writes for its
  entry. A line with an extra key, a key given twice or any other change of
  form is refused with `ValueError` (`entry_malformed`), even when the hash
  chain would still check out.
- **Torn last line.** A crash in the middle of a write can leave a torn last
  line, and then the file no longer opens. `truncate_torn_tail(path)` cuts that
  line off and returns how many bytes it removed. It never runs by itself.
- **Catching a cut-off end.** A shorter chain still checks out on its own. So
  the log alone can't show that entries were cut from its end. A signed head
  can:
  1. `signed_head` signs the entry count and the head hash.
  2. Keep it somewhere the writer can't rewrite.
  3. `verify_against_head` then reports `truncated` or `head_mismatch`.
     A head covers the trail as it was when the head was signed, so check
     with the newest head you have.
  4. To check on open, pass `head=` and `head_public_key=` to
     `AuditTrail(path, ...)`.
- **File safety.** New files are owner-only (mode 0600). Appends take a file
  lock, on Windows too, and each entry is flushed to disk. A program that reads
  the trail waits for a write to finish, so it only sees whole entries.
- **What an entry holds.** The action, actor, resource, decision and timestamp
  are text. The metadata is a dict of JSON values, up to 124 levels deep. The
  trail keeps its own copy of it. Anything else is refused before it is
  written.
- **Very large amounts.** Write a whole number past 64 bits, such as an amount
  in wei, as text: `metadata={"wei": "100000000000000000001"}`.
- **Signed exports.** `signed_export` binds the whole trail to one proof.
  `verify_export` returns `(ok, reasons)`, with reasons such as
  `chain_broken_at_seq:2`, `head_mismatch` or `entry_malformed:1`. The key can
  be a Multikey string, a JWK or a key object. It is the key of the party the
  export names.
- **Human oversight.** A human-oversight attestation
  (`build_human_oversight_attestation`) records that its signer named a
  reviewer and a decision. On its own, it doesn't show that the named person
  reviewed the action. Check one with
  `verify_human_oversight_attestation(attestation, key)`, with its issuer's key.

### Reading one agent's history

`vouch history <did>` shows one agent's past in a single timeline, and checks
each record. It puts the audit trail next to the agent's other local records:
flight recorder, transparency receipts, grants, validator journals and session
vouchers.

- Pass the trail's signed head with `--audit-head` and the keeper's key with
  `--audit-head-key`.
- Without a head, an intact entry shows as unchecked (`no_signed_head`),
  because anyone can write a fresh hash chain.
- An edited entry fails with `hash_mismatch`, and every entry after it is
  `after_broken_link`.

See the Python SDK reference for the flags.

## Reputation checks

`evaluate_reputation(value, policy, subject=<DID>, public_key=<issuer key>)`
decides whether an agent's reputation is good enough for a policy.

- The `subject` is required.
- A signed snapshot is checked against the issuer's key, the subject and its
  validity window.
- A plain `{composite, dimensions}` dict is accepted only with
  `allow_unsigned=True`, because nothing signs it.

```python
from vouch.profiles.reputation.policy import evaluate_reputation, policy_for_stakes

policy = policy_for_stakes("medium")
score = {"composite": 72.0, "dimensions": {"compliance": 80.0}}
evaluate_reputation(score, policy, subject="did:key:z6MkExample", allow_unsigned=True)
# ReputationDecision(allowed=True, composite=72.0, failures=[])
```
