# Budgets, Rate Limits and Audit Trails Reference

Three small modules keep an agent inside its limits and leave a record
that shows what happened. Each one has a runnable snippet below. They
need only `pip install vouch-protocol`.

- `vouch.profiles.budgets` - spending limits an agent cannot exceed
- `vouch.tools.ratelimit` - how many calls a key may make in a window
- `vouch.accountability.audit_trail` - a hash-chained log with signed exports and heads

## Budgets

A principal signs a budget credential for an agent. It sets limits per
transaction, per day, per month and per counterparty. A `BudgetVerifier`
holds the running tally and says yes or no to each payment.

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

- The verifier needs the principal's public key and the paying agent's DID. It
  checks the credential's proof, that the credential is about that agent, and
  that it is inside its validity window. If any of that fails, every payment is
  denied with the reason.
- Amounts are exact decimals above zero. Pass a string or an integer for money
  (`"40.25"`). A zero, a negative, a NaN or an out-of-range amount is refused,
  and so is one with more than 30 decimal places. Running totals are added
  exactly, so an amount a hair over a limit is over it.
- Every payment names its currency. When the budget has per-counterparty caps,
  every payment names its counterparty. Names are compared after
  compatibility forms (fullwidth letters, for example) are normalised, case is
  folded, the ideographic full stops become "." and trailing dots are
  dropped, however many there are, so "ACME.COM", "acme。com", "acme.com."
  and "acme.com.." meet the same cap. A name with an invisible or formatting
  character in it (a soft hyphen or a zero-width space, for example), or a
  character that shows as blank space without being a space (the Braille
  blank U+2800 or a Hangul filler), is refused with `counterparty_invalid`,
  and so is a name longer than 1024 characters.
  A name with a space anywhere inside it ("acme .com") is refused too, and
  so is a combining mark placed to disguise a letter: one after a Latin,
  Greek, Cyrillic or ASCII character, a digit or punctuation ("acme" plus
  an accent mark), one that starts the name, or a run of more than three.
  Devanagari, Thai and other scripts that write vowels and signs with
  combining marks are accepted, and each such name gets its own cap. A
  domain name is compared in its
  ASCII form, so "bücher.example" and "xn--bcher-kva.example" meet the same
  cap, and a label that does not convert cleanly ("xn--zz.com", "acme..com")
  is refused. DIDs and other names with ":" or "/" are compared as written.
  Letters from different scripts that only look alike stay different names,
  so key a cap by DID where that matters.
- Every payment names what it is for with `scope` (default `"payments"`). The
  credential lists the scopes it grants, and a scope it does not list is
  refused with `scope_not_granted:<scope>`.
- `check_and_record` is the call to spend with. It checks and records under one
  lock, so two payments at the same moment cannot both use the same headroom.
  `check_payment` only checks, for a dry run, and `record_payment` only records.
- The tally lives in the process that holds the verifier.
- `verify_mandate_within_budget(credential, mandate, budget_public_key=..., agent_did=...)`
  checks one external payment mandate (a dict with `amount`, `currency` and
  optionally `payee`) against the per-transaction and counterparty limits.
  `agent_did` is required: pass the agent you authenticated. A `payer` or
  `agent` field in the mandate must match it, or the check is refused with
  `mandate_payer_mismatch`. A `payee` must be a string, or an object whose `id`
  is a string (`counterparty_invalid` otherwise). Pass `scope=` to name what the
  payment is for.

## Rate limits

A rate limiter says how many calls one key may make in a window. The key can
be a DID, an address or anything else you count by.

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

On the fourth call, `allowed` is False and `retry_after` says how many seconds
to wait.

What to know:

- `MemoryRateLimiter` is a sliding window: at most `max_requests` in any
  `window_seconds`. It serves one process.
- `RedisRateLimiter(client)` serves many instances. Trim, count and add run in
  one Lua script, so concurrent callers cannot all pass the same headroom. If
  Redis cannot be reached, it denies by default. `fail_open=True` allows
  instead, for deployments where availability matters more than the limit.
  Keep the clocks of all instances in sync.
- `max_requests` is a whole number of 1 or more, and `window_seconds` is above
  zero. Anything else raises `ValueError`.
- `peek_limit` reads the state without counting a request. `reset(key)` clears
  a key.
- `CompositeRateLimiter(base)` applies several named limits at once, for
  example one per DID and one per address. `check_all` takes a key for every
  named limit, and a missing key is a denial. A request is counted only when
  every limit has room.

## Audit trails

An audit trail is an append-only log. Each entry holds the hash of the entry
before it, so a changed or removed entry in the middle breaks the chain.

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

- Opening a path that already holds a trail verifies it and carries on from its
  head. A file that does not verify raises `ValueError`.
- Before each append the writer checks whether the file changed since its
  last write (its inode, size, times and last line), and reads it again only
  when it did. It adopts entries another writer added, and it refuses with
  `ValueError`, writing nothing, when the file was cut short, rewritten or
  forked behind its back.
- The path must name a regular file. A symbolic link at the path, or another
  file swapped in after the trail was opened, is refused with `ValueError`.
  On POSIX the file must also have exactly one hard link and belong to the
  user running the writer, checked at open and at every append. Only the last
  part of the path is checked: a symbolic link in a parent folder is
  followed, so keep the trail in a folder only its writer can change.
- Every line must be exactly the line the writer writes for its entry. A line
  with an extra key, a key given twice or any other change of form is refused
  with `ValueError` (`entry_malformed`), even when the hash chain would still
  verify.
- A crash in the middle of a write can leave a torn last line, and the file
  then no longer opens. `truncate_torn_tail(path)` cuts that line off and
  returns how many bytes it removed. It never runs by itself.
- A shorter chain still verifies on its own, so the log by itself cannot show
  that entries were cut from its end. A signed head can. `signed_head` signs
  the entry count and the head hash. Keep it somewhere the writer cannot
  rewrite. `verify_against_head` then reports `truncated` or `head_mismatch`.
  Pass `head=` and `head_public_key=` to `AuditTrail(path, ...)` to check on
  open.
- New files are owner-only (mode 0600). Appends take a file lock and each entry
  is flushed to disk.
- `signed_export` binds the whole trail to one proof. `verify_export` returns
  `(ok, reasons)`, with reasons such as `chain_broken_at_seq:2`, `head_mismatch`
  or `entry_malformed:1`. The key can be a Multikey string, a JWK or a key object.
- A human-oversight attestation (`build_human_oversight_attestation`) records
  that its signer named a reviewer and a decision. It does not by itself show
  that the named person reviewed the action.

### Reading one agent's history

`vouch history <did>` puts the audit trail next to the agent's other local
records (flight recorder, transparency receipts, grants, validator journals,
session vouchers) in one timeline, and checks each record. Pass the trail's
signed head with `--audit-head` and the keeper's key with `--audit-head-key`.
Without a head, an intact entry shows as unchecked (`no_signed_head`), because
anyone can write a fresh hash chain. An edited entry fails with
`hash_mismatch` and every entry after it is `after_broken_link`. See the Python
SDK reference for the flags.

## Reputation checks

`evaluate_reputation(value, policy, subject=<DID>, public_key=<issuer key>)`
decides whether an agent's reputation meets a policy. The `subject` is required.
A signed snapshot is checked against the issuer's key, the subject and its
validity window. A plain `{composite, dimensions}` dict is accepted only with
`allow_unsigned=True`, because nothing signs it.

```python
from vouch.profiles.reputation.policy import evaluate_reputation, policy_for_stakes

policy = policy_for_stakes("medium")
score = {"composite": 72.0, "dimensions": {"compliance": 80.0}}
evaluate_reputation(score, policy, subject="did:key:z6MkExample", allow_unsigned=True)
# ReputationDecision(allowed=True, composite=72.0, failures=[])
```
