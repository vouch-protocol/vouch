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
- **Who the budget is from.** The credential names its issuer, and its proof
  has to be that issuer's own. Pass the key you looked up for the credential's
  own issuer as `public_key`. To pin the principal you expect, add
  `issuer_did=principal.did`. A budget with no issuer is refused with
  `budget_issuer_missing`. One whose proof does not name a key of its issuer,
  whose `did:key` issuer is not the key that checked it, or whose issuer is
  not the one you pinned, is refused with `budget_issuer_mismatch`.
- **Amounts.** Amounts are exact decimals above zero. Pass money as a string or
  an integer (`"40.25"`). A string holds the digits 0 to 9 and at most one
  point, so write `"1000"`, not `"1e3"` or `"1_000"`. These are refused: zero, a
  negative, a NaN, an out-of-range amount, and an amount with more than 30
  decimal places. Running totals are added exactly, so an amount a hair over a
  limit is over it.
- **Currency and counterparty.** Every payment names its currency. When the
  budget has per-counterparty caps, every payment also names its counterparty.
- **Set a day limit too.** A cap on one counterparty limits that counterparty
  only. Any other one can be paid up to the budget's other limits. So set
  `daily` as well, as in the example above.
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
  in one step, so two payments at the same moment can't both use the same room
  under the limit. `check_payment` only checks, for a dry run.
  `record_payment` only records.
- **What shares a total.** The day's and the month's total belong to the agent,
  the issuer, the currency and the scopes. Every `BudgetVerifier` for those
  shares them, so they carry on when the budget is renewed. To keep two
  budgets for one agent apart, give each its own scope. A cap on one
  counterparty counts for the life of one budget.
- **Where the total lives.** In a limit store. With none given, one store in
  memory serves the whole process, and it ends with the process. It is for one
  process. To keep the totals over a restart, or to share them between
  processes on one computer, pass
  `store=FileLimitStore("/var/lib/myapp/limits.json")` (new in 5.0.0; not in 4.4.1) (from
  `vouch.limit_store`). For several computers, write your own store. It has
  two methods, `read` and `swap`. A payment is allowed only once it is
  counted. When the store can't answer, the payment is refused
  (`limit_store_unavailable`).
- **Give the full path.** Then the program finds the same file from whatever
  folder it starts in. A new file is logged once, with its path, because every
  total in it starts at zero. Add `create=False` once the file exists, and a
  file that is not there is an error.
- **The file is yours alone.** A file that was there before is used only when
  it belongs to the user the program runs as and no other user can change it.
  Its folder has to be yours too, and no other user may add a file or a folder
  to it. No other user may rename anything in the folders above it either (a
  shared folder such as /tmp is fine). Otherwise the store stops and shows the
  command that puts it right. It does the same when you may not write the
  folder. On Linux and macOS, folders the store makes are yours alone. On
  Windows a new folder takes its access list from the folder above it, so keep
  the file under a folder of your own, such as one in `%LOCALAPPDATA%`. On
  Windows, Windows itself says who may change the file and its folders, and the
  command is an `icacls` one. A folder that would give other users rights over
  the files made in it is refused too. An empty file, or one that is not a
  limit file, is refused, never taken as a new start. The store keeps to the
  file it checked. If the file goes away, the file or its folder is replaced,
  or a count in it goes missing or goes back to an older one while the program runs,
  each payment is refused (`limit_store_unavailable`) until the same file is
  back in place, or the program is started again with the right file.
- **Do not put an old copy back while programs use the file.** Each program
  remembers the last count it saw, and refuses a lower one. But when other
  programs go on spending in the old copy, its count can pass the one a program
  remembers. That program then goes on from the old copy's total, which is
  lower than what was really spent. Only someone who can write your file, such
  as you, can put an old copy back.
- **One file for every language (new in 5.1.0).** Python keeps its totals in
  the same file as Go, Rust, C++, .NET, Java, Swift and TypeScript, so programs
  in different languages on one computer count against the same limits. The
  move from 5.0.0 needs a new file too: Python kept a database there, such as
  `limits.db`. This version refuses that file and does not read its totals, so
  every total starts again at zero in `limits.json`.
- **When another program is writing (new in 5.1.0).** A write waits for it up
  to `wait_seconds` (10 by default, at most a day), then is refused with
  `limit_store_unavailable`, as in every language, and changes nothing. A read
  never waits. A program that ended in the middle of a write holds no one up:
  its lock is cleared by itself, also when it ran in another container on the
  same computer. A lock that a TypeScript program left in another container,
  or in a worker thread that was ended, goes away by itself after a minute,
  and until then a write is refused. A program that stood still for so long
  that another one took its turn starts its write again. When its waiting time
  is over by then, the write is refused and changes nothing. When a program is
  killed in the middle of a write and a child process it forked still runs, a
  write may have to wait until that child ends. Only when the lock was made on
  another computer, or in another container on a network folder without file
  locks, does the refusal ask you to delete the lock file it names, once that
  program has ended. Every language takes the same wait: `waitSeconds` in
  TypeScript, Java and Swift, `waitSeconds` as a parameter in .NET,
  `wait_seconds` in C++, `with_wait_seconds` in Rust and `WithWaitSeconds` in
  Go. Programs of version 5.0.0 take turns in a different way, so update every
  program that shares the file, all together. Otherwise a payment may not be
  counted.
- **Budgets from principals you do not know.** The store in memory holds up
  to 100,000 records and 256 MiB. When it is full, a payment is refused with
  `limit_record_full`. It makes room only by dropping the totals of budgets
  that have ended, never those of a live one. If your service takes budgets
  from principals it does not know yet, pass `issuer_did=`, or give each
  principal's verifiers a store of their own.
- **If your code keeps its own count.** A new `BudgetVerifier` starts from what
  the store already holds. So if your code puts earlier payments back with
  `record_payment` each time it makes one, take that out, or give that
  verifier `store=MemoryLimitStore()` (from `vouch.limit_store`).
- **How much one record holds.** One record holds an agent's totals and the
  caps of its live budgets, up to 1 MiB. That is room for several thousand
  budgets with capped counterparties. A payment that needs more room is
  refused with `limit_record_full` until older budgets end.
- **The clock.** If the computer's clock is set back, payments still count on
  the latest day already used, and a budget ends by the later of the clock and
  the last payment counted. A payment refused for that also says
  `clock_behind_last_payment:<time>`. It passes once the clock reaches that
  time. If the clock was ahead by mistake, `budget.reset_totals()` starts the
  totals again at zero, and `record_payment` puts back what was spent. The
  time a payment is recorded at, and the time of a reset, have to fall inside
  the budget's dates.
- **In your tests.** Pass `store=MemoryLimitStore()` (from `vouch.limit_store`)
  to start each test at zero.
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
  - A whole-number `amount` with 20 digits or more goes in as text, such as
    `"10000000000000000500000000"`. A number that JSON can't hold digit for
    digit is refused with `amount_invalid`.
  - Pass `scope=` to name what the payment is for.

## Payment checks: AP2 and x402

AP2 and x402 are two common ways for an AI agent to ask to pay. Vouch Protocol
does not move money. It checks, before you pay, that the payment fits inside the
budget a person or organisation signed for that agent.

Turn the payment request into a small dict with `amount`, `currency` and `payee`,
and hand it over with the budget:

```python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.budgets import build_budget_credential, verify_mandate_within_budget

principal = Signer.from_keypair(generate_did_key_identity())
agent = Signer.from_keypair(generate_did_key_identity())
budget = build_budget_credential(principal, subject_did=agent.did, currency="USD",
                                 per_transaction=100)

for amount in (80, 120):
    mandate = {"amount": amount, "currency": "USD", "payee": "did:web:vendor.example.com"}
    verdict = verify_mandate_within_budget(
        budget, mandate,
        budget_public_key=principal.get_public_key_multikey(),
        agent_did=agent.did,   # the agent you authenticated
    )
    print(amount, verdict.allowed, verdict.reasons)
# 80 True []
# 120 False ['over_per_transaction:120>100']
```

This checks one payment against the per-payment and per-payee limits. To also
hold a daily or monthly total, spend through `BudgetVerifier.check_and_record`
(above). A budget credential carries one signature (Ed25519). The other SDKs
have `verifyMandateWithinBudget` too, in each language's own style. A runnable
demo is `examples/budget_payment_demo.py`.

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
- **At most 100,000 keys.** `MemoryRateLimiter` counts at most 100,000 keys at
  once. While it is full, a key it already counts goes on as before, and a new
  key is refused with the reason `too_many_keys` until the window of an older
  one ends.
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
  is counted only when every limit has room: under every key, or under none.

## Audit trails

An audit trail is a log you can only add to. Use it to keep a record of what an
agent did that nobody can quietly edit.

Each entry holds the hash (a fingerprint) of the entry before it. So if someone
changes or removes an entry in the middle, the chain breaks.

TypeScript, Go, Rust, C++, .NET, Java and Swift keep the same trail, with the same checks. Writers in every language take turns through a lock file next to the trail, `audit.jsonl.lock`, so a TypeScript writer and a Python writer can share one trail. Containers that share a computer name but not process numbers cannot tell whose lock it is, so give each trail one writer process, or keep its writers in one container.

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
  - A symbolic link at the path is refused with `ValueError`. So is another
    file put there after the trail was opened, unless it holds every entry
    this writer knows.
  - On POSIX the file must also have exactly one hard link and belong to the
    user running the writer. This is checked at open and at every append.
  - Only the last part of the path is checked. A symbolic link in a parent
    folder is followed, so keep the trail in a folder only its writer can
    change.
- **A program that stops in the middle of a write (new in 5.1.0).** It holds
  no one up. The next writer makes a fresh copy of the trail, puts it in the
  place of the old file and goes on there, so nothing the stopped program
  still writes can reach the trail. No entry is lost or written twice. A tool
  that follows the file has to open it again then. Update every program that
  writes one trail together: one of version 5.0.0 does not expect such a copy
  and may stop with an error.
- **A trail opened during a copy (new in 5.1.0).** Its last line is not
  certain yet, because the copy may lack it. Until this writer adds its first
  entry, that one line may differ, and no other. Anyone who can write to the
  trail's folder could put a copy file there to cause this, so keep the folder
  to its writers. A signed head is what proves the trail.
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

### Every guard records by itself (new in 5.0.0)

Yes, it is automatic. Each guard writes one entry for each decision, allowed or
refused, before the answer goes back to the caller. Guards in all 8 SDKs and
the MCP guard (Python and npm) do it.

**Where.** `vouch-audit.jsonl`, next to the policy file, in the same folder as
the stop list `vouch-revoked.json`. With rules written in code and no policy
file, it is in the current folder.

**The file.** One JSON line for each decision. Each line holds the hash (a
fingerprint) of the one before it, so a changed or missing line shows. Several
server processes can share one file. They take turns through a lock file,
`vouch-audit.jsonl.lock`.

**An entry holds** the time, the agent's DID, the tool or route, what it acts on,
the decision (`allowed` or `denied`), the reason for a refusal, the credential's
id and the policy's id (a SHA-256 of the policy). It never holds the call's
arguments, a request body or secrets. For an MCP tool with no resource template,
what it acts on is left out, because it would be the arguments.

```json
{"seq": 0, "timestamp": "2026-12-27T09:14:05Z", "action": "delete_file", "actor": "did:key:z6Mk...", "resource": "reports/q3.csv", "decision": "denied", "metadata": {"policyId": "sha256:9f2c4b7e...", "verified": true, "reason": "no matching rule", "credentialId": "urn:uuid:3f8a1c2e-..."}, "prev_hash": "0000...", "entry_hash": "227f3e77..."}
```

**Read it** with `vouch history did:key:z6Mk...`. No flags are needed. It looks
next to the policy a server there would load (`VOUCH_POLICY` or
`./vouch-policy.json`), else in the current folder. `vouch policy check --show`
prints where a guard records.

**Change it** in the policy file:

- `"audit": false` turns it off.
- `"audit": {"file": "logs/audit.jsonl"}` uses that file. A path that is not
  whole is read from the policy file's folder.
- `"audit": {"required": true}` refuses a call whose entry could not be
  written, with the reason `audit not written`. Use it for strict compliance.
  A required trail also waits until each entry is saved to disk before the
  caller gets the answer, so each call takes a few milliseconds longer.
  Without `required`, the guard hands each entry to the system, which saves
  it to disk soon after.
- They combine: `"audit": {"file": "logs/audit.jsonl", "required": true}`.

Or in code, which wins over the policy:

| SDK | Turn it off | Use another file, and require it | Where it records |
|---|---|---|---|
| Python | `Guard(policy, audit=False)` | `audit={"file": "logs/audit.jsonl", "required": True}` | `guard.audit_path` |
| TypeScript | `new Guard(policy, { audit: false })` | `{ audit: { file: 'logs/audit.jsonl', required: true } }` | `guard.auditPath` |
| Rust | `GuardOptions::new().audit(Audit::off())` | `Audit::file("logs/audit.jsonl").required()` | `guard.audit_path()` |
| Go | `signer.WithAudit(signer.Audit{Off: true})` | `signer.Audit{File: "logs/audit.jsonl", Required: true}` | `g.AuditPath()` |

C++, .NET, Java and Swift have the same option. In Python, `audit=` also takes a path or an `AuditTrail`.

**At start** the guard logs one line (logger `vouch.audit`, INFO):

```text
Vouch Protocol records every decision in /srv/app/vouch-audit.jsonl. To change it, set "audit" in the policy file. To read it: vouch history <DID>.
```

**A warning at start.** If the default place cannot be written, for example in a
read-only container, the guard keeps serving and warns once:

```text
Vouch Protocol cannot record decisions in <path> (<reason>). Name a folder it can write with "audit": {"file": "..."} in the policy file, or turn recording off with "audit": false.
```

If a file you named cannot be written, the guard refuses to start, with the same
message.

**The agent's side.** The agent keeps its own flight recorder. The server's trail
is the server owner's record, because an agent's record of itself proves little.

### Reading one agent's history

`vouch history <did>` shows one agent's past in a single timeline, and checks
each record. It puts the audit trail next to the agent's other local records:
flight recorder, transparency receipts, grants, vitals service journals and session
live passes.

- With no flags, it reads the trail a guard in that folder writes by default.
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

## The same records in every language

TypeScript, Go, Rust, C++, .NET, Java and Swift can keep the audit trail, commit to an outcome before an action, read an agent's history, pass on a permission with limits, and make a big action wait so a person can stop it. They can also check the reasons given for an action. Writers in every language take turns through a lock file next to the trail, so they can share one file. New in 5.0.0: these records outside Python.

| What | Python | TypeScript | Go | Rust | C++ | .NET | Java and Swift |
|---|---|---|---|---|---|---|---|
| Audit trail | `AuditTrail` | `AuditTrail` | `signer.AuditTrail` | `sdk::AuditTrail` | `vouch::AuditTrail` | `AuditTrail` | `AuditTrail` |
| Commit to an outcome | `commit_outcome` | `commitOutcome` | `signer.CommitOutcome` | `sdk::commit_outcome` | `vouch::commit_outcome` | `Accountability.CommitOutcome` | `Accountability.commitOutcome` |
| Make an action wait | `commit_intent` | `commitIntent` | `signer.CommitIntent` | `sdk::commit_intent` | `vouch::commit_intent` | `Reasoning.CommitIntent` | `Reasoning.commitIntent` |
| Limits on a permission | `verify_capability` | `verifyCapability` | `signer.VerifyCapability` | `sdk::verify_capability` | `vouch::verify_capability` | `Reasoning.VerifyCapability` | `Reasoning.verifyCapability` |

## A governor that restarts carries on

`IssuingEpochs` takes a `store`, such as `FileLimitStore` from `vouch.limit_store`. It writes down each worker's epoch before it publishes it. After a restart, `start` publishes the stored epoch again and returns it, and `cancel` works at once. If the tools turn out to be ahead, `start` goes one epoch after theirs.

`cancel` returns only when every tool says it holds the new epoch. Otherwise it raises `EpochNotConfirmed`, and you call it again. `publish_to(tools, vitals)` from `vouch.profiles.governor.authority` gives each state to every tool first, then to the vitals service, and returns what the tools answered. If one is away, the others still get the state and then it raises. A publish function you write yourself returns what the tools answered. This is in Python. New in 5.0.0.

## Budgets, pacing, reputation and task limits in every language

New in 5.0.0. These four began in Python. Now TypeScript, Go, Rust,
C++, .NET, Java and Swift have them too, with the same names (in each
language's own style) and the same refusal words.

| What you want | The names |
|---|---|
| A spending budget | `BudgetVerifier` (`checkAndRecord`, `checkPayment`, `recordPayment`, `resetTotals`), `buildBudgetCredential`, `verifyMandateWithinBudget` |
| A training pace | `paceEpoch`, `verifyEpoch`, `selectEpoch`, `permits`, `PaceKeeper`, `loadAuthorization`, `checkLoad` |
| A score from signed receipts | `ReputationEngine`, `ReputationLedger`, `evaluateReputation` |
| Limits on each tool call of a task | `compileTask`, `TaskGrantGuard`, `IssuingEpochs` |

```ts
import {
  BudgetVerifier,
  FileLimitStore,
  Signer,
  buildBudgetCredential,
  generateDidKeyIdentity,
} from '@vouch-protocol-official/sdk';

const owner = await generateDidKeyIdentity();
const boss = new Signer({ privateKey: owner.privateKeyJwk, did: owner.did });
const agentDid = (await generateDidKeyIdentity()).did;

const credential = await buildBudgetCredential(boss, { subjectDid: agentDid, currency: 'USD', daily: '120' });
const budget = new BudgetVerifier(credential, {
  publicKey: await boss.getPublicKeyMultikey(),
  agentDid,
  store: new FileLimitStore('/var/lib/myapp/limits.json'),
});

await budget.checkAndRecord('80', { currency: 'USD' }); // allowed
await budget.checkAndRecord('80', { currency: 'USD' }); // over_daily
```

What to know:

- **Refusal words are codes**, such as `over_daily` or `counterparty_required`.
  The figures behind a limit are in `numbers`.
- **Totals that survive a restart.** Give the verifier a `FileLimitStore` with
  the file's full path, in a folder only you can change (a file straight in
  /tmp is refused). Programs on one computer, in any of these languages, can
  share it: Go, Rust, C++, .NET, Java, Swift, Python and TypeScript all use
  the same file, so they count against the same limits. For several
  computers, write a store over your own database: two methods, `read` and
  `swap`.
- **On Windows.** Each language checks who owns the file and its folder and
  who may change them, and a new file is made for your user only. If other
  users could change them, the store refuses and shows the command that fixes
  it. TypeScript asks Windows PowerShell who may change the file, so each read
  or write takes a moment longer there. Python and TypeScript check this
  from 5.1.0.
- **Money is exact.** Pass amounts as text, such as `"40.25"`.
- **A refusal from a pace keeper never means "use your default rate".** Keep
  the last pace.
- **The other pacing checks** (ordering, the device census, proof of restraint,
  compute custody, oversight, registered steps, safety lines, the pipeline
  bound, two-sided disclosure, sealed concerns and the sequential delay) are in
  every language too. The domain grade is used from Python.
