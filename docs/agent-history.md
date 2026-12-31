# Agent History

**Applies to:** `vouch.accountability.history` (Python) and the `vouch history` command

## The problem

Something went wrong, and you need to know what one agent did.

The records are there, but they are spread out. The audit trail has its tool calls. The flight recorder has its log. A transparency log has its receipts. The grants it gave and got are in files. A heartbeat vitals service holds its sessions, its live passes, any revocation, and any proof that its key was copied.

Reading each one takes its own tool. And a record you read is only useful if you can trust it.

`vouch history` reads them all for one agent DID, checks every record, and lays them out in one timeline.

## Using it

```bash
vouch history did:key:z6Mk... \
  --audit-trail audit.jsonl --audit-head audit-head.json --audit-head-key z6Mk... \
  --flight-recorder ~/.vouch/logs/flight_recorder.log \
  --transparency receipts.jsonl \
  --grants ./grants \
  --vitals-dir ~/.vouch/vitals \
  --live-passes live_passes.json
```

Every source is optional, and each one can be given more than once. With no source named, it reads the flight recorder log and the vitals service's data directory from their default places, when they exist.

Add `--json` for JSON instead of a table.

A record is marked ok only when it checks out against something you vouch for. Anyone can make a did:key and sign with it, and anyone can write a fresh hash chain, so the DID or the chain alone proves nothing about who wrote a record.

- Pass the key of each grant issuer, vitals service or other signer you trust with `--key DID=KEY` (a Multikey or a JWK), whatever kind of DID it is. A grant the agent received, or a live pass, from a signer you did not name is shown as unchecked.
- The agent's own did:key is checked from the DID itself: only the agent holds that key.
- An audit head and a log's tree head need both signatures. Give the ML-DSA-44 key of the one who signed it with `--key DID=mldsa:MULTIKEY`. For a head made with an older version, which has one signature, add `--no-require-post-quantum`.
- For a signer of grants, log entries or sessions that signs with a post-quantum proof set, pass its ML-DSA-44 key too, with `--key DID=mldsa:MULTIKEY` (the `publicKeyMultibase` of the ML-DSA-44 key in its DID document). History cannot know a post-quantum proof was expected without it. Without the key, a proof set is unchecked, and a proof set cut down to its Ed25519 proof looks like an ordinary signed record and shows as ok. With the key, the whole proof set is checked, and a grant, log entry or session opening from that signer with no ML-DSA-44 proof fails with `post_quantum_proof_missing`.
- For an audit trail, pass the signed head its keeper made (`signed_head` in `vouch.accountability.audit_trail`) with `--audit-head`, and say whose heads you trust: the keeper's key with `--audit-head-key`, or the keeper's DID with `--audit-head-signer DID` and its key with `--key`. A key passed with `--key` alone does not make its holder a head signer. The n-th `--audit-head` goes with the n-th `--audit-trail`. Without a head, an intact entry is shown as unchecked (`no_signed_head`).
- A head the agent signed itself never counts (`head_signed_by_agent`): an agent vouching for its own trail proves nothing about it.
- Pass the transparency log's key with `--log-key`.

The command never goes to the network.

It exits with 1 when any record failed its check, so a script can stop on it. It exits with 2 on bad input.

## What it reads

| Source | Records about the agent | How each record is checked |
|---|---|---|
| Audit trail (JSONL) | entries whose actor is the DID | its hash, its link to the entry before it, and a signed head that covers it, checked with the key you gave |
| Flight recorder | lines for the DID | nothing to check: the log has no hash or signature |
| Transparency receipts | entries the DID issued or is the subject of | the inclusion proof against the signed tree head, the tree head's signature, and the entry's own signature, with the agent's own did:key or a key you gave. An entry with no signature is unchecked (`entry_not_signed`): a log takes whatever is sent to it |
| Grants | grants the DID issued or received | the issuer's signature, with the agent's own did:key or a key you gave |
| Vitals service `revocations.json` | revocations of the DID | nothing to check: the vitals service's own local list |
| Vitals service `lineage.jsonl` | sessions opened, freezes, resets | each signed session opening with the agent's key; each equivocation proof with the agent's key |
| Live passes | live passes for the DID | the vitals service's signature with a key you gave, checked at the live pass's own start time |

A transparency receipt is one JSON object per line (or a list) with four fields: `entry` (the logged credential), `index`, `proof` (the inclusion proof) and `sth` (the signed tree head).

An old live pass or grant is history, so its expiry is not a failure. Only its signature is checked.

## Reading the result

Every record gets one of four marks:

- **ok**: its check passed, against a key you gave or the agent's own did:key.
- **FAILED**, with a reason: its check ran and failed. Such a record is shown, never hidden, because an edited or forged record is exactly what you are looking for.
- **unchecked**, with a reason: nothing here can vouch for it. Usually no key was given for its signer (`issuer_not_given`, `vitals_not_given`, `no_key_for_signer`), or an audit entry has no signed head covering it (`no_signed_head`, `after_signed_head`). A grant or other record signed with a post-quantum proof set is unchecked with `post_quantum_proof_not_checked` when its Ed25519 proof verifies and you gave no ML-DSA-44 key for its signer; a proof set that is not well formed fails with `proof_malformed`.
- **unsigned**: the format has no signature or hash to check, so it is shown as written.

In an audit trail, an edited entry fails with `hash_mismatch`, and every entry after it is marked `after_broken_link`. Their place in the chain can no longer be trusted. A deleted entry shows up as `sequence_broken`. Against a signed head, every entry the head covers is recomputed from the first one on. A trail cut short fails with `truncated`. A break anywhere in the covered range fails the whole range with `head_chain_broken`, so a forged start followed by the genuine last entry does not pass. A rewritten end fails with `head_mismatch`. A head that does not check with the key you gave, or that names one party but carries another party's signature, fails with `signed_head_invalid`.

A line that cannot be read at all is shown as a failed record too. Dropping it could hide exactly the record you need.

Records are ordered by time. Records whose source gives no time, such as a validator's reset, come last.

## What it never shows

Call arguments from the flight recorder, keys and proof values are never copied into the timeline.

## In code

```python
from vouch.accountability.history import build_history, render_table

records = build_history(
    did,
    audit_trails=["audit.jsonl"],
    audit_heads=["audit-head.json"],
    audit_head_key="z6Mk...",
    vitals_dirs=["/data/vitals"],
    keys={"did:web:boss.example.com": "z6Mk...", "did:key:z6MkVitals...": "z6Mk..."},
    mldsa_keys={"did:web:boss.example.com": "u..."},
)
print(render_table(did, records))
```

`history_json(did, records)` gives the same timeline as one JSON object, with a count for each mark.

## Keeping the sources honest

History checks each record on its own terms. A source on its own cannot prove it is complete, or who wrote it. That is what the signed head of an audit trail is for: keep it somewhere the trail's writer cannot change, and pass it with `--audit-head`.

Vitals service journals and revocation lists are the vitals service's own files, with no signature. Trust them as far as you trust the machine they came from.
