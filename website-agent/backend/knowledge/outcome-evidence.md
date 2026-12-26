# Outcome Evidence Reference

Outcome evidence lets an agent lock in a verdict, prediction or recommendation
before the result is known, and have someone else settle it later.

You'd use it when you want a track record nobody can rewrite after the fact.
Think of writing your prediction on paper, sealing it in an envelope, and
letting a referee open it once the game is over.

Vouch Protocol already proves who acted and under what authority. Outcome
evidence proves something else:

- the claim was fixed in a digest (a fingerprint of the data) that the
  committer can't change, and
- it was settled by a party the committer doesn't control.
- With a timestamp anchor the verifier has checked, it also proves the claim
  was fixed before its result was known.

It ships in the Python SDK as `vouch.accountability.outcomes`.

## Two credential types

- **OutcomeCommitmentCredential**: the sealed envelope. It's a claim committed
  and signed before the outcome is known. The subject carries a salted SHA-256
  digest of the JCS-canonical claim (the claim written in one fixed byte form).
  So the claim can stay private until settlement, yet it's provably fixed at
  commit time.
- **OutcomeAttestationCredential**: the opened envelope. It's signed by a
  settler, who may be someone other than the committer. It reveals the claim
  and salt, so anyone can recompute the committed digest. It also binds the
  observed outcome back to the commitment.

Both are ordinary `eddsa-jcs-2022` Verifiable Credentials, so they verify
across the language SDKs.

## What the record shows

- **The claim is fixed.** The digest covers the claim, so the claim can't
  change after commit time. In private mode the salt lets you publish only the
  digest. So nobody can read the verdict, or trade ahead of it, before
  settlement.
- **Time.** The committer sets the signed `validFrom`. On its own, that's only
  the committer's word. The claim is proven to come before the outcome when
  the commitment carries a third-party timestamp anchor
  (`timestamp_anchor(...)`) that the verifier has checked, and the anchor's
  stamped time is before the settlement time. Without a checked anchor, the
  record shows the claim is fixed, and the time is the committer's word.
- **A neutral settler.** The settlement is signed by whoever observed the
  result, and it binds to the committed digest. It doesn't rely on trusting
  the committer.
- **Order is enforced.** Verification rejects any settlement timestamped before
  its commitment.
- **Completeness.** A committer can make many private commitments. A track
  record is complete when its ledger publishes every commitment, losses as
  well as wins. Weigh a record by whether its ledger does that
  (`accountability_pointer(publishes_losses=...)`).
- **Public claims aren't salted.** A public claim is shown in the clear, so its
  commitment is unsalted. A commitment with a public claim and a salted digest
  is refused.

## Commit a verdict before the outcome

```python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.accountability.outcomes import commit_outcome, verify_commitment_reasons

agent = Signer.from_keypair(generate_did_key_identity())

commitment, secret = commit_outcome(
    agent,
    claim={"asset": "XYZ", "direction": "up", "horizon": "2026-07-01"},
    settlement={
        "method": "market-settlement",
        "locator": "https://example.com/markets/42",
        "resolutionCriteria": "settled price at expiry versus strike",
    },
    private=True,  # publish only the digest; keep `secret` to settle later
)

ok, subject, reasons = verify_commitment_reasons(commitment, agent.get_public_key_multikey())
# ok is True and reasons is []
```

Keep `secret` (the claim and salt). You need it to settle a private commitment
later.

## Settle the outcome later

```python
from vouch.accountability.outcomes import attest_outcome, verify_attestation_reasons

settler = Signer.from_keypair(generate_did_key_identity())   # may be a third party

# the settler checks the commitment (verify_commitment, with the committer's key),
# observes the result and binds it to the commitment
attestation = attest_outcome(
    settler,
    commitment=commitment,
    outcome={"result": "up", "evidence": "https://example.com/markets/42/settle"},
    secret=secret,
    matches=True,
)

ok, subject, reasons = verify_attestation_reasons(
    attestation,
    settler.get_public_key_multikey(),
    commitment=commitment,                                    # always pass it as a third party
    committer_public_key=agent.get_public_key_multikey(),
)
# ok is True and reasons is []
```

A third-party verifier passes `commitment=` and `committer_public_key=`. With
them, verification:

1. compares the digest, the subject, the cited credential id, the issuer and
   the commit time against the commitment you hold,
2. checks the commitment's own proof, and
3. rejects a settlement dated before its commitment.

Without them, it checks the settler's proof, and checks that the revealed claim
matches the digest the attestation cites. Pass `committer_public_key` to check
the signature on the commitment. For a `did:key` committer, the key in its DID
is used when you pass none. For any other committer, such as a `did:web`,
`commitment=` with no key is never a yes: the reason is
`committer_public_key_required` once everything else holds.

The proof on each record must name a key of the party in its `issuer`. Check
each record with the key of the party it names.

Write a whole number past 64 bits in a claim or an outcome as text.

`verify_commitment` and `verify_attestation` return `(ok, subject)`. The
`_reasons` versions also return the reasons, such as `proof_invalid`,
`reveal_digest_mismatch`, `digest_mismatch` or `settled_before_committed`.
A wrong settler key gives `proof_invalid`. Malformed signed input gives a
reason, never an exception.

## Reference a record from another credential

You can point at a settled record from inside another credential:

```python
from vouch.accountability.outcomes import accountability_pointer

pointer = accountability_pointer(
    ledger="https://example.com/markets/42",
    record=attestation["id"],
    subject=agent.did,
)
# embed `pointer` in another credential's subject as an AccountabilityRecord
```

## How it relates to the reputation engine

`vouch.profiles.reputation` keeps a score that the operator updates. Outcome
evidence is the tamper-evident record underneath such a score: one record per
verdict that the subject can't edit. Feed settled attestations into the
reputation engine instead of trusting a number the agent reports about itself.

## Runnable demo and disclosure

- Demo: `python examples/accountability_demo.py`
- Defensive disclosure: PAD-071 in `docs/disclosures/`.
