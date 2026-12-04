# Outcome Evidence Reference

Vouch Protocol proves who acted and under what authority. Outcome evidence proves a
different thing: that an agent's verdict, prediction, or recommendation was fixed
in a digest the committer cannot change, and settled by a party the committer does
not control. With a timestamp anchor the verifier has checked, it was also fixed
before its result was known. It ships in the Python SDK as `vouch.accountability.outcomes`.

## Two credential types

- **OutcomeCommitmentCredential**: a claim committed and signed before the
  outcome is known. The subject carries a salted SHA-256 digest of the
  JCS-canonical claim, so the claim can stay private until settlement yet is
  provably fixed at commit time.
- **OutcomeAttestationCredential**: signed by a settler, who may differ from the
  committer. It reveals the claim and salt, lets anyone recompute the committed
  digest, and binds the observed outcome back to the commitment.

Both are ordinary `eddsa-jcs-2022` Verifiable Credentials, so they verify across
the language SDKs.

## What the record shows

- Fixed claim: the digest covers the claim, so the claim cannot change after
  commit time. In private mode the salt lets you publish only the digest, so the
  verdict cannot be read or front-run before settlement.
- Time: the signed `validFrom` is set by the committer, so on its own it is the
  committer's statement. Ordering before the outcome holds when the commitment
  carries a third-party timestamp anchor (`timestamp_anchor(...)`) that the
  verifier has checked, and the anchor's stamped time is before the settlement
  time. Without a checked anchor, the record shows the claim is fixed, and the
  time is the committer's word.
- Neutral settler: the settlement is signed by whoever observed the result and
  binds to the committed digest, not to trust in the committer.
- Verification rejects any settlement timestamped before its commitment.
- Completeness: a committer can make many private commitments. A track record
  is complete when its ledger publishes every commitment, losses as well as
  wins. Weigh a record by whether its ledger does that
  (`accountability_pointer(publishes_losses=...)`).
- A public claim is shown in the clear, so its commitment is unsalted. A
  commitment with a public claim and a salted digest is refused.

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

Keep `secret` (the claim and salt). It is required to settle a private
commitment later.

## Settle the outcome later

```python
from vouch.accountability.outcomes import attest_outcome, verify_attestation_reasons

settler = Signer.from_keypair(generate_did_key_identity())   # may be a third party

# the settler observes the result and binds it to the commitment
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
them, verification compares the digest, the subject, the cited credential id,
issuer and commit time against the commitment you hold, checks the commitment's
own proof, and rejects a settlement dated before its commitment. Without them,
it checks the settler's proof and that the revealed claim matches the digest the
attestation cites.

`verify_commitment` and `verify_attestation` return `(ok, subject)`. The
`_reasons` versions also return the reasons, such as `proof_invalid`,
`reveal_digest_mismatch`, `digest_mismatch` or `settled_before_committed`.
A wrong settler key gives `proof_invalid`. Malformed signed input gives a
reason, never an exception.

## Reference a record from another credential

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

`vouch.profiles.reputation` keeps a score that the operator updates. Outcome evidence is
the tamper-evident record underneath such a score: a per-verdict artifact the
subject cannot edit. Feed settled attestations into the reputation engine rather
than trusting a self-reported number.

## Runnable demo and disclosure

- Demo: `python examples/accountability_demo.py`
- Defensive disclosure: PAD-071 in `docs/disclosures/`.
