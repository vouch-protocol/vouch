# Authority Freshness

**Status:** Draft specification (design)
**Applies to:** `vouch.status.authority`, `vouch.guard` (freshness tiers), `vouch.heartbeat`
**Companion demo:** the Authority freshness section at [/demos](../website/src/app/demos/DemosClient.tsx) (`vouch.freshness`)

## 1. Problem

Trust freshness in Vouch Protocol has, until now, been a function of elapsed time. A
SessionVoucher carries an `initialTrust` and a `decayLambda`, and a verifier
computes `trust(t) = initialTrust * exp(-decayLambda * (t - issuedAt))` and
compares it to a per-action threshold (Specification 11.5). Revocation adds a
coarse second signal, but a disconnected verifier only refreshes its revocation
view on a cache interval that defaults to five minutes.

That is not enough for a high-consequence agent. Picture a treasury or trading
agent that holds a valid SessionVoucher. Its mandate is suspended for fraud one
second after the voucher was issued. The voucher's time-decay trust is still far
above threshold, and the revocation cache will not refresh for minutes. Pure
elapsed-time freshness keeps accepting that voucher and authorizes the transfer.
The gap is that a real change in authority state has no way to instantly shrink
the acceptable freshness window for the actions that matter most.

## 2. Why an epoch rather than a fresher timestamp

A timestamp tells you when a voucher was minted. It never tells you whether the
authority behind it has changed since. Those are different questions, and only
the first one has an answer written on the credential, so a verifier working
from time alone has to guess a staleness window that is short enough to be safe
and long enough to be usable. It is guessing because it has no signal for the
thing it actually cares about. A monotonic epoch carries what a clock cannot. A
new epoch is not an opinion about elapsed time, it is proof that a real
transition occurred, published and signed by the authority itself. Walk it
through a treasury agent: at 10:00:00 the agent holds a voucher minted under
epoch 7 and everything about it is valid. At 10:00:04 a fraud signal fires and
the authority republishes its state at epoch 8. At 10:00:06 the agent presents
that voucher for a transfer. It is six seconds old and its time-decay trust is
still comfortably above threshold, so on elapsed time alone the transfer would
go through. Because the verifier has seen epoch 8, it rejects a voucher minted
under epoch 7 as stale, and the window that was notionally five minutes wide
closes in the moment the authority changed. The honest limit is that this only
works once the verifier has learned about the newer epoch, so a verifier that
has not yet refreshed still holds the old view. That is exactly why the
zero-tolerance tier does not rely on a cached epoch at all and falls back to a
live M-of-N co-sign read at the moment of the action.

This framing came out of a public discussion with Sudip Chatterjee
([@aiconsulting4future](https://github.com/aiconsulting4future)), who argued
that freshness has to be a function of both elapsed time and authority state
change, with the consequence of the action setting the threshold, and who
supplied the treasury and trading scenario above where a credential stays
cryptographically valid while no longer representing current authority.

## 3. The idea

Authority Freshness treats the freshness of an action as a function of three
inputs instead of one:

```text
freshness(action) = f(elapsed_time, authority_state_version, consequence)
```

- **elapsed_time** is the existing time-decay computation, unchanged.
- **authority_state_version** is a monotonic counter, `authorityEpoch`,
  published by the principal or issuer in a signed `AuthorityState` credential.
  Any authority-relevant transition (a fraud signal, a suspended mandate, an
  exposure breach, an incident) bumps the epoch and is signed with the same
  `eddsa-jcs-2022` Data Integrity path as every other Vouch Protocol credential.
- **consequence** reuses the tiers already defined for bounded-staleness
  revocation (`routine`, `sensitive`, `critical`), so a deployment carries one
  consequence vocabulary rather than two.

A heartbeat request carries the `authorityEpoch` the agent reports, and the
SessionVoucher records that epoch. A verifier gets each authority's current epoch
and status from the authority's signed `AuthorityState`, which it verifies and
passes to the check as `last_seen_authority_epoch` and `current_authority_status`.
When an authority-relevant transition bumps the epoch, the verifier passes the
new, higher epoch, and any voucher that reports the old one is now stale.

## 4. The collapse rule

For an action whose consequence tier requires state-freshness, a voucher whose
`authorityEpoch` is lower than the highest epoch the verifier has seen for that
authority is rejected, even when its time-decay trust still passes. That is the
window collapsing to now instead of in five minutes. The verifier returns a
clear reason code, for example `authority_epoch_stale:seen=7,voucher=5`.

Reason codes are byte-identical across every language binding, so an audit log
reads the same whichever SDK produced it. When an epoch is not available at all
the verifier still fails closed, rendering the absent side as `?`, for example
`authority_epoch_unknown:voucher=?,seen=9`. Every reason code is pinned by the
shared interop vector.

An epoch is a whole number from 0 to 2^53 - 1. A guard refuses a
voucher epoch outside that range with `authority_epoch_unknown`. The functions
that evaluate freshness directly refuse it with an error in each binding:
`ValueError` in Python, `RangeError` in TypeScript, an error return in Go
(`EvaluateAuthorityFreshness` returns the verdict and an error), and a `Result`
in Rust.

The consequence-to-policy map is:

| Tier        | Behavior                                                              |
|-------------|----------------------------------------------------------------------|
| `routine`   | Time-decay only. Authority Freshness adds nothing.                   |
| `sensitive` | The epoch-collapse rule, enforced locally.                           |
| `critical`  | The epoch-collapse rule and a live M-of-N co-sign, read at action time. |

## 5. Enforced locally vs. checked live

Being explicit about what needs a network call matters for offline verifiers:

- The `routine` and `sensitive` tiers are enforced **locally**. The epoch
  comparison is a comparison of two integers the verifier already holds. There
  is no network call at action time.
- The `critical` tier is the honest limit of a purely local check. When the
  acceptable window is near zero, a cached epoch is not good enough, because the
  authority could have changed state in the moment between the last refresh and
  this action. So the verifier does not trust any cached epoch. It requires a
  live co-sign from an M-of-N quorum (`vouch.identity.threshold`, FROST over Ed25519),
  produced at action time and bound to the action by a nonce. The quorum has to
  be reachable and willing to sign at that instant, which is what reads the
  authority's current state at the moment of the action. The aggregated co-sign
  is a standard Ed25519 signature, so a verifier checks it with the ordinary
  verifier and needs no threshold-signing code of its own.

## 6. The AuthorityState credential

`AuthorityState` is a plain VC Data Model 2.0 credential:

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
  "id": "urn:uuid:...",
  "type": ["VerifiableCredential", "AuthorityState"],
  "issuer": "did:web:treasury.example.com",
  "validFrom": "2026-07-26T10:00:00Z",
  "validUntil": "2026-07-26T10:05:00Z",
  "credentialSubject": {
    "id": "did:web:treasury.example.com",
    "authorityEpoch": 5,
    "status": "active"
  }
}
```

`status` is one of `active`, `suspended`, `incident`, `exposure_breached`, or
`revoked`. `active` is the only value under which a state-freshness action may
proceed; every other value is a transition that bumps `authorityEpoch`. The
credential is signed with `eddsa-jcs-2022`, so it canonicalizes byte-identically
across the Rust core and the Python, TypeScript, and Go bindings, pinned by the
shared interop vector in `test-vectors/authority-state/`.

## 7. Using it

The gate is folded into the one guard (`vouch.guard.Guard`). The policy says which
tiers need a live session and what trust they need, the guard is given a source of
authority facts, and a call names its tier:

```python
import base64, json
from datetime import datetime, timezone

import vouch
from vouch import Call, Guard, Policy
from vouch.autosign import resolve_signer
from vouch.credential import sign_session_voucher
from vouch.crypto import multikey
from vouch.guard import AuthorityFacts
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.validator import HeartbeatValidator

agent = resolve_signer()
keys = vouch.generate_identity()
raw = base64.urlsafe_b64decode(json.loads(keys.public_key_jwk)["x"] + "==")
validator_signer = vouch.Signer(private_key=keys.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw))

# A live session: the validator answers a heartbeat with a voucher
validator = HeartbeatValidator(validator_did=validator_signer.did)
beat = HeartbeatSession(subject_did=agent.did, signer=agent).build_request(now=datetime.now(timezone.utc))
voucher = sign_session_voucher(validator.validate(beat.to_dict()).session_voucher, validator_signer)

policy = Policy.from_dict({
    "version": 1,
    "target": "treasury",
    "trust": {"issuers": [agent.did]},
    "heartbeat": {"trustedValidators": [validator_signer.did]},
    "freshness": {"tiers": {"sensitive": {"requireSession": True, "trustThreshold": 0.9}}},
    "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
})

def authority(issuer, voucher):
    # What this verifier knows: it has seen epoch 7 (a suspension bumped it),
    # and this voucher was minted under epoch 5.
    return AuthorityFacts(last_seen_epoch=7, voucher_epoch=5)

guard = Guard(policy, authority_source=authority)
credential = agent.sign(action="pay", target="treasury", resource="invoice/1")
decision = guard.check(credential, Call("pay", "invoice/1", tier="sensitive", session_voucher=voucher))
print(decision.allowed, decision.reason)
# False authority not fresh
# The log line carries the detail: authority_epoch_stale:seen=7,voucher=5,
# even though the voucher's trust (1.0) passes the 0.9 threshold.
```

The default tier is `routine`, so existing callers see no change until they opt
a higher tier in. Tiers are set under `freshness.tiers` in the policy
(`requireSession`, `trustThreshold`, and `authority` with `enforceEpoch` and
`requireLiveCosign`). When the voucher records a verified state (the validator did
this for a state it trusted), the guard reads its epoch and status from it, and
`AuthorityFacts` only needs `last_seen_epoch`.
