# Vouch Verified Contributor credential

When your pull request to Vouch Protocol is merged, you get a signed credential that says you contributed.

An automated workflow makes it for the person who wrote the merged commits. The project uses its own protocol for this. So the badge is a real Verifiable Credential (a signed, checkable statement), not a decorative image.

## What you get

- A certificate page at `https://vouch-protocol.org/c/<login>/<pr>`.
- A listing on the contributors page at `https://vouch-protocol.org/contributors`.
- A comment on your pull request with the badge, a copy-paste snippet, and the full credential inline.

The badge is offered, never required. Add it to your profile or site if you want to.

## What the credential is

It's a normal Vouch Protocol credential:

- It's a Verifiable Credential with two signatures: `eddsa-jcs-2022` (Ed25519) and `mldsa44-jcs-2024` (ML-DSA-44, which resists quantum computers). That's the same default format every Vouch Protocol SDK produces.
- It's issued by `did:web:vouch-protocol.org:contributors`.
- That issuer gets its authority from the project root, `did:web:vouch-protocol.org`, through a delegation (a signed grant). So a verifier can walk from the badge back to the root identity.
- Badges issued before the move to .org name the project's earlier identity, `did:web:vouch-protocol.com:contributors` under the root `did:web:vouch-protocol.com`. It's the same issuer with the same keys, and those badges keep verifying. Each DID document names its twin under `alsoKnownAs`, but a verifier always checks a badge against the DID it names, so a signature made as one name never passes as the other.
- The subject is you, the author of the merged commits. So the credit stays correct even when a maintainer relays a contribution for someone else.

## Verifying the badge

Anyone can check the badge with the SDK or the hosted verifier, the same way as any other Vouch Protocol credential.

The issuer's public keys are published in the DID document at `https://vouch-protocol.org/contributors/did.json`. For an older badge it's `https://vouch-protocol.com/contributors/did.json`, with the same Ed25519 key. In Python:

```python
import vouch

# `credential` is the JSON from the pull request comment or the
# certificate page. Trust the project root under both of its names.
is_valid, passport = vouch.verify(
    credential,
    trusted_root=["vouch-protocol.org", "vouch-protocol.com"],
)
print(is_valid, passport.sub if is_valid else None)
```

The badge carries a chain back to the root, so it checks out against either name of the root and nowhere else. It carries two signatures, Ed25519 and ML-DSA-44, and so does the root's grant inside it, and both are checked. An older badge that names vouch-protocol.com carries the Ed25519 signature alone, so check that one with `require_post_quantum=False` added.

The certificate page checks the same credential against the published contributor DID document before it shows it.

You can show a badge as often as you like. Vouch Protocol remembers every short-lived credential it accepts until it expires, so a short-lived one can never be used twice. Long-lived ones, such as badges, are meant to be shown many times. A contributor credential is long-lived, so it verifies every time it's shown.

## How it works end to end

1. Your pull request merges.
2. A workflow works out the contributor from the commit authors, skipping the maintainer and bots.
3. It mints the credential and checks it against the published DID.
4. It publishes the certificate page and adds you to the contributors list, then waits for the site to deploy.
5. It posts the congratulations comment on your pull request.

## Links

- Contributors: https://vouch-protocol.org/contributors
- Repository: https://github.com/vouch-protocol/vouch
- Good first issues: https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22
