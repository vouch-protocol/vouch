# Vouch Verified Contributor credential

Vouch Protocol issues a signed credential to people who contribute to it.
When you land a merged pull request on the repository, an automated
workflow mints a Vouch Verified Contributor credential for the author of
that pull request's commits. This is the project using its own protocol:
the badge is a real Verifiable Credential, not a decorative image.

## What you get

- A certificate page at `https://vouch-protocol.org/c/<login>/<pr>`.
- A listing on the contributors page at `https://vouch-protocol.org/contributors`.
- A comment on your pull request with the badge, a copy-paste snippet,
  and the full credential inline.

The badge is offered, never required. Add it to your profile or site if
you want to.

## What the credential is

- A Verifiable Credential signed with the `eddsa-jcs-2022` cryptosuite
  (Ed25519 over JCS-canonicalized bytes), the same default format every
  Vouch Protocol SDK produces.
- Issued by `did:web:vouch-protocol.com:contributors`.
- Chained back to the project root authority `did:web:vouch-protocol.com`
  through a delegation, so a verifier can walk from the badge to the root
  identity.
- The subject is the contributor (the author of the merged commits), so
  credit stays correct even when a maintainer relays a contribution for
  someone else.

## Verifying the badge

Because it is a normal Vouch Protocol credential, anyone can verify it with the
SDK or the hosted verifier. The issuer public key is published in the DID
document at `https://vouch-protocol.com/contributors/did.json`. In Python:

```python
import vouch

# `credential` is the JSON from the pull request comment or the
# certificate page. The issuer's key comes from the contributor DID
# document.
is_valid, passport = vouch.verify(credential)
print(is_valid, passport.sub if is_valid else None)
```

Badges issued after the project root's grants are re-minted carry a chain
back to the root, and verify with
`vouch.verify(credential, trusted_roots=["vouch-protocol.com"])`. Until then,
badges are issued without the chain and verify against the contributor
issuer's DID, as above.

The certificate page verifies the same credential against the published
contributor DID document before it is rendered. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice; long-lived ones such as badges are meant to be shown many times. A
contributor credential is long-lived, so it verifies every time it is shown.

## How it works end to end

1. Your pull request merges.
2. A workflow resolves the contributor from the commit authors, skipping
   the maintainer and bots.
3. It mints the credential and self-verifies it against the published DID.
4. It publishes the certificate page and adds you to the contributors
   list, then waits for the site to deploy.
5. It posts the congratulatory comment on your pull request.

## Links

- Contributors: https://vouch-protocol.org/contributors
- Repository: https://github.com/vouch-protocol/vouch
- Good first issues: https://github.com/vouch-protocol/vouch/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22
