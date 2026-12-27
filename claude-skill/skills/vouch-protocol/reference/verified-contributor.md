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

- It's a Verifiable Credential signed with the `eddsa-jcs-2022` cryptosuite (Ed25519 over JCS-canonicalized bytes). That's the same default format every Vouch Protocol SDK produces.
- It's issued by `did:web:vouch-protocol.com:contributors`.
- That issuer gets its authority from the project root, `did:web:vouch-protocol.com`, through a delegation (a signed grant). So a verifier can walk from the badge back to the root identity.
- The subject is you, the author of the merged commits. So the credit stays correct even when a maintainer relays a contribution for someone else.

## Verifying the badge

Anyone can check the badge with the SDK or the hosted verifier, the same way as any other Vouch Protocol credential.

The issuer's public key is published in the DID document at `https://vouch-protocol.com/contributors/did.json`. In Python:

```python
import vouch

# `credential` is the JSON from the pull request comment or the
# certificate page. The issuer's key comes from the contributor DID
# document.
is_valid, passport = vouch.verify(credential)
print(is_valid, passport.sub if is_valid else None)
```

Badges issued after the project root's grants are re-minted carry a chain back to the root. Those verify with `vouch.verify(credential, trusted_root=["vouch-protocol.com"])` (new in the next release; on 4.4.1 use `trusted_roots=`).

Until then, badges are issued without the chain. They verify against the contributor issuer's DID, as above.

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
