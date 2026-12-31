# Root of Trust for Machine Identity

This lets a named authority vouch for who an AI agent or robot is. Use it when a verifier wants more than "this key signed it" and needs to know who stands behind the agent.

It's an optional layer on top of the base protocol. It works like this:

1. A verifier pins one Vouch Protocol root (decides up front to trust it).
2. The root recognizes issuers.
3. A recognized issuer vouches for an agent's identity.
4. The verifier confirms any agent by walking a short chain back to the one root it already trusts.

The base protocol is unchanged. An agent's own `vouch init` still makes a self-certifying identity with no authority above it. This layer adds to it. Reach for it when a verifier wants identities backed by a named authority, instead of only what the agent says about itself.

## The problem it solves

A self-issued Vouch Protocol credential rests on whatever the agent claims about itself. With `did:web` that's a domain you control. With `did:key` it's a public key built into the identifier.

Both prove the same key signed the credential. Neither says who stands behind the agent, what model it runs, or who owns it. A verifier that gets a credential from an unfamiliar agent has no authority to point at.

The Root of Trust layer fills that in. An issuer the root recognizes ties the agent's DID to real attributes. That recognition traces back to a root the verifier pinned in advance.

The verifier decides once, up front, which root it trusts. Everything else is checked from the credentials presented. There's no outside certificate authority and no central lookup for each agent.

Think of a passport. You don't know the traveller, but you trust the country that issued it.

## The three credential types

All three are ordinary Verifiable Credential 2.0 documents with an `eddsa-jcs-2022` Data Integrity proof, the same proof used everywhere else in Vouch Protocol.

Each carries exactly one of the trust-layer types below. So a credential made for one place in the chain can't be replayed into another.

### 1. Root of Trust credential (`VouchRootOfTrust`)

The root issues this to itself: issuer and subject are both the root's own DID. It lets the root describe itself.

A verifier pins the root DID. Keeping this credential is optional. It lets a verifier show what the root anchors.

Required shape:

```json
{
  "type": ["VerifiableCredential", "VouchRootOfTrust"],
  "issuer": "did:key:z6MkRoot...",
  "validFrom": "2026-07-12T00:00:00Z",
  "validUntil": "2036-07-09T00:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6MkRoot...",
    "vouchVersion": "1.0",
    "rootOfTrust": {
      "name": "Example Machine Identity Root",
      "scope": ["ai-agent", "robot"]
    }
  },
  "proof": { "cryptosuite": "eddsa-jcs-2022", "...": "..." }
}
```

- `issuer` equals `credentialSubject.id` (self-issued).
- `rootOfTrust.name`: a human-readable name for the root.
- `rootOfTrust.scope`: what the root anchors. Defaults to `["ai-agent", "robot"]`.

### 2. Recognized-issuer credential (`RecognizedIssuerCredential`)

The root issues this. It names an issuer DID and the identity actions that issuer may perform.

`recognizedIn` points back to the root DID, so a verifier can trace the recognition to the anchor it pinned. The holder attaches this credential to what it presents, so the verifier needs no directory lookup.

Required shape:

```json
{
  "type": ["VerifiableCredential", "RecognizedIssuerCredential"],
  "issuer": "did:key:z6MkRoot...",
  "validFrom": "2026-07-12T00:00:00Z",
  "validUntil": "2027-07-12T00:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6MkIssuer...",
    "recognizedActions": ["issueAgentIdentity"],
    "recognizedIn": "did:key:z6MkRoot..."
  },
  "credentialStatus": { "...": "optional revocation entry" },
  "proof": { "cryptosuite": "eddsa-jcs-2022", "...": "..." }
}
```

- `issuer`: the root DID.
- `credentialSubject.id`: the issuer being recognized.
- `recognizedActions`: one or more of `issueAgentIdentity` and `issueRobotIdentity`. Defaults to `["issueAgentIdentity"]`.
- `recognizedIn`: the root DID, linking the recognition back to the anchor.
- `credentialStatus`: optional, for revoking the recognition later.

### 3. Agent identity credential (`AgentIdentityCredential`)

A recognized issuer issues this. Here the issuer is different from the subject. The issuer ties the agent's DID to attributes it stands behind.

This is the piece that turns an agent DID that only speaks for itself into an identity a third party vouches for.

An `AgentIdentityCredential` is different: it is a credential an authority signs about an agent identity. `build_agent_identity_credential` makes one; it does not make an `AgentIdentity` object. It carries one signature (Ed25519).

Required shape:

```json
{
  "type": ["VerifiableCredential", "AgentIdentityCredential"],
  "issuer": "did:key:z6MkIssuer...",
  "validFrom": "2026-07-12T00:00:00Z",
  "validUntil": "2027-07-12T00:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6MkAgent...",
    "identity": {
      "owner": "Example Robotics Inc.",
      "model": "claims-assistant-2",
      "capabilityClass": "financial-read",
      "createdAt": "2026-07-12T00:00:00Z"
    }
  },
  "credentialStatus": { "...": "optional revocation entry" },
  "proof": { "cryptosuite": "eddsa-jcs-2022", "...": "..." }
}
```

- `issuer`: the recognized issuer's DID (not the agent's).
- `credentialSubject.id`: the agent's DID.
- `identity`: a non-empty map of attributes. `owner`, `model`, `capabilityClass`, and `createdAt` are the common ones. You may add more, and they pass through verification.
- `credentialStatus`: optional, for revoking the identity later.

## The anchor-once verification algorithm

A verifier trusts one thing up front: a root DID. Everything else follows from it.

`verify_identity_chain` takes the agent identity credential, the recognized-issuer credential and the pinned `trusted_root`. It walks this chain:

```
action credential          (optional, signed by the agent)
  -> agent identity credential   (signed by the recognized issuer)
    -> recognized-issuer credential  (signed by the pinned root)
      -> pinned Vouch Protocol root
```

Step by step:

1. Check the recognized-issuer credential:
   - verify its proof,
   - confirm its issuer is exactly the `trusted_root`,
   - confirm `recognizedActions` includes the required action (`issueAgentIdentity` by default),
   - reject if the recognition is revoked.
2. Check the agent identity credential:
   - verify its proof,
   - confirm its issuer is the DID the root just recognized,
   - reject if the identity is revoked.
3. Optionally, if the Root of Trust credential is supplied, confirm it's really self-issued by the `trusted_root`.
4. Optionally, if an action credential is supplied, verify it and confirm it was signed by the agent the identity describes. If the action carries a chain of grants, that chain must start at the `trusted_root`, as anywhere else. This is separate from `trust.keys` in a guard policy. There, a key you keep does make that DID a trusted caller.

The result reports `ok`. On success it also gives:

- the `agent_did`,
- the `issuer_did` that vouched for it,
- the `root_did` it anchored to,
- the bound `attributes`.

On failure it returns a structured reason (for example `issuer_not_recognized_for_action` or `identity_not_from_recognized_issuer`). So a caller can see exactly which link broke.

## Offline operation

When the root, the issuer and the agent all use `did:key`, the whole chain verifies with no network. Each `did:key` carries its public key in the identifier itself, so every signature checks locally.

This suits air-gapped verifiers, robots on a factory floor, and edge deployments that can't reach a directory.

For `did:web` issuers, you have two choices:

- pass `allow_did_resolution=True` to fetch keys over the network, or
- pin keys ahead of time by passing a DID-to-public-key map, so verification stays offline.

## Revocation

Both recognition and identity can be revoked through the standard `credentialStatus` field (BitstringStatusList):

- Revoke a recognized issuer to withdraw its authority to vouch for new agents.
- Revoke one agent identity to retire one agent without touching the issuer.

The verifier checks the status entry during the walk and rejects a revoked link. This uses the same revocation system as the rest of Vouch Protocol, so there's nothing new to run.

## The CLI

Four subcommands under `vouch root` cover the full lifecycle:

- `vouch root init`: issue the root's own Root of Trust credential and make the root's key. Run it once to set up a root.
- `vouch root recognize`: issue a recognized-issuer credential from the root, naming an issuer DID and the actions it may perform.
- `vouch root issue-identity`: as a recognized issuer, issue an agent identity credential that ties an agent DID to its attributes.
- `vouch root verify-chain`: walk an agent identity back to a pinned root and report whether it anchors.

The agent's own `vouch init` is unchanged. `vouch root` is the separate authority tool that sits on top.

## Enroll once, then verify against a root

The `vouch root` subcommands handle each credential on its own. For everyday use, two `vouch agent` subcommands wrap the whole flow:

1. Enroll.
2. Verify against a root.

Verifying an action then also verifies the agent identity behind it, as well as the action.

`vouch agent enroll` is the local self-host path:

- The operator holds the recognized issuer key and attests an agent DID.
- It writes a portable identity bundle to a file.
- It also creates the agent's heartbeat lineage file, so the agent's first session starts at genesis.

A bundle puts together the pieces a verifier needs: the agent identity credential, the recognized-issuer credential that proves the issuer is recognized by a root, and optionally an action credential. So an operator can hand off a single file.

```bash
vouch agent enroll \
  --agent-did did:key:z6MkAgent... \
  --attr owner="Example Inc." --attr model=claims-assistant-2 \
  --recognition recognition.json \
  --out identity-bundle.json
# Omit --agent-did to mint a fresh did:key agent identity on the spot.
```

`vouch agent verify` pins one root DID and checks the whole bundle against it:

```bash
vouch agent verify --bundle identity-bundle.json --root did:key:z6MkRoot...
```

If you leave out `--root`, it uses the roots of the policy in use: the ones you saved with `vouch trust <root DID>`. `--policy FILE` names another policy file.

A library verifier reads no saved list: `verify_bundle` and `verify_identity_chain` take the `trusted_root` you hand them.

In the library:

- `build_identity_bundle(identity=..., recognition=..., action=...)` packages the pieces into a portable bundle dict.
- `verify_bundle(bundle, trusted_root=...)` reads the credentials back out and hands them to `verify_identity_chain`. So verifying a bundle verifies the agent identity against the pinned root, as well as any bundled action.
- A malformed bundle returns a clean rejection with reason `bad_bundle`.

## Anyone can self-host a root

There's no special central root. Anyone can run `vouch root init` to set up their own root, recognize their own issuers, and publish the root DID for verifiers to pin.

- An enterprise runs a root for its own fleet.
- A marketplace runs one for the agents it lists.
- A robotics vendor runs one for the machines it ships.

Verifiers choose which roots to trust. So each party stays in control of its own identity, and there's no gatekeeper to ask permission from.

## Four-language byte-identical interop

The Root of Trust layer ships in Python, TypeScript, Rust and Go, and all four produce the same wire format. A recognized-issuer credential signed in one language verifies in the other three.

A chain can even span languages: a root in Go, an issuer in Python, an agent in Rust and a verifier in TypeScript all work together. They share JCS canonicalization (RFC 8785) and the same `eddsa-jcs-2022` proof.

This is the same cross-language promise the base credentials carry, extended to the authority layer.

## When to reach for it

- A verifier wants agent identities backed by a named authority, with one trust decision made up front.
- Identities should carry attributes an issuer stands behind (owner, model, capability class), instead of only claims the agent makes about itself.
- The deployment needs offline verification with no directory lookup.
- You want to run your own root and recognize your own issuers, with no outside certificate authority.

The base `vouch init` identity is still the right starting point for a single self-certifying agent. Add the Root of Trust layer when a verifier needs to anchor many agents to an authority it trusts.
