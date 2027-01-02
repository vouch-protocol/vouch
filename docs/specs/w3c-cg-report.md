# Vouch Protocol: Continuous State Verifiability for Autonomous AI Agents

## W3C Community Group Report

**Community Group Report, 25 December 2026**

**Specification revision:** v1.7

---

**This version:**
https://vouch-protocol.com/specs/CG-REPORT/2026-12-25/

**Latest published version:**
https://vouch-protocol.com/specs/CG-REPORT/

**Previous version:**
https://vouch-protocol.com/specs/CG-REPORT/2026-12-04/

**Changes since the previous version:**
[Appendix D](#appendix-d-changes-since-4-december-2026)

**Editor:**
Ramprasad Gaddam (Vouch Protocol), ram@vouch-protocol.com

**Authors:**
Ramprasad Gaddam (Vouch Protocol), Manu Sporny (Digital Bazaar)

**Co-sponsor:**
Manu Sporny (Digital Bazaar), msporny@digitalbazaar.com

**Participate:**
- W3C Credentials Community Group mailing list: public-credentials@w3.org (archives: https://lists.w3.org/Archives/Public/public-credentials/)
- GitHub issues: https://github.com/vouch-protocol/vouch/issues
- Discord: https://discord.gg/mMqx5cG9Y

**License:**
Apache License 2.0

---

## About the Editor

Ramprasad Anandam Gaddam is Director of AI and Machine Learning Engineering at Optum, UnitedHealth Group with extensive experience in designing and operating AI systems at scale within highly regulated industries. Ramprasad's professional focus has centered on the intersection of autonomous AI systems and the regulatory, liability, and accountability frameworks that govern banking, healthcare, and other safety-critical sectors. This perspective, that of a practitioner who must answer regulators, auditors, and patients/customers when an AI system acts, has shaped the design priorities of this specification.

Ramprasad's interest in agent identity standards stems from a concrete operational problem: as autonomous AI agents are deployed to make real-world decisions on behalf of organizations and individuals, existing authentication frameworks (API keys, OAuth bearer tokens, session cookies) do not provide the cryptographic chain-of-custody, intent attestation, or behavioral attestation that regulated environments require. Vouch Protocol began as an attempt to fill this gap using primitives that are already familiar to the W3C community: Decentralized Identifiers, Verifiable Credentials, and Data Integrity proofs.

Ramprasad has 20 years of experience in Healthcare & Manufacturing industries, with over 16 years in healthcare. He is a Master Inventor with 20 patents filed in Blockchain, Cybersecurity, Artificial Intelligence, Healthcare processes & Information Technology. He has 60 defensive disclosures with Vouch Protocol to encourage open adoption. He is a member of other standard boards like The Linux Foundation, Coalition for Content Provenance & Authenticity (C2PA), Content Authenticity Initiative (CAI), Decentralized Identity Foundation (DIF) and IEEE. He is currently employed with Optum, UnitedHealth Group and heads Responsible AI Acceleration Service for Optum Health. He was inducted into UHG Inventor Hall of Fame twice, is a member of Patent Review Boards, Optum National Council & AI Sub-council. He is also UHG AI Review Board member. He is winner of Optum Technology Make IT Happen award twice; it is an annual recognition award from Optum Technology that honors team members who help move tech forward by advancing tech pillars.

---

## Abstract

This specification defines the **Vouch Protocol**, an open standard for establishing **continuous state verifiability** of autonomous AI agents, a layer that sits beneath, and complements, agent identity and delegation specifications.

Where existing agent identity specifications answer *"who is this agent and what are they authorized to do?"*, Vouch Protocol answers the operational follow-on questions: *"is this agent's runtime state still aligned with its authorization?"*, *"how do we maintain trust as the agent operates over time?"*, and *"what does post-quantum migration look like for an agent identity layer?"*

The protocol uses W3C Verifiable Credentials secured with W3C Data Integrity proofs (`eddsa-jcs-2022` cryptosuite), W3C Decentralized Identifiers as the identity format, and the Multikey verification method to support cryptographic agility. It introduces several novel architectural mechanisms: the Identity Sidecar pattern for LLM key isolation, recursive delegation chains with explicit resource binding, continuous trust maintenance via the Heartbeat Protocol, federated validator quorum, and an optional dual-proof post-quantum profile in which a credential carries two independent Data Integrity proofs (one `eddsa-jcs-2022`, one `mldsa44-jcs-2024`) on the same JCS-canonicalized payload bytes.

## Status of This Document

This document is submitted to the W3C **Credentials Community Group** (`public-credentials@w3.org`) for incubation as a Community Group Report. It is not a W3C Standard nor is it on the W3C Standards Track. Publication as a Community Group Report does not imply endorsement by the W3C Membership. Contributions to this document are governed by the [W3C Community Contributor License Agreement (CLA)](https://www.w3.org/community/about/agreements/cla/), under which a limited opt-out and other conditions apply. Learn more about [W3C Community and Business Groups](https://www.w3.org/community/).

Transition pathways under consideration include the W3C Verifiable Credentials Working Group and the Data Integrity Working Group, contingent on demonstrated implementer interest and Credentials Community Group judgment.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Terminology](#2-terminology)
3. [Conformance](#3-conformance)
4. [Data Model](#4-data-model)
5. [Vouch Credential Format](#5-vouch-credential-format)
6. [Identity Model](#6-identity-model)
7. [Signing Operations](#7-signing-operations)
8. [Verification Operations](#8-verification-operations)
9. [Delegation Chains](#9-delegation-chains)
10. [Identity Sidecar Pattern](#10-identity-sidecar-pattern)
11. [Credential Lifecycle and the Heartbeat Protocol](#11-credential-lifecycle-and-the-heartbeat-protocol)
12. [Security Considerations](#12-security-considerations)
13. [Crypto-Agility and Quantum-Safe Profile](#13-crypto-agility-and-quantum-safe-profile)
14. [Privacy Considerations](#14-privacy-considerations)
15. [State Verifiability (Informative)](#15-state-verifiability-informative)
16. [Implementer Interest and Charter Sponsors](#16-implementer-interest-and-charter-sponsors)
17. [Conformance Levels](#17-conformance-levels)
18. [Root of Trust for Machine Identity](#18-root-of-trust-for-machine-identity)
19. [Acknowledgements](#19-acknowledgements)
20. [Appendix A: Relationship to Existing Standards](#appendix-a-relationship-to-existing-standards)
21. [Appendix B: IANA Considerations](#appendix-b-iana-considerations)
22. [Appendix C: Test Vectors](#appendix-c-test-vectors)
23. [Appendix D: Changes Since 4 December 2026](#appendix-d-changes-since-4-december-2026)
24. [References](#references)

---

## 1. Introduction

### 1.1 Problem Statement

Autonomous AI agents are increasingly deployed to take real-world actions across regulated sectors, executing financial transactions, accessing protected health information, authorizing insurance claims, submitting regulatory filings, and operating within critical infrastructure. The operational and regulatory environment for these deployments includes (non-exhaustively):

- **Banking and capital markets**: U.S. SR 11-7 model risk management, FFIEC guidance on AI, SEC Rule 15c3-5, MiFID II algorithmic trading rules, and FINRA notices on AI accountability.
- **Healthcare and life sciences**: HIPAA, HITECH, FDA Software-as-a-Medical-Device guidance, EU MDR, 21 CFR Part 11 for electronic records, and ICH E6(R3) for clinical trial integrity.
- **Insurance**: NAIC Model Bulletin on AI (2024) and NYDFS Cybersecurity Regulation (Part 500).
- **Government and defense**: FedRAMP, CMMC 2.0, U.S. Executive Order 14110, NIST CSF 2.0.
- **Critical infrastructure**: NERC CIP for the bulk power system, TSA pipeline directives.
- **Cross-cutting (EU)**: The EU AI Act, applicable from 2025, imposes auditability and human-oversight obligations on high-risk AI systems.
- **Cross-cutting (post-quantum migration)**: NIST CNSA 2.0, U.S. National Security Memorandum 10, and CNSSP-15 require migration to quantum-resistant cryptography on defined timelines.

Existing authentication mechanisms (API keys, Bearer tokens, OAuth 2.0) were designed for human users and stateless services. Newer agent identity specifications address *who* an agent is and *what* it has been authorized to do. Operators in the regulated sectors above have additional, currently-unmet requirements:

1. **Identity Binding**: Cryptographic proof that a specific agent, controlled by a specific principal, performed a specific action.
2. **Intent Attestation**: Non-repudiable attestation of the action the agent authorized, bound to both the action's name and the specific resource it targets.
3. **Delegation Accountability**: A verifiable chain from human principal to the agent (and any sub-agents) that actually executed the action, with explicit per-link resource scope.
4. **Continuous State Verifiability**: Mechanisms to continuously verify that an agent's runtime behavior remains aligned with its authorized intent, beyond a single point-in-time authentication.
5. **Post-Quantum Migration Path**: A concrete roadmap from current elliptic-curve signatures to quantum-resistant signatures, addressing harvest-now-decrypt-later and retroactive forgery threats.

### 1.2 Design Goals

The Vouch Protocol is designed with the following goals:

- **Standards-Aligned**: Built on W3C Verifiable Credentials, W3C Data Integrity proofs (`eddsa-jcs-2022`), W3C Decentralized Identifiers, and Multikey verification methods. No new cryptographic primitives are introduced where existing standards suffice.
- **Crypto-Agile**: The signature algorithm is selected per-deployment via Multikey and the cryptosuite mechanism. Post-quantum signatures (ML-DSA-44) are on by default through a dual-proof profile in which a credential carries two independent Data Integrity proofs (`eddsa-jcs-2022` and `mldsa44-jcs-2024`) on the same JCS-canonicalized payload bytes, with reference implementations in Python, TypeScript, and Go and published cross-implementation test vectors.
- **Framework-Agnostic**: Operates with any AI agent framework, including the Model Context Protocol (MCP), LangChain, CrewAI, AutoGPT, AutoGen, and custom frameworks, by binding identity to credentials rather than to a specific transport.
- **Fail-Secure**: The default state is untrusted. Identity must be cryptographically proven; there is no fallback to bearer-token or session-cookie authentication.
- **LLM-Safe**: Private keys are never exposed to the LLM context window. The Identity Sidecar pattern (Section 10) is normative.
- **Human-Auditable**: Vouch credentials are readable JSON. Cryptographic proofs attach as sibling objects rather than encasing the payload in opaque encoded strings, enabling direct human inspection during audit and incident response.

### 1.3 Scope

This specification covers:
- The Vouch credential format and its required claims.
- Agent identity using W3C Decentralized Identifiers, with `did:web` and `did:key` as the primary supported methods.
- Signing and verification operations using the `eddsa-jcs-2022` Data Integrity cryptosuite.
- Intent-bound delegation chains for multi-agent systems.
- The Identity Sidecar architectural pattern.
- Credential lifecycle management via the Heartbeat Protocol.
- Credential and key revocation, including credential-level status via W3C BitstringStatusList (shipped across Python, TypeScript, and Go SDKs with a cross-language test vector) and a complementary DID-level revocation registry (`vouch.status.registry`).
- A dual-proof post-quantum profile, used by default, in which a credential carries two independent Data Integrity proofs (one `eddsa-jcs-2022`, one `mldsa44-jcs-2024`) on the same JCS-canonicalized payload bytes, shipped with cross-language reference implementations and test vectors.
- An informative description of the State Verifiability layer.

This specification does NOT cover:
- A normatively-defined reputation scoring algorithm. The Python SDK includes an informative reference algorithm (exponential decay toward baseline, plus clamped action deltas) for illustration; implementers MAY use it, supply their own, or omit reputation entirely.
- Confidentiality of agent intent payloads (a future companion specification will define an optional confidentiality profile for sensitive intents).
- Media provenance (see companion C2PA integration specification).
- Specific AI framework integration APIs (see SDK documentation).
- A profile for people or for service accounts (see "Why AI agents" below).

**Why AI agents.** The scope is a deliberate threat-model choice, not a technical limit. The primitives (delegation, heartbeat renewal and continuous state verifiability) apply to other actors too, and nothing in the cryptography or the data model ties them to AI. Two considerations set the scope:

1. **The defaults are tuned to how AI agents fail.** An AI agent can go wrong quickly and in the middle of a session, through prompt injection, a substituted model or behavioral drift. The defaults are short for that reason: the recommended lifetime of a credential is at most 300 seconds (Section 5.3), an agent renews its session every 60 seconds by default (Section 17.3), and a Session Voucher from the reference validator lasts two minutes (Section 11.8). The same mechanisms work for a steady service account, where the same cadence would be overhead.
2. **A few mechanisms are AI-specific in motivation.** The Identity Sidecar keeps signing keys out of the model's context window (Section 10). Binding an agent's DID to its model weights lets a verifier detect a substituted model (Section 12.4, informative). Canary commitments let a verifier tell a silent agent from a session whose chain was broken (Section 11.7). These mechanisms sit beside the general primitives and do not restrict them.

**Extension to robotics.** Vouch Protocol has already been extended to robotics. The robotics profile (Section 15.1) and the root of trust for machine identity (Section 18) reuse the credential format, the Data Integrity proofs and the revocation mechanism of this specification. The robotics profile also applies the rule that a delegated scope may only narrow (Section 9.5) to physical scopes.

A profile for people or for service accounts would be a separate companion specification with defaults of its own.

---

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [BCP 14] when, and only when, they appear in all capitals, as shown here.

**Agent**
An autonomous software entity (typically an AI/LLM-based system) that performs actions on behalf of a principal.

**Principal**
The human user or organization that owns and is accountable for an agent's actions.

**Vouch Credential**
A W3C Verifiable Credential conforming to this specification, secured with a Data Integrity proof. It carries the agent's identity, intent payload, optional delegation chain, and optional reputation indicators.

**Passport**
The decoded and verified Vouch Credential. Represents the agent's verified identity and authorized intent at a point in time.

**DID (Decentralized Identifier)**
A globally unique identifier as defined by [W3C DID Core], used to identify agents and principals.

**Multikey**
A verification method type as defined in the [W3C Controlled Identifiers] specification, encoding public key material as a multibase + multicodec string. Algorithm-agnostic across Ed25519, ECDSA P-256, secp256k1, ML-DSA-44, and others.

**Identity Sidecar**
A deterministic co-process that holds the agent's private keys and performs signing operations, isolated from the non-deterministic LLM context.

**Delegation Chain**
An ordered sequence of signed authorization steps from a root principal to the executing agent, establishing a cryptographic chain of custody. Each link binds the authority to a specific resource.

**Heartbeat**
A periodic signed request in which an agent reports that it is running, in sequence, and holding its canary chain. It carries the agent's own report of its actions and behavior. It proves liveness and sequence.

**Validator**
A service that checks heartbeats and issues renewed Session Vouchers as part of the Heartbeat Protocol.

**Session Voucher**
A short-lived credential issued by a Validator quorum, carrying trust decay parameters and scope restrictions.

**Trust Entropy**
The continuous exponential decay of credential trust level over time, enabling risk-proportional access decisions.

**State Verifiability**
The property that an agent's runtime state, including authorization scope, behavioral history, and continuity, can be cryptographically verified at any point in time.

---

## 3. Conformance

A conforming **Vouch Signer** implementation:
- MUST issue Vouch Credentials as W3C Verifiable Credentials with a Data Integrity proof using the `eddsa-jcs-2022` cryptosuite [VC-DI-EDDSA].
- MUST express verification methods using Multikey [W3C Controlled Identifiers].
- MUST include the REQUIRED claims defined in Section 5.
- MUST set `proof.type` to `"DataIntegrityProof"` and `proof.cryptosuite` to `"eddsa-jcs-2022"`.
- MUST canonicalize the credential payload using JSON Canonicalization Scheme (JCS) [RFC 8785] prior to signing.
- SHOULD emit a second Data Integrity proof using the post-quantum cryptosuite defined in Section 13 (the dual-proof profile). The reference implementations do so by default.

A conforming **Vouch Verifier** implementation:
- MUST verify Data Integrity proofs according to [VC-DI-EDDSA].
- MUST validate temporal claims (`validFrom`, `validUntil`) with configurable clock skew tolerance.
- MUST reject credentials where `validUntil` is in the past or `validFrom` is in the future (subject to clock skew tolerance).
- MUST resolve the agent's verification method via DID resolution as specified in Section 8.3.
- SHOULD support DID resolution for `did:web` identifiers.
- MAY support additional DID methods.
- SHOULD also verify the second `mldsa44-jcs-2024` proof on credentials that use the dual-proof post-quantum profile defined in Section 13.

A conforming **Vouch Agent** implementation:
- MUST use the Identity Sidecar pattern (Section 10) to isolate private keys from the LLM context window.
- MUST include an intent payload in every Vouch Credential.
- SHOULD support delegation chains when operating as a sub-agent.

---

## 4. Data Model

### 4.1 Agent Identity

An agent identity consists of:

| Component | Description | Format |
|-----------|-------------|--------|
| **Private Key** | Signing keys (Ed25519 plus ML-DSA-44 by default, as two separate proofs; see Section 13 for the dual-proof post-quantum profile) | Raw bytes; encoded only at rest |
| **Public Key** | Verification key | Multibase-encoded, with multicodec prefix indicating the algorithm |
| **DID** | Decentralized Identifier | `did:web:<domain>` or `did:key:<multibase>` |

### 4.2 Key Storage

Private keys SHOULD be stored encrypted at rest, or in a hardware module or platform key store. Two forms are in use:

- **A locked identity.** The keystore identity that the reference command line writes (`vouch init`) can be locked with a passphrase. The RECOMMENDED scheme is:
  - **Key Derivation**: Scrypt (n=16384, r=8, p=1) with 16-byte random salt
  - **Encryption**: ChaCha20-Poly1305 (AEAD) with 12-byte random nonce
- **A key file.** A key file is one JSON object that names the identity (`id`, a DID) and lists its keys as Multikey verification methods, each carrying its secret half in `secretKeyMultibase`. The Ed25519 key is required and the ML-DSA-44 key is optional. A key file is not encrypted, so a process that reads one unattended can start without a person typing a passphrase. A key file MUST be readable by its owner only (file permissions 0600), and it SHOULD be kept on a volume or in a secret store that only the signing process can reach.

A signing process finds its key through one setting, `VOUCH_KEY`, which names where the key is: a key file, a key held in a cloud key service (`kms:aws:<key>` or `kms:gcp:<key version>`), the key itself, or a throwaway development identity (`ephemeral`). `VOUCH_KEY_PASSPHRASE` opens a locked identity, and `VOUCH_DID` says which identity to use when a keystore holds more than one. With `VOUCH_KEY` unset, the reference tools use the identity that `vouch init` saved. That identity file is sealed, and the random key that opens it is kept in the operating system's own protected store (the macOS Keychain, Windows DPAPI, a TPM through `systemd-creds`, or the Secret Service), so it opens only for the same user on the same computer.

Keys MAY be backed by a hardware security module (HSM), TPM, or platform key store.

### 4.3 DID Document

Agents using `did:web` MUST host a DID Document at `https://<domain>/.well-known/did.json`:

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/multikey/v1"
  ],
  "id": "did:web:agent.example.com",
  "verificationMethod": [{
    "id": "did:web:agent.example.com#key-1",
    "type": "Multikey",
    "controller": "did:web:agent.example.com",
    "publicKeyMultibase": "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
  }],
  "authentication": ["did:web:agent.example.com#key-1"],
  "assertionMethod": ["did:web:agent.example.com#key-1"]
}
```

The Multikey format is algorithm-agnostic. The same `verificationMethod` slot supports Ed25519 (multicodec `ed25519-pub`, varint `0xed01`), ECDSA P-256 (`p256-pub`), ML-DSA-44 (`mldsa-44-pub`, `0x1210`, see Section 13), and additional algorithms as registered. A DID Document MAY contain multiple verification methods to support the dual-proof post-quantum profile (Section 13), with one verification method per cryptosuite the issuer is prepared to sign under.

---

## 5. Vouch Credential Format

### 5.1 Overview

A Vouch Credential is a W3C Verifiable Credential [VC-DATA-MODEL-2.0] secured by a Data Integrity proof [VC-DATA-INTEGRITY] using the `eddsa-jcs-2022` cryptosuite [VC-DI-EDDSA].

### 5.2 Example

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://vouch-protocol.com/contexts/v1"
  ],
  "id": "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
  "type": ["VerifiableCredential", "VouchCredential"],
  "issuer": "did:web:agent.example.com",
  "validFrom": "2026-04-26T10:00:00Z",
  "validUntil": "2026-04-26T10:05:00Z",
  "credentialSubject": {
    "id": "did:web:agent.example.com",
    "vouchVersion": "1.0",
    "intent": {
      "action": "read_database",
      "target": "users_table",
      "resource": "https://api.example.com/v1/users"
    }
  },
  "proof": {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://vouch-protocol.com/contexts/v1"
    ],
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-04-26T10:00:00Z",
    "verificationMethod": "did:web:agent.example.com#key-1",
    "proofPurpose": "assertionMethod",
    "proofValue": "z3FXQjecWufY46..."
  }
}
```

Two notes on this example:

- **The `id` property is OPTIONAL.** Per VC 2.0, a Verifiable Credential is not required to carry an `id`. Vouch Credentials whose verifier-side audit chain is the `proof.created` + `issuer` + JCS-canonical bytes (the common case for ephemeral, short-lived intent assertions) MAY omit `id`. A `urn:uuid` value is RECOMMENDED for credentials that are persisted, replayed, or correlated across audit logs.
- **The `intent` object is an authorization capability in shape.** A reader familiar with ZCAP-LD will recognize the `action` / `target` / `resource` triple as an unscoped invocation of a capability. Vouch deliberately uses RFC 8785 JCS canonicalization rather than JSON-LD canonicalization, and binds each delegation link to an explicit `resource` (Section 9); Appendix A summarizes the trade-offs and the prior-art relationship to ZCAP-LD.

### 5.3 Required Properties

| Property | Required | Type | Description |
|---|---|---|---|
| `@context` | REQUIRED | Array | MUST contain `https://www.w3.org/ns/credentials/v2` and the Vouch context URL. |
| `id` | OPTIONAL | URI | A unique identifier for the credential. RECOMMENDED (UUID URN form) for credentials that are persisted, replayed, or correlated across audit logs; MAY be omitted for ephemeral, short-lived intent credentials. Aligns with VC 2.0, which makes `id` optional. |
| `type` | REQUIRED | Array | MUST contain `"VerifiableCredential"` and `"VouchCredential"`. |
| `issuer` | REQUIRED | DID | The DID of the issuing agent. |
| `validFrom` | REQUIRED | Protocol time (Section 8.2) | Timestamp before which the credential is not valid. |
| `validUntil` | REQUIRED | Protocol time (Section 8.2) | Expiration. RECOMMENDED maximum: 300 seconds after `validFrom`. MUST NOT be earlier than `validFrom`. |
| `credentialSubject` | REQUIRED | Object | Contains agent intent. See Section 5.4. |
| `proof` | REQUIRED | Object | Data Integrity proof. See Section 5.5. |
| `credentialStatus` | OPTIONAL | Object or Array | BitstringStatusList reference (Section 11.2). When present, a verifier MUST check it unless the relying party explicitly turns status checking off. |

**Replay protection and `id`.** Replay protection does not use `id`. A verifier recognizes a credential it has already accepted by the credential's issuer and a digest of its proof value (Section 12.2), so a credential without an `id` is covered in the same way as one that has an `id`. When Section 12.2 refuses a second presentation, the verifier reports the code `nonce_replay` (Section 9.3.1).

### 5.4 Credential Subject

The `credentialSubject` object MUST contain:

| Property | Required | Type | Description |
|---|---|---|---|
| `id` | REQUIRED | DID | The DID of the agent the credential describes. For self-issued credentials, equal to `issuer`. |
| `vouchVersion` | REQUIRED | String | Protocol version. Current: `"1.0"`. A verifier MUST refuse a credential whose `vouchVersion` is missing or is not a version it supports. |
| `intent` | REQUIRED | Object | The action being authorized. See Section 5.4.1. |
| `reputationScore` | OPTIONAL | Integer (0-100) | Agent's self-reported reputation score. |
| `delegationChain` | OPTIONAL | Array | Ordered list of delegation links (see Section 9). |

#### 5.4.1 Intent Payload

The `intent` object describes the agent's authorized action. It MUST include:

| Field | Required | Description |
|---|---|---|
| `action` | REQUIRED | The action being performed (e.g., `"read_database"`, `"execute_trade"`, `"submit_claim"`): a non-empty string, or a non-empty array of non-empty strings |
| `target` | REQUIRED (see the grant exception below) | The semantic target of the action (e.g., `"users_table"`, `"order:42"`): a non-empty string, or a non-empty array of non-empty strings |
| `resource` | REQUIRED | A non-empty string naming the resource: a URL (e.g., `"https://api.example.com/v1/users"`), a relative name such as `"reports/q3.txt"`, a database connection string, or an MCP tool URI |
| `delegatee` | OPTIONAL | The DID a grant hands authority to (Section 9). When present it MUST be a DID in the W3C DID syntax: `did:<method>:<method-specific-id>`, where the method is lowercase letters and digits and the id is letters, digits, `.`, `-`, `_`, percent-encoded octets and `:`, not ending in `:`. A DID URL (with a path, `?` or `#`) or text with whitespace is not a DID. It MUST NOT be the credential's own issuer. An intent that names a delegatee makes the credential a grant. |
| `delegateeKeys` | OPTIONAL | The post-quantum public keys of the `delegatee`, when it is a `did:key` (Section 9.2.2): an object with an ML-DSA-44 or ML-DSA-65 key in `mldsa`, an SLH-DSA-SHA2-128s key in `slhdsa128`, or both, each as Multikey text that starts with `u`. |

A verifier MUST refuse an `action` or `target` that is not a non-empty string or a non-empty array of non-empty strings (an empty array, an array holding an empty string, a number, a boolean or an object is refused), and a `delegatee` that is present and is not a DID. A credential whose `delegatee` is its own issuer is a grant to itself; a verifier MUST refuse it in every role, and a signer MUST NOT issue it. The verifier reports `delegation_cycle`, except for a grant embedded in a `delegationChain`: there the shape check of Section 9.2 refuses it first, with `malformed_delegation`.

**Grant exception for `target`.** A grant MAY leave `target` out, and only where it is checked in a grant role: as the signed grant of a delegation link (`parentCredential`, Section 9.2), as a grant in a grant chain or a fleet chain, or when a host checks a grant on its own and says so. A credential presented to act on MUST carry `target`, whether or not it names a delegatee; a verifier MUST refuse such a credential without one, and SHOULD say that a grant without a target is checked only in a grant role.

The `resource` field is REQUIRED to support precise authorization-capability semantics (see Section 9 and [[PAD-021](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-021-inverse-capability-protocol.md)] Inverse Capability Protocol). Implementations MUST NOT issue Vouch Credentials with vague or missing resource bindings. A verifier MUST refuse a credential whose `resource` is missing or is not a non-empty string; it does not check URI syntax. A relying party that expects a particular resource compares `resource` to it exactly.

Application-specific fields MAY be included.

### 5.5 Data Integrity Proof

The `proof` object MUST conform to [VC-DATA-INTEGRITY] using the `eddsa-jcs-2022` cryptosuite [VC-DI-EDDSA]:

| Field | Required | Description |
|---|---|---|
| `@context` | OPTIONAL | A copy of the credential's `@context`, as [VC-DI-EDDSA] describes. A signer writes it whenever the credential has an `@context`. When a proof carries it, the credential's `@context` MUST start with every value of the proof's `@context`, in the same order, or the verifier MUST refuse the proof; the proof configuration is then hashed with the proof's `@context`. A proof without it remains valid and is hashed with the credential's `@context`, as before. |
| `type` | REQUIRED | MUST be `"DataIntegrityProof"` |
| `cryptosuite` | REQUIRED | MUST be `"eddsa-jcs-2022"` for the classical proof. For the dual-proof post-quantum profile (Section 13), a second proof object in the same `proof` array uses `"mldsa44-jcs-2024"`. The earlier composite identifier `"hybrid-eddsa-mldsa44-jcs-2026"` is refused by the reference implementation as of release 4.0. |
| `created` | REQUIRED | Protocol time (Section 8.2) |
| `verificationMethod` | REQUIRED | DID URL of a verification method of the issuer (e.g., `did:web:agent.example.com#key-1`). The DID before `#` MUST equal `issuer`. A `did:key` issuer names its key the way the `did:key` method does, with the key value as the fragment: `did:key:<multibase>#<multibase>`. For an `eddsa-jcs-2022` proof by a `did:key` issuer, a verifier MUST accept exactly two names, that one and the earlier `did:key:<multibase>#key-1`, and MUST refuse any other fragment (another key's value, any other label) and a method with no fragment. Post-quantum proofs keep `#key-2` (ML-DSA) and `#key-3` (SLH-DSA) for every DID method, `did:key` included. A `did:key` encodes only its Ed25519 key, so its DID document has no `#key-2` or `#key-3` entry and those fragments cannot be resolved from the DID alone: a verifier checks a `did:key` issuer's post-quantum proofs with keys it was given out of band (pinned), and a verifier that only resolves DIDs cannot check them. A `did:web` or `did:webvh` issuer publishes those keys in its DID document. |
| `proofPurpose` | REQUIRED | MUST be `"assertionMethod"` |
| `proofValue` | REQUIRED | Multibase-encoded signature. For `eddsa-jcs-2022`: `z` followed by base58btc that decodes to exactly 64 bytes. For `mldsa44-jcs-2024`: `u` followed by base64url without padding, in its one canonical form, that decodes to exactly 2,420 bytes. |

These rules apply to every proof, including each member of a proof set. A verifier MUST refuse a proof that breaks any of them.

The dual-proof post-quantum profile, in which Ed25519 and ML-DSA-44 proofs are computed over the same RFC 8785 JCS-canonicalized bytes, is described in [[PAD-040](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-040-hybrid-composite-signature-same-canonical-bytes.md)] (Dual-Proof Same-Canonical-Bytes Property). Algorithm-agnostic verification method resolution via Multikey multicodec discrimination, which lets a verifier route a credential to the correct cryptographic backend without negotiation, is described in [[PAD-041](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-041-multikey-algorithm-agnostic-verification.md)] (Algorithm-Agnostic Verification via Multikey Multicodec).

### 5.6 Transport

Vouch Credentials are transmitted in the `Vouch-Credential` HTTP header of the request to which they pertain. The header value is the credential's JSON text, exactly as issued. It is not Base64URL-encoded or otherwise re-encoded. Transport-binding details:

```http
POST /api/resource HTTP/1.1
Host: api.example.com
Content-Type: application/json
Vouch-Credential: {"@context":[...],"type":["VerifiableCredential","VouchCredential"],...,"credentialSubject":{"id":"did:web:agent.example.com","vouchVersion":"1.0","intent":{"action":"read_database","target":"users_table","resource":"POST https://api.example.com/api/resource#sha256:<hex>"}},"proof":{...}}

{ ...the request body, unmodified... }
```

The credential is bound to the request through `intent.resource`, which names the method as well as the URL, so a credential for one method is never accepted for another on the same URL. For a request without a body (such as GET), `intent.resource` is the upper-case method, a single space and the request URL, for example `GET https://api.example.com/v1/users?page=2`. The URL's path and query are written in one form: each percent escape in upper case, an escape of an ASCII letter, digit, `-`, `.`, `_` or `~` decoded, a `%` that starts no escape written `%25`, and every character other than those and `!$&()*+,;=:@/` (and `?` in the query) written as the percent escapes of its UTF-8 bytes. An empty path is `/`, and a fragment is left out. So `/files/my report` and `/files/my%20report` are both `/files/my%20report`. For POST, PUT and PATCH, and for DELETE when it carries a body, the URL is followed by `#sha256:` and the lowercase hexadecimal SHA-256 of the request body, for example `POST https://api.example.com/api/resource#sha256:<hex>`, so the body stays unmodified and the credential still covers it. A POST, PUT or PATCH with an empty body binds the SHA-256 of zero bytes. A credential for any other method, such as GET, HEAD or OPTIONS, covers no body, so the reference guards refuse such a request when it carries one: when its headers announce one (a `Content-Length` other than 0, or a `Transfer-Encoding`), and when any byte of a body arrives, because HTTP/2 and HTTP/3 can carry a body with neither header. They also refuse, as `invalid resource`, a request whose path holds an empty piece, or whose path or query holds a piece that the policy rules read as `.` or `..`, because the application may resolve or read such a piece differently than the rules do. The shared cases are in `test-vectors/http-resource/vector.json`. The reference guards (the Python `vouch.guard` package and the TypeScript `packages/sdk-ts/src/guard` adapter) read the credential from this header only, and refuse a header larger than the policy's credential size limit (`credential.maxBytes`, 256 KiB by default) and a request that sends two credentials.

**In a JSON body.** A POST, PUT, PATCH or DELETE request whose body is a JSON object MAY carry the credential in the body instead of the header, in the member `vouchProtocol` at the top of that object:

```json
{
  "vouchProtocol": {
    "credential": { "@context": ["..."], "proof": ["..."] },
    "livePass": { "...": "..." },
    "sessionProof": { "...": "..." }
  },
  "amount": 5
}
```

`vouchProtocol` MUST be an object that holds `credential`, `livePass` and `sessionProof` only, each a JSON object, and each may be left out. A `sessionProof` with both signatures is a list of its two proofs (Section 9.2.1). They stand for the headers `Vouch-Credential`, `Vouch-Live-Pass` and `Vouch-Session-Proof`. The credential cannot cover its own text, so the hash in `intent.resource` is the SHA-256 of the JCS form (RFC 8785, as UTF-8) of the body object without the member `vouchProtocol`. A member of that name further down is an ordinary member and is covered. Because the hash is over a canonical form and not over the bytes, a verifier MUST refuse such a body when it names a member twice at any depth, when it holds a whole number outside the 64-bit range, or when it is not valid JSON in UTF-8. Where the resource covers the body, a verifier MUST refuse a request that carries `vouchProtocol` and any of the three headers. Where the resource does not cover the body, a verifier SHOULD leave the body unread and use the headers only. It MUST then tell the application that it did not look in the body, because nobody has checked a `vouchProtocol` member there. A verifier that does take a credential from such a body MUST read the whole body, whatever its content type. It MUST refuse a body that is not JSON in UTF-8, a body that is larger than its limit, a body of a GET or another method that carries none, and a request that uses both places. The whole body counts toward the size limit for credentials.

A deployment MAY also carry the credential alone in the request body with the media type `application/vc+vouch` (Appendix B.1). The reference guards do not read that form. Header size limits apply to the header form, particularly when using the dual-proof post-quantum profile (Section 13.4), so implementations SHOULD set the size limit of their HTTP stack to admit the largest credential they accept.

**Refusals over HTTP.** A guard that refuses a call answers with one of the reasons of Section 10.7 and a status that tells the caller what to do next:

| Status | When | Reasons |
|---|---|---|
| 401 | The caller is not established | `no credential`, `credential not readable`, `untrusted issuer`, `credential did not verify`, `credential already used`, `credential revoked`, `credential suspended`, `grant revoked`, `grant suspended` |
| 403 | The caller is established and the call is not allowed | `credential does not match request`, the rule reasons, `no live session`, `trust below threshold`, `authority not fresh`, `intent not fresh`, `tool is not protected` |
| 413 | The header, or a body the credential is bound to, is larger than `credential.maxBytes` | `credential not readable` with the detail `credential too large`, or `request body too large` |
| 503 | The guard could not answer | `too many credential checks in progress` (and the same for one issuer), `revocation status unavailable`, `grant status unavailable`, a replay store that did not answer |

#### 5.6.1 Transport Independence and Asynchronous Patterns

A Vouch Credential is a JSON payload. The specification defines its **format** and **canonicalization**, not its **delivery channel**. While the synchronous HTTP request/response pattern shown above is the most common transport, the Vouch Credential format is transport-independent and works unchanged across the following operational patterns:

- **Synchronous request/response (the default).** The credential travels in the `Vouch-Credential` header (or, for a deployment that chooses it, the HTTP request body). The work it authorizes completes within the lifetime of a single HTTP exchange. This is the common case for fast operations (read a record, submit a small claim, place a trade) and is fully covered by the format defined above.

- **Asynchronous submit-and-poll.** The agent submits a credential authorizing the *initiation of a long-running job* (`intent.action = "start_report_job"`). The server returns a job identifier. When the agent later polls for the result, a separate Vouch Credential authorizes that polling action (`intent.action = "read_job_result"`, `intent.target = job_id`). Two credentials, two intents, bound to two distinct resources; each verifiable independently.

- **Webhook / callback.** The worker server, on completion of the long-running job, issues its own outbound HTTP request (the webhook callback) carrying its own Vouch Credential. The callback's credential identifies the worker, the result, and any chain of delegation back to the original requester. The original credential authorized the submission; the callback credential authorizes the response.

- **Message queue.** When delivery is brokered through a message queue (Apache Kafka, AWS SQS, RabbitMQ, Google Pub/Sub), the Vouch Credential is part of the queue message payload. The queue transports it; the receiver verifies it on dequeue. The format is identical to the HTTP body form.

- **Filesystem / object-store artifact.** When the work product is a stored artifact (an uploaded report in S3, a generated image in C2PA-bound form, an audit log entry in a write-only ledger), the Vouch Credential is stored alongside the artifact or embedded in its manifest. Verification occurs at retrieval time. Recursive composition with C2PA Content Credentials is described in PAD-014 and PAD-028.

- **Cryptographically-anchored policy decisions (informative).** Where the credential records a deterministic policy decision rather than an intent to act, the bridge described in PAD-059 (Vouch-Amnesia Attestation Bridge) signs the decision asynchronously: a synchronous policy evaluator produces a block / attest / allow verdict at the moment of egress, and an asynchronous signer posts the resulting Verifiable Credential to a local or remote audit log without delaying the operation being evaluated. The credential format is unchanged; the asynchronous signing pattern is the operational extension.

The recursive composition pattern across these transports is the same: an agent that initiates work in pattern (1) and receives an asynchronous result in pattern (2) through (5) can chain the two credentials as a delegation chain (Section 9), so a verifier can prove "agent A authorized job J at time T_1, and worker W returned result R at time T_2, both with cryptographic continuity to the same principal." No specification change is required to support this composition; it follows directly from the credential format and the delegation chain semantics.

Implementations SHOULD NOT assume synchronous HTTP semantics when designing a Vouch-aware system. The credential's expiration window (`validUntil`) and its bound `intent.resource` are sufficient to express short-lived synchronous authorization; longer-lived asynchronous authorization is expressed by issuing additional credentials for each work step rather than by stretching a single credential's validity. Compositions of multiple short-lived credentials are preferable to single long-lived credentials in all of the above patterns.

---

## 6. Identity Model

### 6.1 DID Methods

Vouch Protocol supports multiple DID methods. Implementations MUST support `did:web` and SHOULD support `did:key`. Support for `did:webvh` (Section 6.1.3) is OPTIONAL.

#### 6.1.1 did:web

The `did:web` method [DID Web] uses DNS as the trust anchor.

- **Format**: `did:web:<domain>`
- **Resolution**: HTTPS GET to `https://<domain>/.well-known/did.json`
- **Advantages**: Zero-cost, instant setup, compatible with existing IT infrastructure.
- **Limitations**: Centralized trust (depends on DNS/HTTPS).

#### 6.1.2 did:key

The `did:key` method encodes the public key directly in the identifier.

- **Format**: `did:key:<multibase-encoded-public-key>`
- **Resolution**: The public key is derived directly from the identifier.
- **Verification method**: The key is named with its value as the fragment, `did:key:<multibase>#<multibase>`, as in the DID document the `did:key` method gives. Verifiers also accept the earlier `#key-1` name from a `did:key` signer (Section 5.5).
- **Advantages**: Self-contained; no external resolution required.
- **Limitations**: No key rotation without changing the DID.

#### 6.1.3 did:webvh

This section adds a DID method to Section 6.1. Support for `did:webvh` is OPTIONAL. A verifier that does not support it treats a `did:webvh` issuer as one it cannot resolve.

The `did:webvh` method, version 1.0, is specified by the Decentralized Identity Foundation: [did:webvh v1.0](https://identity.foundation/didwebvh/v1.0/). It is `did:web` with one added part, the SCID, and a DID document that is a verifiable log of its own changes. This section states how Vouch Protocol applies that specification. Where the two differ, the rules here are the rules a Vouch Protocol verifier follows.

##### 6.1.3.1 Format and Location

- **Format**: `did:webvh:<scid>:<domain>[%3A<port>](:<path-segment>)*`.
- **SCID**: exactly 46 base58btc characters, a SHA-256 multihash of the log's opening entry (with every occurrence of the SCID replaced by the text `{SCID}`, canonicalized with JCS). The DID therefore commits to where its history starts.
- **Domain**: two or more ASCII labels, each 1 to 63 letters, digits or hyphens (an internationalized domain is written in its `xn--` form). The last label MUST NOT be all digits or a hexadecimal number. IP addresses in any form and `localhost` are refused. A port is 1 to 65535 with no leading zero.
- **Path segments**: percent-decoded once; a segment MUST NOT be empty, be `.` or `..`, or contain `/`, `\`, a NUL or leading or trailing whitespace.
- **Log location**: `https://<domain>[:<port>]/<segment>/.../did.jsonl`, or `https://<domain>[:<port>]/.well-known/did.jsonl` when there is no path. Each segment is re-encoded per RFC 3986.
- **Fetching**: the log is fetched once, over HTTPS, without following redirects, with the address, size and deadline rules of Section 8.3 step 2. One deadline covers the fetch and the checks, and the verifier checks it again before each entry, so a large log cannot run past it. `did-witness.json` is never fetched and watchers are never contacted.

##### 6.1.3.2 Scope

A verifier that supports `did:webvh` MUST support:

- Logs whose `parameters.method` is exactly `did:webvh:1.0`, with SHA-256 multihashes and log proofs of cryptosuite `eddsa-jcs-2022`. The did:webvh specification permits exactly this cryptosuite for log entries and requires a resolver to reject any other, so a log entry carries no ML-DSA proof. The DID document in the entry can list an ML-DSA key.
- The full DID syntax above.
- Verification of every entry: SCID, entry hash, version numbering, `versionTime` order, parameters, the keys allowed to sign each entry, pre-rotation (`nextKeyHashes`), and each `state.id`.
- The latest entry's `state` as the DID document, with the log's metadata (`versionId`, `versionTime`, `created`, `updated`, `scid`, `portable`, `deactivated`, `ttl`, `witness`, `watchers`).
- Resolver options that select one version by `versionId`, `versionTime` or `versionNumber`. Credential verification always uses the latest entry.

##### 6.1.3.3 Log Verification

The verifier reads the whole log before it trusts any entry, and a failure anywhere refuses the whole log, even when the caller asked for an earlier version. The checks run in the order below, and the first one that fails decides the error code and text. This is the order of the reference module (`vouch/did/webvh.py`), and the shared vectors (`test-vectors/did-webvh/vector.json`) pin the result of every multi-fault case.

1. **The bytes and the lines.** The log is within the size limit, does not start with a byte order mark, and is UTF-8. It is split on `\n` (one final newline is allowed) into at least one and at most `maxEntries` lines. Then each line, in order:
   1. it is not blank, it is at most `maxLineBytes` long, it does not end with `\r` (no CRLF), it is one JSON object, it nests at most 64 levels, it repeats no member name, it holds no number outside plus or minus (2^53 - 1), and it holds no lone surrogate;
   2. it has exactly the members `versionId`, `versionTime`, `parameters`, `state` and `proof`, with `versionId` and `versionTime` strings and `parameters` and `state` objects;
   3. `proof` is a non-empty list of at most `maxProofs` objects.

   Every line is read this way before any entry is verified.
2. **Each entry, in order.**
   1. No entry follows a deactivated one, or one that emptied `updateKeys` while pre-rotation is off.
   2. `versionId` is `<n>-<entryHash>`: one dash, `n` written without leading zeros and counting up from 1 by one, and an entry hash that is a SHA-256 multihash.
   3. `versionTime` is a valid time, in UTC (`Z` or `+00:00`), later than the previous entry's, and at most 300 seconds ahead of the verifier's clock.
   4. The parameters: no member did:webvh v1.0 does not define, then no `null`, then entry 1 sets `method`, `scid` and `updateKeys`, then each parameter in this order: `method` (`did:webvh:1.0`, never downgraded), `scid` (entry 1 only), `updateKeys` (Ed25519 Multikeys, at most `maxUpdateKeys`, no duplicates), `nextKeyHashes` (at most `maxNextKeyHashes`, no duplicates), `witness` (empty), `watchers`, `portable` (`true` in entry 1 only), `deactivated`, `ttl` (a whole number from 0 to 2^31).
   5. Pre-rotation: when the previous entry left `nextKeyHashes` non-empty, this entry lists `updateKeys`, every one of them hashes into the previous `nextKeyHashes`, and it gives a new `nextKeyHashes` (an empty list switches pre-rotation off).
   6. For entry 1, the SCID: `parameters.scid` is the DID's SCID, and the SCID is the hash of the entry with the SCID written as `{SCID}`.
   7. The entry hash: the base58btc multihash of the JCS form of the entry without its proof, with `versionId` set to the previous entry's full `versionId` (to the SCID for entry 1).
   8. Every proof, in order: only the members `type`, `cryptosuite`, `verificationMethod`, `created`, `proofPurpose` and `proofValue`, all but `created` present; `type` `DataIntegrityProof`; cryptosuite `eddsa-jcs-2022`; `proofPurpose` `assertionMethod`; a valid `created` when present; a `verificationMethod` of the form `did:key:<multikey>#<multikey>` with an Ed25519 key; that key, exactly as written, among the `updateKeys` in force (the entry's own for entry 1 and under pre-rotation, otherwise the previous entry's); and a strict Ed25519 signature over the SHA-256 hash of the JCS proof options followed by the SHA-256 hash of the JCS entry without its proof.
   9. `state.id` is a bare `did:webvh` DID with the log's SCID, and it is entry 1's `state.id`. A change is `invalidDid` when the DID is not portable and `unsupported` when it is.
3. **The log as a whole.** Some entry's `state.id` is the DID being resolved; the version seen before (Section 6.1.3.6) is still in the log; the version query, if any, names an entry; and last, the selected entry is not the deactivated latest one.

##### 6.1.3.4 Refusals

A verifier MUST refuse the following, each with a fixed error code (Section 6.1.3.7):

- A non-empty `witness` parameter (`unsupported`).
- A `state.id` that changes: `invalidDid` when the DID is not portable, `unsupported` when it is portable (moving a DID). A first entry with `portable: true` is accepted while the DID stays where it is.
- Any `method` other than `did:webvh:1.0` (`unsupported` for a version-shaped value such as `did:webvh:0.5` or `did:webvh:2.0`, `invalidDid` otherwise).
- A domain whose `%XX` escapes decode to non-ASCII text, that is an internationalized domain in its U-label form (`unsupported`; write the `xn--` form). Raw non-ASCII characters in the DID, a single-label domain, an IP address or `localhost` are `invalidDid`.
- A DID URL, that is a DID followed by a path, query or fragment (`unsupported`). Resolution returns the DID document and does not dereference DID URLs or add implicit services.
- A deactivated DID, when the latest entry is the selected one (`deactivated`). An earlier version can be queried, and its metadata then says `deactivated: true`.
- A log proof of any cryptosuite other than `eddsa-jcs-2022`, and ML-DSA keys in `updateKeys`.
- A log that is larger than the verifier's limits (`tooLarge`).

A `did:webvh` DID is never treated as the `did:web` DID at the same location, and the two prefixes (`did:web:` and `did:webvh:`) are always compared with their trailing colon.

##### 6.1.3.5 Using the Selected State

The selected state is the DID document for credential verification, under the same rules as Section 8.3 for `did:web`:

- The state's `id` MUST be the DID exactly.
- The verification method the credential's proof names MUST have the DID as its `controller` and MUST be listed in `assertionMethod`. Keys in `updateKeys` are for signing log entries only and are never credential keys unless the state lists them under `assertionMethod`.
- **Post-quantum downgrade rule.** When the selected state lists an ML-DSA-44 key under `assertionMethod`, the verifier MUST require the post-quantum proof on the credential (Section 13.2) and check it with that key, so the proof cannot be dropped. The rule is evaluated on the selected state, which is why a verifier that must not accept an older, pre-ML-DSA state keeps the highest version seen (Section 6.1.3.6).
- The issuer DID and the proof's `verificationMethod` MUST NOT carry a query or a path beyond the fragment.

##### 6.1.3.6 Highest Version Seen

A log served later with fewer entries (rolled back) or with a different entry at a known version (forked) is a way to bring back a key the DID's controller has since replaced, or to drop an ML-DSA-44 key the post-quantum rule depends on. A verifier SHOULD record the latest `versionId` it has verified for each DID and refuse a log that no longer contains it. When a log verifies and ends in a deactivation, the verifier records that latest `versionId` before it refuses the DID as deactivated, so a copy of the log from before the deactivation is refused afterwards and a deactivated DID does not come back. The reference resolvers take a record and a `seenVersionId` input, and the Python reference verifiers keep one record per process by default. A record shared between verifiers MUST keep the higher version when a version is put (compare, then set), and a verifier SHOULD read the record again just before it puts and never move it back. A record that has to forget DIDs to stay within its size forgets the one used least recently first, and never forgets a `did:webvh` trusted root.

A verifier MAY keep a verified state and reuse it, for no longer than the log's `ttl` (the Python reference verifiers keep it at most 300 seconds). A `ttl` of 0 means the state is not kept. A kept state is used only while the record has seen no newer version of the DID, and a log handed over by the caller's own fetcher is checked in full every time. The asynchronous verifier follows the same rules as the synchronous one.

##### 6.1.3.7 Trusted Roots, Limits and Error Codes

**Trusted roots.** A `did:webvh` trusted root is the exact DID, SCID included. A bare domain never stands for a `did:webvh` DID, and a root is never widened to the domain or to the `did:web` DID there. A root with a query, path or fragment is refused.

**Limits.** The reference verifiers default to 1 MiB for the log, 1000 entries, 128 KiB per line, 4 proofs per entry, 32 `updateKeys` and 32 `nextKeyHashes`. Every limit is a whole number from 1 to 2^53 - 1. Callers MAY set lower limits. The log size may be raised, and never past 5 MiB. The line size may be raised too (a line is never longer than the log). The entry, proof and key counts are the most a caller may allow.

**Error codes.** Every refusal carries one of these codes, a fixed text, and (when the problem is in one entry) the 1-based line number:

| Code | Meaning |
| --- | --- |
| `invalidDid` | The DID or its log is not valid. |
| `notFound` | There is no log, or no version matches the query. |
| `unsupported` | The DID uses something outside the scope of Section 6.1.3.2. |
| `deactivated` | The selected version is the deactivated one. |
| `tooLarge` | A size or count limit was exceeded. |
| `timeout` | Resolution took longer than the deadline. |
| `fetchFailed` | The log could not be fetched. |

When a log has several problems, the first check that fails decides the error, and every implementation runs the checks in the order of Section 6.1.3.3. The shared vectors are at `test-vectors/did-webvh/vector.json`, and the Python, TypeScript, Go and Rust implementations each run them, matching the code, the text and the entry number of every case.

**Creating a DID.** The Python reference also creates a new `did:webvh` DID for an Ed25519 key (`vouch.did.webvh.create_log`, and `vouch init --webvh` on the command line): one log entry whose `updateKeys` is that key, with `portable: false`, and a state that lists the same key as `<did>#key-1` under `assertionMethod`. The `create` cases in the shared vectors fix its output byte for byte. Later entries (new keys, pre-rotation, deactivation) are made with the Decentralized Identity Foundation's `did:webvh` tools.

### 6.2 Key Generation

Implementations MUST generate Ed25519 keys using a cryptographically secure random number generator (CSPRNG). The public key MUST be encoded as a `Multikey` with the appropriate multicodec prefix (`0xed01` for Ed25519). Private keys MUST NOT be transmitted, logged, or exposed to the LLM context window.

---

## 7. Signing Operations

### 7.1 Credential Issuance

To issue a Vouch Credential, the signer:

1. Constructs the credential object with all REQUIRED fields (Section 5), without `proof`.
2. Constructs the proof options, and when the credential has an `@context`, adds a copy of it to them as `@context`. The proof configuration is every proof property EXCEPT `proofValue`, so it carries that `@context`, and so does the attached proof.
3. Canonicalizes the proof configuration and the credential, each with JSON Canonicalization Scheme (JCS) [RFC 8785].
4. Computes the SHA-256 digest of each and concatenates them, the proof configuration's digest first: 64 bytes in all.
5. Signs those 64 bytes using the Ed25519 private key.
6. Adds `z` followed by the base58btc encoding of the signature as `proof.proofValue`.

This is the `eddsa-jcs-2022` procedure of [VC-DI-EDDSA]. Verifiers MAY also accept the earlier signing input (a single SHA-256 digest over the JCS form of the credential with its unsigned proof attached), so that credentials issued before this alignment keep verifying. Issuers MUST NOT produce it.

**Whole numbers.** A signed document holds only whole numbers from -2^63 to 2^64 - 1. An issuer MUST NOT sign, and a verifier MUST refuse, a document whose JSON text holds, at any depth, a number with no fraction and no exponent outside that range: JSON readers do not agree on its value. A larger amount is carried as a string. A number written with a fraction or an exponent is a double, serialized as [RFC 8785] describes. An implementation whose number type keeps no difference between `1e+21` and the whole number it stands for MAY refuse a whole value of that type outside the range too.

### 7.2 Algorithm Restriction

This specification mandates the `eddsa-jcs-2022` cryptosuite for v1.0 conformance. Implementations SHOULD also support the post-quantum `mldsa44-jcs-2024` cryptosuite as a second Data Integrity proof on the same credential (the dual-proof profile of Section 13).

Algorithm negotiation in the wire format is not supported. The cryptosuite is unambiguously declared by `proof.cryptosuite`.

---

## 8. Verification Operations

### 8.1 Credential Verification

To verify a Vouch Credential, the verifier:

1. Parses the credential JSON and checks its shape (Section 5): the `@context`, the types, an `issuer` that is a DID, a supported `vouchVersion`, an `intent.resource` that is a non-empty string, and `validFrom` and `validUntil` as protocol times with `validFrom` no later than `validUntil`.
2. Checks every proof's `type`, `cryptosuite`, `proofPurpose`, `verificationMethod`, `proofValue` form and, when present, its `@context` (Section 5.5).
3. If the credential carries a delegation chain, applies the chain's size guard and requires trusted starting points before any signature is checked (Section 9.3).
4. Obtains the issuer's public key: a key the relying party supplies, the key a `did:key` issuer encodes, or the key of the `did:web` verification method the proof names (Section 8.3). If no key can be obtained, verification fails. Anyone can make a `did:key` in a moment, so when the relying party supplies no key source, a `did:key` issuer is accepted only when the relying party named that DID (as a trusted issuer or root, or with its key); the reference verifiers refuse any other `did:key` issuer with the reason that it was not pinned or listed.
5. Recomputes the signing input of Section 7.1 (the SHA-256 of the canonical proof configuration followed by the SHA-256 of the canonical credential without `proof`) and verifies the Ed25519 signature against the public key. A public key that is not canonical or has small order, and a signature whose `R` is not canonical or has small order or whose `S` is not below the group order, are refused. Under the dual-proof profile, the proofs the verifier's mode requires MUST all verify (Section 13.2).
6. Validates the validity window: the credential is valid when `validFrom` minus the clock skew is no later than the current time, and the current time is no later than `validUntil` plus the clock skew.
7. Validates `credentialStatus` if present (Section 11.2).
8. Accepts the credential only once (Section 12.2), unless the relying party turned replay protection off.
9. Returns the verified Passport.

A verifier MUST NOT report a credential valid without verifying its proof. An implementation MAY offer a separately named operation that checks only a credential's shape and dates; that operation MUST NOT report who issued the credential.

### 8.2 Clock Skew and Protocol Times

Every protocol time (`validFrom`, `validUntil`, `proof.created`, `proof.expires`, and the times carried by status lists, receipts and other signed objects of this specification) follows one grammar:

`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$`

with `T` and `Z` in upper case, ASCII digits only, years 0001 to 9999, real calendar days, hours 00 to 23, minutes and seconds 00 to 59, an offset of at most 23:59, and nothing else in the string. The instant, moved to UTC, MUST also fall within the years 0001 to 9999. Fractions are kept and compared at full precision. A verifier MUST refuse a time that does not follow this grammar, and MUST refuse a current time supplied without a time zone.

Implementations SHOULD allow a configurable clock skew tolerance. The RECOMMENDED default is 30 seconds. A skew outside 0 to 120 seconds MUST be refused.

### 8.3 DID Resolution

For verification, the verifier MUST resolve the agent's DID Document to obtain the public key:

1. Parse the DID to determine the method (`did:web`, `did:key`, or `did:webvh` where the verifier supports it, Section 6.1.3). For `did:key`, the public key is the one the identifier encodes.
2. For `did:web`: build the URL per [DID Web], decoding only a `%3A` that precedes a port from 1 to 65535. The host MUST consist of letter-digit-hyphen or punycode labels: no IP literal, no userinfo. No path segment may be empty or `..`, or contain `/`, `?`, `#`, `\` or whitespace. Fetch `https://<domain>/.well-known/did.json` (or the path form) over HTTPS without following redirects, with a response-size limit, a limit on the number of JSON values and a total deadline.
3. Require the DID Document's `id` to equal the DID. Locate the `verificationMethod` the proof names; its `controller` MUST equal the DID, and it MUST be listed in `assertionMethod` (by absolute or relative reference, or embedded). Use the key that method holds, never another key in the document.
4. Decode the `publicKeyMultibase` value. Base58 input longer than 8,192 characters is refused before decoding. Only public-key multicodecs decode as keys, at their exact lengths: `ed25519-pub` 32 bytes, `mldsa-44-pub` 1,312 bytes.
5. Cache the resolved key with a configurable TTL (RECOMMENDED: 300 seconds) and a bounded number of entries.

### 8.4 Failure Modes

Verification MUST fail if any of the following conditions are met:

- The credential's shape breaks Section 5 (including a missing or unsupported `vouchVersion`, an `intent.resource` that is missing or not a non-empty string, or a validity bound that is missing or not a protocol time).
- A proof breaks Section 5.5, or no key for the issuer can be obtained (Section 8.3).
- Data Integrity proof verification fails (signature invalid), for any proof the verifier's mode requires.
- The current time is later than `validUntil` plus the clock skew.
- The current time is earlier than `validFrom` minus the clock skew.
- `credentialStatus` is present and indicates revocation or suspension, or the status cannot be established (Section 11.2), unless the relying party turned status checking off.
- A delegation chain fails Section 9.3, or carries no trusted starting point.
- The credential was already accepted (Section 12.2), unless the relying party turned replay protection off.
- The credential, a grant above it, a proof or a status list the check depends on has ended by the time the check finishes.

A check can take time, for example while a key or a status list is fetched. A verifier MUST refuse a credential that ends while it is being checked.

### 8.5 Refusal Codes and Help (Informative)

A refusal gives a short fixed `reason`. When a chain of grants is the problem, a credential was already used, or a job card refuses the call, it can also give a `code`: one fixed word, spelled the same in every implementation, so a program can match on it.

| Code | When |
|---|---|
| `link_signature_invalid` | A grant in the chain is not signed, its signature does not check out, or its key was not found |
| `delegation_parent_mismatch` | A grant does not point to the grant above it, or the grants above it were left out |
| `subject_issuer_mismatch` | A grant was used or passed on by someone other than the one it was given to |
| `delegation_cycle` | The chain comes back to someone already in it |
| `untrusted_principal` | The chain does not start with someone the verifier trusts |
| `scope_exceeds_parent` | A grant, or the call, asks for more than the grant above it gives |
| `outside_validity_window` | A grant in the chain has expired, or is not valid yet |
| `delegation_revoked` | A grant in the chain was revoked |
| `verifier_budget_exceeded` | The chain passes a limit on its size, its steps or its total time |
| `malformed_delegation` | The chain, or a grant in it, has the wrong shape |
| `delegation_chain_required` | A chain of grants was needed and none came |
| `nonce_replay` | The credential was already accepted once |
| `job_outside` | The call is not on the job card the owner approved |
| `job_full` | A limited line of the job card has used up its number, for the whole family of agents |
| `job_ask` | The job card says this action needs the owner's yes first |
| `job_arguments_mismatch` | The call's arguments are not the ones its credential signed |
| `job_no_card` | The call names a job, and no job card is in its chain |
| `job_card_misplaced` | A job card sits somewhere other than the first grant of the chain |
| `job_wrong_store` | The server counts the job in another place than the one the card names |
| `job_store_unavailable` | The job's counter could not be read or written |
| `job_stopped` | The owner stopped the job |
| `job_already_used` | This signed call was counted once already |
| `job_pass_missing` | The call under a card counted at a vitals service came with no job pass for that card |
| `job_pass_wrong_vitals` | The job pass is not signed by the vitals service the card names |
| `job_pass_stale` | The job pass is too old, ahead of the guard's clock, lasts too long, or runs past the card's end |
| `job_session_proof_missing` | The call came without a proof by the session key its job pass names |
| `job_session_proof_invalid` | The session proof is not by the pass's session key, is for another call, or is too old |
| `job_paused` | The owner paused this agent and every helper under it, or a rule paused this agent and any helper below it first seen after the pause (the whole job after a second agent in another branch was paused, or after a paused agent kept trying), until the owner's signed word lets it go on |
| `job_frozen` | A second session opened on this agent's key, so the card's vitals service gives it no job pass and counts none of its calls until the owner unfreezes it |

A refusal can also carry `help`: one or two plain sentences on what to do next. The help is fixed text. It MUST NOT repeat what the caller sent. A code or a help sentence never changes the decision.

For the last two conditions, Section 9.3.1 lists the codes. A refusal of a chain that has no code there is reported with its reason.

---

## 9. Delegation Chains

### 9.1 Overview

In multi-agent systems, a root principal may delegate authority through a chain of agents. The Vouch Protocol supports cryptographic delegation chains that preserve accountability at each hop. Delegation in Vouch follows the object-capability tradition: authority originates at a root principal, and at each link it is either restated unchanged or attenuated (narrowed), and never broadened. No delegate can grant more than it holds.

The semantics align conceptually with W3C Authorization Capabilities (ZCAP-LD) [ZCAP-LD] and the broader object-capability tradition, including the restate-or-attenuate model used by UCAN. Vouch aligns with that model but does NOT take a normative dependency on the ZCAP-LD document, whose draft is not currently maintained; ZCAP-LD is tracked informatively (Appendix A). Two design distinctions remain:

- **No JSON-LD requirement**: Delegation links use the same JCS-canonicalized JSON form as the surrounding credential, avoiding JSON-LD canonicalization.
- **Explicit resource binding**: Each delegation link MUST carry a `resource` field, ensuring that capabilities are bound to specific URIs rather than abstract action names.

### 9.2 Delegation Link Structure

Each link in a delegation chain expresses a capability across up to six dimensions: action, target, resource, time, rate, and policy. The link carries the signed grant it came from, and the capability is read from that grant: action, target and resource from its `intent`, time from its `validFrom`/`validUntil`, and the optional `rate` and `policy` from its `intent`.

```json
{
  "issuer": "did:web:alice.example.com",
  "subject": "did:web:travel-agent.example.com",
  "intent": {
    "action": "plan_trip",
    "target": "destination:Paris",
    "resource": "https://travel-api.example.com/v1/bookings"
  },
  "validFrom": "2026-04-26T09:00:00Z",
  "validUntil": "2026-04-26T11:00:00Z",
  "parentCredential": {
    "...": "the signed grant: a Vouch Credential issued by `issuer`, whose intent names `subject` as `delegatee` and MAY carry `rate` and `policy`"
  },
  "parentProofValue": "z..."
}
```

| Field | Required | Description |
|---|---|---|
| `issuer` | REQUIRED | DID of the delegator |
| `subject` | REQUIRED | DID of the delegate (recipient of authority) |
| `intent`, `validFrom`, `validUntil` | REQUIRED | The scope as written on the link. Verifiers read the scope from `parentCredential`, never from these unsigned fields. |
| `parentCredential` | REQUIRED | The signed grant. Its `intent` carries `action`, `target`, `resource`, the `delegatee` (equal to `subject`), and the OPTIONAL `rate` (`limit` per `window`) and `policy`. Its `validFrom`/`validUntil` are the time dimension. |
| `parentProofValue` | REQUIRED | Binds the link to the grant: the first 64 characters of the `proofValue` of the grant's `eddsa-jcs-2022` proof, the leading `z` included. In a proof set, the `eddsa-jcs-2022` member is the one used. A verifier compares it as an exact string. |

A verifier MUST refuse a link that lacks a required field with `malformed_delegation`, before any key is resolved: `issuer` and `subject` are strings, `intent` is an object whose `resource` is a non-empty string, and `validFrom` and `validUntil` are protocol times. A `parentProofValue` that is missing or is not a string is refused with `malformed_delegation` too, when the link is bound to its grant (Section 9.3, step 3). The one required field with another code is `parentCredential`: a link that holds no signed grant object there is refused with `link_signature_invalid` (Section 9.3.1). The signed grant in `parentCredential` MUST be a Vouch Credential checked in a grant role (Section 5): its `@context` and `type` as Section 5.3 requires, a supported `vouchVersion`, a `credentialSubject.id` that is a DID, and an `intent` that follows Section 5.4.1, where the grant may leave `target` out. A grant that does not is refused with `malformed_delegation`, before its signature is checked.

A dimension that is absent on a link is treated as inherited unchanged from the parent; it cannot be widened by omission. A dimension a non-root link writes as `null`, or with the wrong type, refuses the step, so a bound cannot be erased; a malformed parent bound refuses the step too. When the checks of the paragraph above let such a value through, the refusal is `scope_exceeds_parent` with that dimension (Section 9.3.1).

#### 9.2.1 Flat Form: Grant Digests and Grant Chains

A grant made by a delegatee (a sub-grant) does not copy the chain above it. It names its direct parent grant by a digest, and the delegatee is handed a grant chain: a list of grants, root first. A credential signed under that grant chain carries one link per grant, so the chain grows by one grant per step and the JSON nesting depth stays constant.

**Grant digest.** The digest of a grant `g` is `"u" || base64url_nopad(0x12 0x20 || SHA-256(JCS(g)))`, computed over the whole grant including its `proof` (or proof set). It is a multibase (base64url, no padding) multihash (sha2-256), the same shape as `digestMultibase`. Digests are compared as exact strings: any other spelling of the same hash (another base, padding, upper case, another multihash code) does not match. A grant with no JCS form has no digest and is refused with `malformed_delegation`.

**Sub-grant.** A grant signed under a parent whose intent names a `delegatee` is bare: it has no `delegationChain`. Its `credentialSubject` carries `parentGrantDigest`, the digest of the direct parent grant. Its window is clamped to the parent's, and its capability MUST NOT be broader than the effective capability of the whole parent chain (Section 9.3, step 6). Presented on its own, a sub-grant is a credential like any other: its signature and its validity window are checked, and the verifier reports its `parentGrantDigest` with the result. Whether it was made under a trusted chain is checked with its grant chain: by verifying a credential signed under it, or by presenting the chain as a fleet (below).

**Link shape in the credential.** A credential signed under a grant chain `[G1 .. Gk]` (it names no delegatee) carries `credentialSubject.delegationChain = [L1 .. Lk]`, one link per grant, root first, in the link shape of Section 9.2. Link `Lj` has `issuer` and `subject` taken from `Gj`'s issuer and delegatee, `validFrom` and `validUntil` from `Gj`, `parentProofValue` bound to `Gj`, and `parentCredential` equal to `Gj`. Its `intent` is the intent signed at that step: `G(j+1)`'s intent, or the credential's own intent for `j = k`. The credential carries no `parentGrantDigest` of its own; its last link binds it.

**Delivery.** A grant chain is a JSON array of grants, root first. A signer accepts a single grant (a root grant, or an older grant that embeds its chain) or a grant chain. A single grant that carries `parentGrantDigest` without its ancestors is refused at signing, because the signer cannot build the links without them. Before signing, the signer checks, in this order:

- the last grant carries an intent, the new resource sits under its resource, it is signed, and it names this signer as its delegatee;
- every grant in the chain is a signed credential with an intent, issued by a DID string (an issuer object's string `id` counts);
- each grant's delegatee is the next grant's issuer;
- a link copied from an older nested grant names that grant's issuer and delegatee;
- every grant is bound to the grant before it, by the binding rule below;
- with two grants or more, no grant is broader than the grants before it on any dimension, time included;
- the new intent does not widen the effective capability of the chain, and it does not name as `delegatee` someone already in the chain (Section 9.3, step 4);
- the envelope and the proofs of every grant in the chain, as a verifier checks them (Section 9.3, step 3), with the keys at hand.

A parent with no JCS form has no digest, and the signer refuses it.

**The parent's signature.** The last check above uses only what the signer already holds: the key inside a `did:key` issuer's DID, and the keys or DID Documents its host supplied for other issuers, such as the keys pinned in a policy. A signer MUST NOT resolve or fetch anything for it. A grant whose proofs do not verify, and one whose supplied DID Document does not list the key a proof names, is refused at signing. A grant whose issuer's key is not at hand does not stop the signer, which SHOULD tell its caller which grant it could not check. The check stops an agent from signing under a grant that was changed on its way to it, and it does not replace any check of the verifier, which makes all of them again.

**Binding rule (verifiers).** For every embedded `delegationChain`, each link's grant MUST be bound to the grant before it. The checks are made one link at a time, root first, and the first link that fails decides the reason. For each link, in this order:

1. The types. A `parentGrantDigest` that is present but not a string, or a `delegationChain` inside a grant that is present but not a list, is `malformed_delegation` (null is never the same as absent). A grant that carries both a digest and a non-empty embedded chain is `malformed_delegation`.
2. For the first link, the root check. Its grant MUST be a root grant. If it carries a digest or a non-empty embedded chain, the verifier reports `delegation_parent_mismatch`.
3. For link `i >= 2`, the binding. The grant's `parentGrantDigest` MUST equal the digest of the grant in link `i-1`, or (the older nested form) its embedded chain MUST be JCS-equal to links `1 .. i-1` of this credential. With neither, or with a value that does not match, the verifier reports `delegation_parent_mismatch`. A grant that cannot be put in JCS form is `malformed_delegation`.

This check runs at the end of the chain pre-filter, before any key is resolved or fetched, and only when every link's `parentCredential` is an object. Otherwise the per-link loop reports `delegation_link_unsigned` as before (code `link_signature_invalid`, Section 9.3.1). The cost is one JCS and one SHA-256 per link, bounded by the size guard.

**The credential's own fields.** The rule on a grant's binding fields applies to every credential a verifier reads, and to the grants inside an embedded chain. A credential's `parentGrantDigest`, if present, MUST be a string. Its `delegationChain`, if present, MUST be a list, and an empty list is no chain. It MUST NOT carry a `parentGrantDigest` together with a non-empty `delegationChain`. Any of these breaks is `malformed_delegation`. A value of the wrong type (null, an object, a number, a boolean, or a string where a list is required) is malformed, never absent.

**Fleet.** When credentials are presented separately, root first, a verifier first refuses any entry that is not a JSON object (`credential {i} is not a JSON object`), over the whole list, before it looks at anything else. Then, before any credential is verified, each credential is checked against its neighbour, in this order:

1. The credential's own fields, as in "The credential's own fields" above: a `parentGrantDigest` that is not a string, a `delegationChain` that is not a list, or a digest together with a non-empty `delegationChain` is `malformed_delegation`.
2. The first credential MUST carry no `parentGrantDigest` and no non-empty `delegationChain`. If it does, the verifier reports `delegation_parent_mismatch`.
3. Credential `i >= 1` that carries `parentGrantDigest` MUST carry the digest of credential `i-1`. One that carries a non-empty `delegationChain` instead (an older nested sub-grant, or a credential that embeds its chain) MUST end that chain with a link whose grant is JCS-equal to credential `i-1`. A mismatch is `delegation_parent_mismatch`. A credential, or that last link's grant, with no JCS form is `malformed_delegation`.

The refusal names the credential: `credential {i}: delegation_parent_mismatch` or `credential {i}: malformed_delegation`. A credential with neither binding is read as before.

**Older nested form.** A grant that embeds its own `delegationChain` (each link embedding its `parentCredential`) is still accepted. Its embedded chain MUST agree with the credential's chain as the binding rule above describes, so every grant is tied to its exact parent. The 1 MiB size guard and the absence of a depth limit (Section 9.4) are unchanged; the guard now limits the work a verifier does, and a flat chain of many links stays well inside it.

**Replica grant.** Each running copy of an agent can act under a DID of its own, so that two copies never share one heartbeat session (Section 11.10). The parent agent signs a grant whose intent names the replica as `delegatee` and carries `replicaOf`, the parent's DID. Outside a job card, a verifier refuses a chain that goes on past a replica grant (`replica_chain_too_long`, code `malformed_delegation`), and a signer refuses to sign a grant under one, so a replica cannot hand its authority on. Under a job card (the first grant of the chain carries `job`), a replica MAY sign ordinary grants under its replica grant, each one no wider than what it holds: they count against the same card and stop with the same stop, so a copy of the lead can run helpers like the lead. A chain that holds a second replica grant after the first is refused in both cases, so a copy never makes another copy, and a copy never hands on the right to make copies. A guard that refuses a chain for this rule gives the detail "a copy of an agent cannot hand this on: ask the agent it was copied from", because the rule is about the chain's shape and leaks no key or signature. A parent that wants to be able to withdraw a replica gives the grant a `credentialStatus` entry (Section 11.2). An equivocation proof against the parent or the replica refuses the replica's calls.

A grant names what it covers. The reference command line refuses to make a grant whose action or resource is `*`.

**Job card.** A job card is a root grant that the owner signs for a whole job. It says what the agent, and every helper the agent makes, may do freely, may do only so many times, and may do only after the owner says yes. Its intent names the agent as `delegatee`, lists the card's actions (sorted, each once), and has the resource `job:<card id>`, where the card id is 16 random bytes in base58btc. The card itself is `intent.policy.job`:

```json
{"format": 1, "title": "Fix the login bug and email Asha when done",
 "countedAt": {"store": "st_9QmAqGjPA3PbbJ1ZcDw5Hr"},
 "lines": [{"id": "f1", "action": "read_file", "where": {"path": {"within": "acme-app/"}}},
           {"id": "l1", "action": "crm_lookup", "different": "customer_id", "max": 20},
           {"id": "l2", "action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
           {"id": "a1", "action": "deploy", "ask": true}]}
```

Each line names one action and is in one of three groups. A free line (`f` and a number) is allowed and not counted. A limited line (`l` and a number) is counted: `max` alone caps the calls, `max` with `different` caps the number of different values of one argument, and `total: {argument, max}` caps the sum of one argument. An ask line (`a` and a number, `ask: true`) needs the owner's approval for each call. A line's optional `where` holds rules on arguments: `within` (a path equal to the one given or under it at a `/`), `value` (exactly this JSON value, compared as JCS bytes) or `oneOf` (one of these values). A card is read strictly: an unknown member, a line in two groups, a count of calls or values past 100,000, a total past 2^53 - 1, or a `within` path with a `.` or `..` segment, or a `?`, `#`, `%`, backslash, control character or non-ASCII sign anywhere (a two-dot leader or a fullwidth full stop, say: only letters, digits and accents may be non-ASCII), is refused. A file tool reads every character of a path as it is, so nothing in a path ends at `?` or `#` as it would in a URL: a call's value for a `within` rule is refused by the same test before it is compared. `countedAt.store` names the one counter that counts the card.

A `job` member MAY appear only on the first grant of a chain. A signer MUST NOT sign a grant below the first that adds a `job` member or carries a different one, and a verifier MUST refuse such a chain with `job_card_misplaced`. A grant below the card MAY narrow the actions, and it inherits the card.

**A signed call.** An SDK gives a call under a card in one step: it finds the card at the root of the chain the agent holds, works out the resource below, checks that the action is on the card and in the agent's grant, and signs. What it sends is `{action, arguments, credential}` and nothing else. A guard reads that request, works the resource out again from `action` and `arguments`, and refuses a request with any other member, with a credential that is not an object, or whose credential's resource is not the one the arguments give (`credential does not match request`). A tool MUST run with exactly the request's `arguments`.

A call under a card signs the resource `job:<card id>/sha256:<hex>`, where the hex is the SHA-256 of the JCS of the call's arguments. The argument name `credential` is reserved. So the arguments sit under the agent's signature, and a guard cannot change them. A guard takes such a resource only when it hashes the arguments the guard received, either as they were sent or with the tool's published defaults filled in, and it then checks the lines on the arguments that were signed. A call that leaves out an argument that a line's `where` rules on is refused with `job_outside`: it is never matched against a looser line, so a default the tool fills in later never passes a rule. A call whose argument names differ only in letter case is refused with `job_arguments_mismatch`, because a tool may read either one. It then finds the lines the call matches: an ask line makes it ask; else every limited line it matches is counted; else a free line allows it; else it is refused, naming the part that did not match. The guard's own rules stay the ceiling: a card never allows what the guard's policy refuses.

The counter counts by key: `job:<card digest>:<line id>`, where the card digest is the grant digest of Section 9.2.1. A value of a `different` line is remembered by the SHA-256 of the JCS of `[card digest, line id, value]`. Every count a call needs is taken in one locked step, so a family of helpers calling at once never passes a limit. A counter that cannot answer refuses the call, and nothing is spent on a guess. The owner reads the waiting requests grouped: ask-first requests come first, one line each with the command that says yes to it, then one line per limit for the calls refused because that limit was full, with their count. A guard that has no counter for the card refuses every call under it (`job_store_unavailable`). When the guard's policy requires an audit entry for every decision, the guard MUST check that the entry can be written before it takes a count, so a call refused for want of one takes no count and no approval.

An approval is a `VouchApproval` credential that the card's issuer signs. Its subject names the caller, the card digest, the request, and the one call it approves as `call:<digest>`, where the digest is the SHA-256 of the JCS of `{action, target, resource}`. It lasts at most 900 seconds, and the counter uses it once. A request is filed under the SHA-256 of the JCS of `[call digest, caller]`, so two agents asking for the same call ask apart. Before an approval is signed, the call digest MUST be worked out again from the action, target and arguments the request shows, and a request whose shown values do not give its digest is refused. Each time a counter would use an approval, it MUST check it again at that time: signed by the card's issuer, for this card, request, call and caller, and valid now. Anything else kept as an approval is not one, and the call is asked about again as a new request.

**One approval type.** Every approval in this protocol is a `VouchApproval` credential, and one check verifies it. Its subject names what it approves as `approves`, and `decision` is `approve`, `reject` or `stop`. A job call's approval approves `call:<digest>` and names the card (`job`) and the request (`request`). A robot action's approval approves `action:<action id>` and names the robot (`robotDid`), and its issuer is its subject. The check is the same for both: the type, the proof made by the issuer's key, both ends of the validity window with the check's time inside it, and a lifetime no longer than the caller allows (at most 900 seconds for an approval checked online). The caller then checks that the subject says exactly what it expects, member for member, and refuses anything else.

**Devices that count on their own.** A card MAY list stores that count on their own in `countedAt.alone`: a robot, a board or a laptop with no network. A limited line MAY give each of them a share of its limit in `shares`, a map from store id to a whole number. The shares of a line MUST add up to no more than the line's limit, and the card's own store (the hub) counts what is left. A store with a share MUST be listed in `alone`, and the hub MUST NOT be listed there or get a share, so each device counts in one way only. A card that breaks one of these rules is refused. A guard that counts at a listed store counts only that store's share of each line, and at a store the card does not name, a call to a limited or ask line is refused with `job_wrong_store`. A request filed at a listed store names its store, and its id is the first 16 bytes of the SHA-256 of the JCS of `[card digest, store id, request key, n]`, in base58btc, so the device and the owner work it out alike. A counter that keeps its counts only in memory adds a text of its own for each start, chosen at random, as a fifth member, so after a restart no approval signed for an earlier start names any of its requests. The owner's approval of such a request names the same store, may last until the card ends, and counts only at that store.

**Cards counted at a vitals service.** A card MAY be counted at a vitals service instead of a store: `countedAt: {"vitals": "<DID>"}`, a `did:key` with an Ed25519 key or a `did:web`, with `alone` as above. `countedAt` names exactly one of `store` and `vitals`. Beside a `did:key` it MAY carry `vitalsKeys`, the service's post-quantum keys in the form of `delegateeKeys`: an object with `mldsa`, and optionally `slhdsa128`, each a Multikey. A verifier MUST refuse a card with `vitalsKeys` beside any other `vitals`, because the DID document of a `did:web` publishes its keys. A verifier takes the key from the card only when the card carries an ML-DSA proof that it checked with a key it already had for the owner. A key the verifier was given itself for that service comes first, and a card that names another one is refused. Such a card MAY also carry `watchedBy`, 1 to 16 guard DIDs, sorted, each once, whose reports the vitals service hears, and `offline`, 1 to 8 steps `{after, lines}`: `after` is a whole number of seconds from 0 to 86,400 that goes up from step to step, and `lines` lists line ids of the card, each once. A card counted at a store MUST NOT carry `watchedBy` or `offline`.

**Reports of tries.** A guard the card names in `watchedBy` MAY report the calls it refused as outside the card to the card's vitals service. A report carries each signed call with its arguments, its job pass and its session proof, so that the vitals service checks each call again itself and never takes the guard's word. The arguments go only to the owner's vitals service, are used in memory for that check, and MUST NOT be stored or logged there.

Every call under a card counted at a vitals service needs that card's job pass and a session proof, whatever the guard's tier asks of live sessions. A job pass is a LivePass (Section 11.5) with one issuer, the card's vitals service, whose `credentialSubject` also holds `sessionKey`, the agent's session key as an Ed25519 Multikey, `sessionMldsaKey`, the session's ML-DSA key as a Multikey, and `job`, the card digest. Its `validUntil` is at most 30 seconds after its `validFrom`. Both session keys are made in memory when the agent's heartbeat session starts and are never stored. The session proof travels beside the call, as `_meta["com.vouch-protocol/session-proof"]` in MCP and the `Vouch-Session-Proof` header in HTTP, and is `{type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022", verificationMethod: "did:key:<sessionKey>#<sessionKey>", proofPurpose: "assertionMethod", created, proofValue}` over the document `{"call": <the signed call credential, its proofs included>}`, signed the eddsa-jcs-2022 way. By default it is an array of two such objects over the same document with the same `created`: that one, and an ML-DSA proof of the matching cryptosuite made with the session's ML-DSA key. Each holds exactly those members. A guard MUST refuse the call when the pass is missing or names another card or no session key (`job_pass_missing`), is not signed by the card's vitals service alone (`job_pass_wrong_vitals`), lasts more than 30 seconds, ends after the card, starts more than 5 seconds after the guard's clock or more than 30 seconds before it (`job_pass_stale`), when the session proof is missing (`job_session_proof_missing`), or when it does not verify under the pass's `sessionKey` and `sessionMldsaKey` over this call (a verifier MAY be set to accept the Ed25519 proof alone), or was made more than 35 seconds before or 5 seconds after the guard's clock, or its `created` falls outside the job pass's `validFrom` minus 5 seconds to `validUntil` plus 5 seconds (`job_session_proof_invalid`). The guard's own clock skew setting does not widen these windows. The pass's subject MUST be the caller and its trust MUST reach the tier's threshold, as for any live pass.

**How an agent gets a job pass.** The session keys are named in the session's signed first heartbeat, as `sessionKey` and `sessionMldsaKey`, beside `restartCommitment`, the commitment (Section 11) to a restart secret that no heartbeat reveals. A first heartbeat that follows a session of the same agent may show that session's restart secret as `predecessorReveal`. Only a session's first heartbeat carries these four members. When the agent stops a session, it sends one more heartbeat with `sessionEnd: true`. That heartbeat reveals the canary secret as any other does, so only the session's holder can send it.

The agent asks the card's vitals service with a `VouchJobPassRequest`: `{type, agent, sessionId, sessionKey, sessionMldsaKey, card, created, proof}`, where `card` is the card digest, `sessionId` names the agent's live heartbeat session and `proof` holds an eddsa-jcs-2022 proof and an ML-DSA proof by the agent's own two keys, made at `created`. The vitals service MUST refuse a request with any other member, one made more than 30 seconds before its clock or more than 5 seconds after it, or one whose proofs do not verify under the agent's keys. It takes the ML-DSA key from its own configuration or the agent's DID document, never from the request. It MUST refuse it when `sessionKey` or `sessionMldsaKey` is not the key the session's first heartbeat named, when the session has no live pass from this vitals service, is latched, or belongs to a revoked agent or authority, and when the card is stopped. It MUST NOT give a pass to a session whose first heartbeat had a lineage warning (unless the agent's sessions before it are all gone), named a predecessor and showed a wrong restart secret, or named a predecessor that went on beating afterwards. A session that names a predecessor without its restart secret waits until that predecessor's live pass has ended. So does a session that names none soon after the agent's last session ended. Otherwise the vitals service signs a job pass for that session key and card, lasting at most 30 seconds and no longer than the session's own live pass. The job pass is never stored: the agent asks again before it ends.

The vitals service stops giving job passes to an agent, and the counter refuses every job pass that agent holds, when it sees two holders of the agent's key. That means two sessions with session keys live at once, two sessions that name one predecessor, a session that beats after it handed over or ended, or a heartbeat that breaks the canary chain of a session with a session key. Before an agent's first session, nothing tells a copy of its key from the agent: the stop comes when both run. An agent that crashed and came back while its old session still looked live is stopped the same way. The stop is kept with the signed heartbeats that showed it, and lasts across restarts of the vitals service. Only a word signed by the owner of a card the agent called under lifts it, and that word names the digest of what caused this very stop.

**The counter checks it again.** A vitals service that counts calls (`POST /count`) checks the call the same way a guard does, job pass and session proof included, and counts nothing for a call that fails. Every answer it gives is signed by its key and names its kind and the very request it answers: `count` (counted, full, asked or already used), `look` (the last look before a tool runs: allowed or stopped), `stop`, `approve` and `requests` (the owner's read of what is waiting). An answer of one kind, or for another request, is not taken as an answer. A counted slot can go to a call that never runs: a call counts once the counter says so, and a guard that then fails its last look refuses it, so counted calls are the calls that ran plus those refused after asking.

**After a stop, the refusal says so.** Once the owner stops a card, the vitals service gives no new job pass for it, so a helper's next call may come with no pass, or with one that ran out. A guard that counts at that vitals service then asks it for its signed look at the card, and when the card is stopped the guard MUST refuse with `job_stopped` and the same reason it gives a call the counter refused as stopped. The owner sees the same refusal whatever the timing.

The owner's stop is a `VouchApproval` signed by the card's issuer, with `decision: stop`, that approves `job:<card digest>` for the card's whole window. A store MUST stop on a stop file only when it checks out and the card is counted at that store. A stop ends only the card it names, by card digest: other cards counted at the same store go on. Checking a card, taking a count, filing a request and checking an approval or a stop need no network, no clock but the caller's and no random numbers, so they run on a microcontroller.

**Two signatures.** An owner who holds an ML-DSA key signs a card with two separate proofs, an `eddsa-jcs-2022` proof and then an `mldsa44-jcs-2024` proof, each over the same document (the dual-proof profile of Section 13.2, never one composite proof). The card then names that key in `policy.job.mldsaPublicKey`, as a Multikey, and the Ed25519 proof covers the name. Every approval and every stop for such a card MUST carry both proofs in that order, the second made with the key the card names. A verifier MUST check both proofs of a card, an approval or a stop that has them, and MUST refuse:

- a card, approval or stop for a card that names an ML-DSA key, with that proof missing, made with another key, taken from another card, approval or stop, or not a signature at all;
- one whose two proofs come in the other order, or that carries a third proof;
- a proof set on a card that names no ML-DSA key, or on an approval or stop for such a card.

A card is refused with `job_no_card`. A counter treats an approval that fails as no approval, and asks the owner again. When the verifier's policy pins the owner's ML-DSA key, the pin is the key: a card made with another key is refused, and so is a card with the ML-DSA proof and the key name both removed, which leaves the Ed25519 proof alone. A verifier whose owner's DID document publishes an ML-DSA key reads it the same way: the document's key, never the card's. With no pin and no document key, the key the card names checks the card's ML-DSA proof. A verifier that sets `requirePostQuantum` MUST refuse a card, approval or stop whose owner has no pinned or published ML-DSA key, even when both proofs check out under the key the card names. A guard's policy asks for this with `credential.requirePostQuantumJobCards`: it refuses a call under a card whose owner has no ML-DSA key pinned in `trust.keys`, or whose card names another key, and it asks nothing more of the agent's own call. An owner with an Ed25519 key alone signs cards, approvals and stops with the one Ed25519 proof, and only a guard that sets `requirePostQuantum` to false takes them.

**Signatures under a card.** Job cards, approvals and stops carry both signatures by default, and a guard checks them with the owner's pinned keys (both keys in `trust.keys`). The key a card names for itself counts only when the guard sets `requirePostQuantum` to false. A card names the ML-DSA key of the agent it is for, and each grant below it the key of its helper, in `delegateeKeys` (Section 9.2.2). Calls and grants under a card therefore carry both proofs by default, and a verifier that holds the owner's two keys can check every one of them. A verifier with `requirePostQuantum` true MUST refuse a call under a card when the call or any grant in its chain lacks the ML-DSA proof, or when neither the verifier nor a grant names the key it is checked with. A job card is no exception to `requirePostQuantum`. When the signer's DID is one that publishes its keys in a DID document, and the verifier holds no ML-DSA key for it, a verifier MUST refuse the call when that document is not available. When what a verifier got for a signer's DID document is not a JSON object whose `id` is that DID, it MUST refuse the call, also when it holds both keys. When the log of a did:webvh signer fails its checks, or says that the DID is deactivated, a verifier MUST refuse what that DID signed, whatever keys it holds. The card MUST be the first grant of the chain. Where the policy sets `requirePostQuantum` to false, a call with the Ed25519 proof alone MAY be accepted, unless a grant or a pin names a post-quantum key for its signer, and the log line SHOULD say that the call has one. When a call fails because the policy pins no ML-DSA key for a `did:key` it names (the caller or the card's owner), the log line SHOULD say which key to pin, and the caller MUST NOT be told more for it. A vitals service that counts calls MAY be given the owners' pins (`owner_keys` in the reference implementation, `vouch vitals --counter --mldsa-key DID=KEY`). With a pin, the owner's card, reads and family codes are checked with both keys. The counter counts calls under a card only for an owner pinned this way. For an owner with no pin, it checks that owner's reads with the ML-DSA key the card names.

**Short-lived messages.** Heartbeats and their openings, live passes, job passes and the requests for them, session proofs, count requests, the answers of a counter, freezes and try reports each carry both proofs by default, and the receiver checks both. The ML-DSA key MUST come from a place the receiver already trusts: its own configuration, the grant or the job card, or the signer's DID document. It MUST NOT be read from the message. A receiver that sets `requirePostQuantum` to false MAY accept a message with the Ed25519 proof alone. These messages are checked within seconds, but a key broken while they are accepted would still let an attacker act, so they follow the same rule as every other signature.

Everything that names a signed card names it by its card digest: the counter's keys, a request id, the `job` member of an approval and the card a stop names. The card digest is the grant digest of the whole card, both proofs included, so changing or removing either proof gives another digest. The card id is drawn at random before the card is signed and sits in the signed body, so it stays the same when a proof changes; nothing is counted or approved by the card id alone. Because a proof set is read in any order, a verifier holds a card to the order the owner signs it in, so one card has one digest.

#### 9.2.2 Keys of the Delegatee

A `did:key` holds one public key, an Ed25519 one. A verifier therefore cannot read its holder's ML-DSA key from the DID. The grant says it instead, in `intent.delegateeKeys`:

```json
"intent": {
  "action": "read",
  "target": "acme",
  "resource": "docs",
  "delegatee": "did:key:z6Mk...",
  "delegateeKeys": { "mldsa": "uEiB..." }
}
```

A signer that knows the delegatee's keys SHOULD name all of them. A signer MUST NOT write `delegateeKeys` in a grant to any other kind of DID: a `did:web` or `did:webvh` publishes its keys, and that document stays the only word on them. A verifier MUST refuse the chain with `malformed_delegation` when the member is there and is not an object with at least one of `mldsa` and `slhdsa128`, holds any other member, holds a key of another algorithm or in another text form, or stands beside a `delegatee` that is not a `did:key`.

A link repeats the intent of the next step (Section 9.2). A signer leaves `delegateeKeys` out of that copy, because an ML-DSA key takes almost 2 KB. A verifier MUST read `delegateeKeys` from the signed grant in `parentCredential`, and never from a link.

A verifier walks the chain from the root down, and for each grant:

1. It checks every proof of the grant with the keys it knows for the grant's issuer. A key that a job card names for its own issuer (Section 9.2.1) does not count as known here.
2. Only then does it read `delegateeKeys`. The keys count when an ML-DSA or SLH-DSA proof of this grant verified in step 1. In a grant that stands on its Ed25519 proof alone, they count for nothing.
3. For the delegatee it uses the key it was given, such as a pin or the answer of a key resolver. When it was given none, it uses the key the grant names. When the two differ, it MUST refuse the chain with `link_signature_invalid`: somebody is wrong, and a person has to look.
4. A key that counts is a duty, in the same way as a key it was given: the delegatee's next grant, or its call, MUST carry a proof that verifies with it, also where the policy takes Ed25519 alone.

A named key is good for its holder's signatures in this one chain, and for the status lists that the same holder publishes. A verifier MUST NOT keep it for another credential, and MUST NOT use it to check anything else, such as a session, an approval, an escrow receipt or the status list of another DID.

**Callers a verifier names one by one.** A policy can say something of one DID: rules of its own, a role, a place among the trusted issuers, keys, roots or vitals services, or a workspace binding. Such a statement holds for the one agent that has that name. The key an agent further down the chain names for a DID says only which key that agent chose. So where the verifier asks for a post-quantum proof, a signer that the policy names, and that is neither the root of this chain nor the delegatee of its first grant, MUST be checked with a key the verifier got for it another way. Without one the verifier MUST refuse the credential. A second trusted root that stands further down a chain is no root of that chain.

A verifier SHOULD tell its relying party when it knows the caller's post-quantum key from a grant alone, and which DID signed that grant. The reference implementations give it as `keyNamedBy` in the verified credential, the log line and the audit record.

### 9.3 Chain Validation

To verify a delegation chain, the verifier:

1. Before any signature is checked, refuses a chain whose encoded size (the UTF-8 length of its JCS form) exceeds the verifier's budget (the reference verifiers use 1 MiB; Section 9.4 says which of them apply it to fleet chains), requires the relying party's trusted starting points (trusted roots; with none, the chain is refused with "the chain's starting point is not trusted", code `untrusted_principal`), and checks that every grant is bound to the grant before it (Section 9.2.1), reporting `delegation_parent_mismatch` or `malformed_delegation`. None of this needs a key, so it runs before any key is resolved or fetched.
2. Validates the outermost Vouch Credential signature.
3. For each link: verifies that every proof on the grant is made for `assertionMethod` by a verification method of the link's issuer and that it verifies (when the relying party requires the post-quantum profile, or the grant issuer's DID Document lists an ML-DSA-44 key under `assertionMethod`, the grant's proof set verifies in full); that `parentProofValue` binds to the grant; that the grant names a `delegatee` equal to the link's `subject`; and that the grant is within its validity window. A grant that carries `credentialStatus` is checked as Section 11.2 describes. The codes of this step are `link_signature_invalid` for the proofs, `delegation_parent_mismatch` for `parentProofValue`, `subject_issuer_mismatch` for a grant with another issuer or delegatee than the link names, `outside_validity_window` for the window, and `delegation_revoked` for a revoked grant.
4. Verifies that each link's `subject` matches the `issuer` of the next link, and that the last link's `subject` is the credential's issuer, reporting `subject_issuer_mismatch` otherwise. No principal appears twice: the first grant's issuer and every link's `subject` MUST all be different DIDs, so a chain that delegates back to a DID already in it (to the root, to an earlier delegate, or to the delegator itself) is refused with `delegation_cycle`. A fleet chain (Section 9.2.1) is refused the same way when two of its credentials have one issuer, or when it ends on a grant whose `delegatee` is an issuer already in the chain, its own issuer included. A signer MUST NOT issue a grant whose `delegatee` is already in the chain it signs under (the root, an earlier delegate, or the signer itself), or a grant that names its own issuer as the `delegatee`; it refuses with `delegation_cycle`. The credential's own `delegatee`, when it names one, counts as a principal of its chain too. A signer MUST NOT sign anything under a parent chain, or attach a `delegationChain`, that already names one principal twice.

Principals are compared as DIDs: a DID URL names its DID, and the host part of a `did:web` or `did:webvh` DID is compared as the website it is: without regard to case, and with the port `%3A443` or a dot at its end left out. A verifier that resolves the Ed25519 key of each principal (the root, each grant issuer, the credential's issuer and, where it can be read, the credential's `delegatee`) MUST also refuse with `delegation_cycle` when two different principals of one chain have the same key, since they are one signer under two names. The reference verifiers make this check on an embedded chain. On a fleet chain (Section 9.2.1), the Rust core and the SDKs built on it make it too, while the Python and TypeScript fleet checks compare DIDs only. A signer does not resolve keys, so it compares DIDs only.
5. Verifies that the first grant's issuer is one of the trusted roots, reporting `untrusted_principal` otherwise.
6. Verifies the **non-expansion rule** for each adjacent (parent, child) pair: the child capability MUST NOT be broader than its parent on any of {action, target, resource, time, rate, policy}. A child MAY restate any dimension unchanged or attenuate (narrow) it. Restating every dimension, that is re-delegating the same authority without narrowing, is valid and is often the intended behavior. Per dimension, "not broader" is defined as:
   - **action**: a string or a list of strings; the child's set is a subset of, or equal to, the parent's. `"*"` is an ordinary string, not a wildcard.
   - **target**: as for action.
   - **resource**: child `intent.resource` equals the parent's, or extends it at a `/` boundary (trailing slashes ignored). A child resource containing a `.` or `..` path segment (raw or percent-encoded as `%2e`), a backslash, `%2F` or `%5C` in any case, or an ASCII control character is refused, because a server that normalizes the URL could land outside the parent's resource.
   - **time**: child `[validFrom, validUntil]` is within, or equal to, the parent's interval, compared to the nanosecond. A link with no window is still bounded by every ancestor's window.
   - **rate**: a rate is `{ "limit": <integer 0 to 2^53-1>, "window": <ISO 8601 duration, a month counted as 30 days> }`. With the parent at `pl` per `pw` seconds and the child at `cl` per `cw` seconds, the child is within the parent only if `cl <= pl` and `cl * ceil(pw / cw) <= pl`, computed in exact integers. The second condition keeps a burst inside the parent's window: under 10 per hour, 240 per day is refused (all 240 could fall in one hour), as is 1 per minute (60 in an hour), while 2 per 12 minutes and 10 per day are allowed.
   - **policy**: a numeric value narrows by its key's name. A key is a ceiling when it is `max` followed by an ASCII uppercase letter, an ASCII digit, `_` or nothing (`max`, `maxSpend`, `max_calls`), and the child may only lower it. A key is a floor by the same rule with `min` (`min`, `minScore`, `min_age`), and the child may only raise it. Any other numeric value, such as `minutesPerDay`, `maximumSpend` or `MAXspend`, is restated unchanged. Other values are equal in the JSON data model, so a child cannot change or drop the parent's `policy.currency`. `policy.maxSpend` caps the `amount` of every action under the grant: under an effective `maxSpend` (written on the parent or inherited from a grant above it), an action, meaning a credential whose `intent` names no `delegatee`, MUST state `intent.amount` as a number from zero up to the cap, and a verifier refuses an action that leaves it out with `scope_exceeds_parent` on `policy`. A grant states no amount; it hands the cap on. When the effective policy names a `currency`, every amount under it is in that currency: a link or action that states `intent.amount` MUST state `intent.currency` as exactly the same text, and a verifier refuses one that leaves it out or names another, with `scope_exceeds_parent` on `policy` and the reason `currency_mismatch`. The reason is given only when the currency is the first check the link fails: a link that also fails an earlier check (its action, target, resource, time, rate or a weaker policy) is refused on that dimension, with no reason. A signer that signs an amount, or a grant whose policy names no `currency`, under a policy that names one MAY add that currency before signing, and only when the intent (or that policy) has no `currency` member at all; it MUST NOT replace one that is there.
7. A chain is rejected with `scope_exceeds_parent`, naming the offending dimension (for example `resource`), if any child is broader than its parent on any dimension.

Whether a particular narrowing is *acceptable* is not a protocol concern. The system where the capability is invoked is the authority on whether a delegated scope is acceptable, in both directions: a scope that is too broad for that system's rules, or a narrowing that is not sufficient for them. A verifier MAY enforce stricter local policy through an OPTIONAL narrowing hook. This protocol requires only that no link broadens its parent.

#### 9.3.1 Rejection Codes

Each condition in this table has one fixed, machine-readable code, so that programs and conformance tests compare exact strings instead of reading sentences.

| Code | Reported when |
|---|---|
| `link_signature_invalid` | A grant in the chain has no proof that verifies: the link carries no signed grant (`parentCredential` is missing or is not an object, Section 9.2.1), the proof is missing or malformed, its signature does not verify, or no key of the grant's issuer can be obtained (Section 9.3, step 3). |
| `delegation_parent_mismatch` | A grant is not bound to the grant before it, the first grant is not a root grant (Section 9.2.1), or a link's `parentProofValue` does not bind to its grant (Section 9.3, step 3). |
| `subject_issuer_mismatch` | A link's `subject` is not the next link's `issuer`, or the last link's `subject` is not the credential's issuer (Section 9.3, step 4). Also when a link names another issuer or another delegatee than its signed grant does (Section 9.3, step 3). |
| `delegation_cycle` | One principal appears twice in the chain, two principals of the chain have the same key, or a credential names its own issuer as the delegatee (Sections 5.4.1 and 9.3, step 4). A grant embedded in a `delegationChain` that names its own issuer is `malformed_delegation` instead. |
| `untrusted_principal` | The first grant's issuer is not one of the relying party's trusted roots, or the relying party named none (Section 9.3, steps 1 and 5). |
| `scope_exceeds_parent` | A child is broader than its parent (Section 9.3, steps 6 and 7). Also when a dimension, on the first link too, is written so that it cannot be compared: it is `null`, has the wrong type or cannot be read, or it is a `resource` that step 6 refuses. A verifier SHOULD report the offending dimension with the code: `action`, `target`, `resource`, `time`, `rate` or `policy`. |
| `outside_validity_window` | A link, or the chain as a whole, is outside its validity window at the time of verification, clock skew included (Sections 8.2 and 9.3, step 3). |
| `delegation_revoked` | A grant in the chain is revoked by its status (Section 11.2). The chain and all authority below that link end with it. Section 9.6 says where else a verifier MAY report it: when a DID-level registry revoked the agent that issued a grant, and for a server's own revoked list. |
| `verifier_budget_exceeded` | The chain passes a cost budget of the verifier (Section 9.4). A verifier SHOULD report the limit reached with the code: `size`, `depth` or `cumulative_ttl`. |
| `malformed_delegation` | A link, or its signed grant, does not have the shape Section 9.2 requires: for example a required field other than `parentCredential` is missing, a time cannot be read, or the grant is not a Vouch Credential, names no `delegatee` or names its own issuer as the `delegatee`. Also when a `parentGrantDigest` or a `delegationChain` is malformed, or the chain goes on past a replica grant (Section 9.2.1). |
| `delegation_chain_required` | The verifier needs a delegation chain for this credential, and the credential carries none. |
| `nonce_replay` | The verifier has already accepted this credential (Section 12.2). |
| `job_outside` | A call under a job card matches no line of the card, or an argument breaks a line's rule (Section 9.2.1). |
| `job_full` | A limited line of the job card has used up its number, for the whole family of agents (Section 9.2.1). |
| `job_ask` | The job card says the action needs the owner's approval, and none was given for this call (Section 9.2.1). |
| `job_arguments_mismatch` | The resource a call under a job card signs is not the hash of the arguments the guard received (Section 9.2.1). |
| `job_no_card` | The call names a job resource, and no job card is the first grant of its chain (Section 9.2.1). |
| `job_card_misplaced` | A grant below the first in the chain adds a job card, or carries one other than the first grant's (Section 9.2.1). |
| `job_wrong_store` | The guard counts in another counter than the one the job card names (Section 9.2.1). |
| `job_store_unavailable` | The job's counter could not be read or written, or the guard has none (Section 9.2.1). |
| `job_stopped` | The owner stopped the job (Section 9.2.1). |
| `job_already_used` | This signed call was counted once already (Section 9.2.1). |
| `job_pass_missing` | A call under a card counted at a vitals service (`countedAt.vitals`) came with no live pass, or with one that is not that card's job pass: it names another card, or no session key (Section 9.2.1). |
| `job_pass_wrong_vitals` | The job pass names an issuer other than the card's vitals service alone, its signature does not verify under that vitals' key, or the guard has no key it trusts for that vitals (Section 9.2.1). |
| `job_pass_stale` | The job pass lasts more than 30 seconds, ends after the card, starts more than 5 seconds ahead of the guard's clock, or started more than 30 seconds ago. The guard's own clock skew setting does not widen these (Section 9.2.1). |
| `job_session_proof_missing` | The call came with no `sessionProof` (Section 9.2.1). |
| `job_session_proof_invalid` | The `sessionProof` does not hold the proofs by the pass's `sessionKey` and `sessionMldsaKey` over the signed call, or it was made more than 35 seconds before or 5 seconds after the guard's clock, or outside its job pass's life with 5 seconds either side (Section 9.2.1). |
| `job_paused` | The card's vitals service paused the caller, or an agent in its chain above it, under this card. Only the card owner's signed word (`approves: "pause:<pause id>"`, `decision: "approve"`) lets it go on (Section 9.2.1). |
| `job_frozen` | The card's vitals service froze the caller: a second session opened on its key, so it gives the caller no job pass and its counter answers `frozen` to each count. Only the card owner's signed unfreeze lifts it. |

A verifier that refuses a credential for a condition in this table MUST report the code, spelled exactly as above, to its relying party. The relying party is the party that acts on the verifier's decision. A code is a constant and holds no text from the credential or from the caller. A verifier MAY report more beside the code, such as the position of the link or a more specific reason (for example `delegation_expired` beside `outside_validity_window`), and the code stays the same.

**Shape first, then scope.** The checks of Section 9.2 on the shape of a link and its grant come before the scope check. A grant whose `action` is a number, whose `validUntil` is not a time, or whose `delegatee` is its own issuer, is therefore `malformed_delegation`. `scope_exceeds_parent` is the code for what those checks let through, such as a `rate` that is a string, a `policy` that is a list, or a `target` that is `null`. The scope check can also run on its own, over links that carry no signed grant, as it does for the shared vectors of `test-vectors/delegation-attenuation/`. There it first asks only that each link is an object with `issuer` and `subject` strings and, when it has one, an `intent` object (`malformed_delegation` otherwise), so a bad `action` or a time that cannot be read is `scope_exceeds_parent` as well.

When a chain breaks several rules, the verifier reports the code of the first check that failed. Section 9.3 does not fix one order for all of its checks, so two conforming verifiers can report different codes for such a chain. Each shared vector of Appendix C.4 has one expected answer.

An answer to a remote, untrusted caller MAY be coarser than the code, so that it says less about the roots, keys and limits the verifier uses. The relying party still receives the code. The reference guards answer such a caller with the reasons and the details of Section 10.7. They add the code to that answer only when the reason and the detail already say the same thing, as `delegation chain is not trusted` does for `untrusted_principal`. When the answer is coarser, as it is for a grant whose signature does not verify, the code is left out of it and goes to the relying party only. The dimension of a `scope_exceeds_parent` and the limit of a `verifier_budget_exceeded` are not sent to such a caller either. The reference verifiers give both to the relying party: the reason carries the dimension, as in `scope_exceeds_parent:action`, and the answer names the limit. The reference guards give the server they protect the code and the detail of Section 10.7, without the dimension or the limit. Section 12.4 says what such a caller can still learn.

**Refusals without a code.** This table has no code for the refusals below. They keep their own reasons, and a verifier MUST NOT report a suspended grant, or a status it cannot establish, as `delegation_revoked`.

- A grant that is suspended, or whose status cannot be established (Section 11.2).
- A grant epoch that does not hold (Section 11.11).
- An agent that is revoked, through a DID-level registry or a server's own revoked list, such as the issuer of a credential with no chain. For an agent that issued a grant in the chain, for the holder of the last grant, and for an agent on a server's own revoked list, a verifier MAY add `delegation_revoked` (Section 9.6).
- An issuer that a server's policy does not accept (`untrusted issuer`, Section 10.7). When the policy names trusted roots and the credential carries no chain, the server MAY add `delegation_chain_required`.
- A fault of a credential on its own (Section 8.4), such as a signature of its issuer that does not verify. There are four exceptions. A credential that was already accepted is `nonce_replay`. A credential that a server's own revoked list names by its digest (Section 10.7) MAY be reported as `delegation_revoked`, whether or not it carries a chain. The other two are faults in what the credential says about delegation: a credential that names its own issuer as the `delegatee` is `delegation_cycle` (Section 5.4.1), and one whose `parentGrantDigest` or `delegationChain` is malformed is `malformed_delegation` (Section 9.2.1).

### 9.4 Chain Growth and Verifier Cost Budgets

There is no fixed maximum chain depth. The non-expansion rule (Section 9.3, step 6) is the control on authority: because no link can broaden its parent, authority along a chain can only stay equal or shrink, and can never grow without bound.

Earlier revisions (through v1.6.2) required a fixed maximum depth (RECOMMENDED 5 hops). That control is removed: at the limit, an agent that still needs to hand a slice of its authority to another agent cannot delegate, so it proxies the other agent's requests or shares its credentials, both of which grant broader authority and destroy the audit trail.

Cost control moves to the verifier. A verifier MAY cap the work it will spend validating a chain, by encoded size, depth, or cumulative validity (TTL) across the chain. This is the verifier's local, configurable choice and is NOT a protocol-level requirement; the reference verifiers refuse an encoded chain larger than 1 MiB before checking any signature, and apply a depth budget only when the relying party sets one. Of the reference code, only the stand-alone scope check of Appendix C.4 takes a cumulative-validity budget. For a fleet chain (Section 9.2.1), the Rust core and the SDKs built on it apply the same budgets: the credentials, encoded together as one JSON array, may not pass 1 MiB, and the depth budget counts the grants above the leaf. The Python and TypeScript fleet checks apply no size or depth budget of their own. When a verifier rejects a chain for exceeding its budget, it MUST report `verifier_budget_exceeded` to its relying party, and SHOULD report the specific limit reached (Section 9.3.1). The reference verifiers report both, and the reference guards report the code only. The relying party can pass both on to a delegating agent it trusts, so that this agent narrows earlier rather than routing around the limit. See [[PAD-022](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-022-swarm-limits-protocol.md)] for multi-agent delegation graphs beyond simple linear chains.

### 9.5 Non-expansion (normative)

Delegation links MUST NOT broaden the parent's authority on any dimension. A link MAY restate a capability unchanged or attenuate (narrow) it. This non-expansion property is the normative basis for Section 9.3 step 6, and follows the object-capability tradition of restate-or-attenuate, consistent with UCAN and W3C ZCAP-LD. For agents that need dynamic, attenuated authority, the Inverse Capability Pattern described in [[PAD-021](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-021-inverse-capability-protocol.md)] is one way to hand a sub-agent a reduced subset of the parent's capabilities.

### 9.6 Chain-Cascade Revocation

When any link in a delegation chain is revoked, whether through the credential-level BitstringStatusList (`credentialStatus`) or the DID-level `vouch.status.registry` registry, every delegation downstream of that link becomes invalid. A verifier that encounters a revoked link MUST reject the chain and all authority derived below that link. A link is revoked when its grant is revoked, and when a registry revoked the agent that issued its grant. For a grant revoked by its status, the verifier MUST report `delegation_revoked`. When a registry revoked the agent that issued a grant, the verifier MAY report `delegation_revoked`. The reference guard, the one reference component that asks a registry while it checks a chain, refuses such a chain with its own reason, `credential revoked`, and gives no code.

A verifier MAY report `delegation_revoked` in two more cases as well. One is the holder of the last grant, when that agent or its credential is revoked: it issued no grant, so no link is lost. The other is a server's own revoked list (Section 10.7), which holds for that server only: it can name a grant or a credential by its digest, or any agent in the chain by its DID.

Key rotation is NOT treated as a cascade trigger. Delegation links SHOULD be issued to a key scoped to the delegation rather than to the issuer's long-lived authentication key, so that routine key rotation does not invalidate active chains. An issuer that prefers bulk revocability MAY instead issue to a long-lived key, accepting that revoking that key invalidates every delegation signed with it.

---

## 10. Identity Sidecar Pattern

### 10.1 Motivation

Large Language Models (LLMs) are non-deterministic and vulnerable to prompt injection attacks. Exposing private keys to an LLM's context window creates critical security risks:

- The LLM may leak the key in its output (via prompt injection).
- A jailbroken LLM may use the key without authorization.
- The key may persist in training data or logs.

### 10.2 Architecture

The Identity Sidecar pattern (described in defensive disclosure [[PAD-003](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-003-identity-sidecar.md)]) separates the agent into two processes:

1. **The Brain (Stochastic)**: The LLM that reasons and plans. It holds ZERO cryptographic secrets.
2. **The Passport (Deterministic)**: A sidecar process that holds private keys in secure memory and performs signing operations.

```text
┌─────────────────────────────────────────────────────┐
│                    AGENT                            │
│  ┌──────────────┐         ┌──────────────────────┐  │
│  │  LLM Brain   │─────────│  Identity Sidecar    │  │
│  │  (stochastic │  sign   │  (deterministic)     │  │
│  │   reasoning) │  req    │  ┌────────────────┐  │  │
│  │              │────────>│  │ Policy Engine  │  │  │
│  │ NO KEYS      │         │  ├────────────────┤  │  │
│  │              │<────────│  │ Signing Keys   │  │  │
│  │              │  signed │  └────────────────┘  │  │
│  └──────────────┘  cred   └──────────────────────┘  │
└─────────────────────────────────────────────────────┘
```

### 10.3 Just-In-Time (JIT) Signing Flow

1. The LLM decides to perform an action.
2. The LLM sends a structured signing request to the Sidecar with the intent payload.
3. The Sidecar evaluates the payload against a deterministic policy engine.
4. If the policy passes, the Sidecar issues the Vouch Credential.
5. The LLM attaches the credential to its API request.

If the policy check fails, the Sidecar MUST refuse to sign and MUST return an error explaining which policy was violated.

The deterministic policy engine at step 3 SHOULD enforce a **pre-declared intent allow-list** as part of its check: the set of `intent.action` values the Sidecar is configured to sign, evaluated as a structural predicate that does not consult the LLM. This pattern is described in [[PAD-056](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-056-allow-list-bounded-ai-assistant-signing.md)] (Capability-Bounded AI Assistant Output via Intent Allow-List at the Identity Sidecar). It provides a structural capability bound that is independent of LLM behavior: even a fully prompt-injected or jailbroken LLM cannot cause the Sidecar to issue a credential for an `intent.action` outside the allow-list, because the allow-list is part of the Sidecar's deployment configuration and is not present in the LLM's prompt context. The allow-list bounds *capability type*, not *abuse within type*; within-allow-list misuse remains addressable by orthogonal mechanisms (rate-limiting, pattern strictness on `intent.target` and `intent.resource`, downstream verifier policy, and human-in-the-loop confirmation for irreversible actions).

### 10.4 MCP Integration

When used with the Model Context Protocol (MCP), the Identity Sidecar is exposed as an MCP server whose tools issue and check Vouch Credentials. The signing tool is the minimal surface a client needs:

```json
{
  "name": "sign",
  "description": "Issue a Vouch Credential authorizing one action, bound to one resource",
  "inputSchema": {
    "type": "object",
    "properties": {
      "action": {"type": "string"},
      "target": {"type": "string"},
      "resource": {"type": "string"},
      "amount": {"type": "number"},
      "parent": {"type": "string"},
      "post_quantum": {"type": "boolean"},
      "valid_seconds": {"type": "integer"}
    },
    "required": ["action", "target"]
  }
}
```

The tool returns the credential as JSON text, to be attached to the request as a `Vouch-Credential` header (Section 5.6). `resource` defaults to `target` and is signed exactly as given. `amount` becomes `intent.amount`, what the action spends. `parent` is the grant, or the grant chain (root first), that the credential is signed under (Section 9), as JSON text or as the JSON value itself, because MCP libraries read JSON text in an argument before a tool receives it.

> **Editor's note (informative).** This subsection specifies only the signing tool. The server shipped by the reference implementation registers more tools and is described in Section 10.4.1 (informative). Both will continue to evolve in step with the MCP specification.

On the receiving side, a protected MCP server reads the credential from the request's `_meta` under the key `com.vouch-protocol/credential`, so the model never sees it. A session voucher travels under `com.vouch-protocol/session-voucher`. A client that cannot set `_meta` passes the credential in an argument named `credential`, and `_meta` wins when both are present. The reference guards for Python and TypeScript read these keys.

**The resource of a tool call.** By default `intent.resource` is the RFC 8785 JSON of the call's arguments, so a credential covers exactly one call. The arguments count as the client sent them, or with the tool's default values filled in. A tool can name what it acts on instead, with a template such as `reports/{path}` that is filled from its arguments: a string as it is, and a number, `true` or `false` as RFC 8785 JSON. A grant for `reports` then covers the call (Section 9.3). A call whose named argument is missing or null, or is a list or an object, is refused. A filled-in template stays under the text its author wrote: after a `/`, a value that begins with a slash, a backslash, a drive letter or a URL scheme is refused, and so is a value that would leave an empty part before the next `/`. A value with a `.` or `..` part is refused anywhere in a template, also when the dots are percent-encoded or the part ends at a backslash, `?`, `#` or `;`, because the service that receives it might still resolve it. Values that only make such a part together with the template's own text are refused too. Two fields have text between them, and the value of the first cannot hold the first character of that text, so one resource stands for one set of named arguments. A value that holds `*` is refused, because a rule reads `*` as a pattern for many names. The credential covers the arguments the template names. It does not cover the others, so a template names every argument that decides what the call does. A template that names no argument would let one credential stand for calls with any arguments, so a call with arguments is refused under it. A tool that spends names the argument that holds the amount, and the guard then holds `intent.amount` to it (Section 10.7). The server publishes the template in its tool listing, in the tool's `_meta` as `"com.vouch-protocol/intent": {"resource": "reports/{path}"}` and in the tool's description, with `"amount"` beside it when the tool names one. A client signs from the template the server publishes. The server that checks the call fills its own template from the arguments it receives and accepts only the text that makes, so a template that differs from its real one gives a credential it does not accept. The action always comes from the caller. A guarded tool with no template publishes `{"arguments": "all"}` there instead, so a client can tell a tool that signs all its arguments from a server that publishes nothing. A client that signs from this listing refuses a tool whose entry is missing, has a key or a `version` it does not know, or has a template its arguments do not fill. It takes the target from its own configuration or its grant, never from the listing.

A client that does not sign can be given a relay: a program on the client's machine that stands in for the server, signs each `tools/call` request, and passes every other message on. In the reference implementation this is `vouch connect`. The person who sets the relay up sees the template of each tool and accepts it. From then on the relay signs from the accepted templates, whatever the server publishes later, and signs a tool that was not listed then for its arguments. The target comes from the grant or from that person, because a target taken from the server would let one server collect credentials for another. A call the relay cannot sign is not sent. When a tool asks for more input during a call, the relay signs each round again. Each call started adds at most three signed rounds, and at most one later round that carries no answers. Calls that the server gives the same request state share these rounds. It does not send a further round, so a server cannot collect credentials by asking again and again. The reference client library keeps to the same limit. The relay passes a server it starts neither the agent's key settings nor its grant.

#### 10.4.1 Reference MCP Binding (Informative)

The reference implementation, the Python module `vouch.servers.mcp_signer` (package `vouch-mcp-signer`), exposes the Sidecar as an MCP server. It is started with `vouch-mcp-signer --policy vouch-policy.json` (`vouch mcp-signer` runs the same server). The signer itself is Python only; a client in any language uses it over MCP. It speaks stdio by default and Streamable HTTP when `VOUCH_MCP_TRANSPORT=http` is set. The HTTP form listens on `127.0.0.1` unless `VOUCH_MCP_HOST` says otherwise, on the port in `VOUCH_MCP_PORT` (default 8080), and has no login of its own, so a deployment that serves other machines puts it behind a proxy that authenticates callers. The server signs as the identity found through `VOUCH_KEY` (Section 4.2) and will not start without a policy file (Section 10.7).

**Tools.** The server registers 25 tools:

| Group | Tools | What they do |
|---|---|---|
| Issue | `sign`, `delegate`, `create_session`, `disclose_ai_origin`, `create_authority_state` | `sign` issues one short-lived credential for one intent (`action`, `target`, `resource`, and `amount` when the action spends), on the signer's own authority or under the grant in `parent`. The default lifetime is `signing.defaultValidity` (5 minutes) and a caller may ask for up to `signing.maxValidity` (default 1 hour). With `post_quantum` set, the credential carries the dual-proof profile of Section 13. `delegate` issues a narrowed grant to a worker agent, and with `parent` it passes authority on and returns the grant chain (Section 9). `create_session` issues a session voucher whose trust decays (Section 11.5). `disclose_ai_origin` signs a statement that this agent produced content with a given hash. `create_authority_state` publishes an AuthorityState (Section 11.11). Under a job card (Section 9.2.1), `sign` takes the call's `arguments` in place of `resource` and signs `job:<card id>/sha256:<hex>` of their JCS form; when the card is at hand, the job check runs first and a call the card does not allow is refused with the job reason, detail and code, before anything is signed. |
| Check | `verify`, `check_revocation`, `check_action`, `check_trust`, `verify_authority_state`, `check_authority_freshness` | `verify` checks a credential another party presented, and a short-lived credential verifies once per server. `check_revocation` takes a credential, a grant or a whole grant chain, and reads the status list entry of each one in it (Section 11.2). `check_action` answers `ALLOW` or `DENY` with a stable reason for one DID, action and resource under the rules. `check_trust` recomputes a voucher's trust after decay. `verify_authority_state` and `check_authority_freshness` check an AuthorityState and apply the freshness rule to a voucher. |
| Freshness and edge | `evaluate_freshness`, `check_intent_freshness`, `verify_disconnected_edge` | Bounded-staleness revocation for a consequence tier, the event-triggered recheck of Section 11.9, and authentication of disconnected-edge credentials. |
| Identity and review | `get_identity`, `job_status`, `decode_did`, `scan`, `reputation`, `attribute`, `check_action_aat` | The server's DID, the counts and open requests of the job card it signs under (read from the card's counter on this computer; approving and stopping are left to the card's owner), the algorithm and size of a `did:key`, a scan of text for leaked private keys, a reputation score from recorded outcomes, authorship attribution from a signed manifest, and a check of a tool call against an AAT delegation chain. |
| Robotics | `robot_check_action`, `robot_check_conformance`, `robot_verify_conformance_attestation`, `robot_verify_credential` | Checks of a robot's proposed action, its credentials against a regulatory profile, a conformance attestation, and a robot credential. |

**Signing policy.** Every tool that signs (`sign`, `delegate`, `create_session`, `disclose_ai_origin`, `create_authority_state`) checks what it is about to sign against the policy rules for the server's own DID (Section 10.7). Nothing it signs lasts longer than `signing.maxValidity`, and a longer `valid_seconds` is refused, not shortened. The server does not start when the rules have nothing for its DID, unless `signing.allowAnyAction` is on (for local development). An `except` in the policy holds also then.

**Refusals.** When the rules do not allow a request, a signing tool returns a JSON refusal in place of a credential: `{"error": "refused", "reason": ..., "action": ..., "target": ..., "resource": ...}`, plus a `fix` when the policy is what stands in the way: the command the server's owner runs to allow the request, or the rule to add when a name in it has no plain form on a command line. The command names the action, the target and the resource of the request, and the text beside it says that a rule for a resource covers everything under it. When the resource is the JSON of a call's arguments (Section 10.4), the command leaves it out, and the text says that it allows that action on that target for any arguments or resource. A request with a `*` in one of them gets neither, because a rule reads `*` as any, and nor does a resource that no rule can name or a bare `https://`. A client branches on `error` and `reason` rather than parsing prose. A server with no identity configured answers with an error message that names `VOUCH_KEY` and `vouch init`.

**Trust for checking tools.** `verify` and `check_revocation` answer only for issuers the server trusts: `trust.issuers`, `trust.keys`, the chain starting points in `trust.roots`, and the server's own DID. Any other issuer is answered `UNTRUSTED ISSUER`, however valid its signature.

**DID resolution.** The reference server registers no MCP resources. A verifier resolves the issuer DID through the resolution path of Section 8.3, and a `did:key` issuer needs no lookup at all.

**Why this is informative.** The MCP specification was in active revision at the time of this report. Pinning a normative binding now risks a versioning mismatch. The shape above is the reference server's and is stable enough to copy.

#### 10.4.2 Signed Agent Cards (Informative)

An agent card (as used by agent-to-agent protocols) MAY carry a Vouch Credential over its content. The reference checker reads the card's `url` and the `url` of every interface it lists. Each MUST be a plain `https` address, except on the local computer. Addresses in members the card format does not define are checked too. A card signed by `did:web:agents.example.com` speaks for addresses on `agents.example.com`, and an address on another host is refused unless the relying party's policy lists the signer in `trust.issuers`, `trust.keys` or `trust.roots`, or the card is signed under a grant from one of `trust.roots` whose `target` names that address. A `did:web` with a path speaks only for addresses under that path.

An A2A Agent Card MAY declare the Vouch Protocol A2A extension ([`docs/interop/a2a-extension-v1.md`](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md)) in `capabilities.extensions`. The credential of such a card is in the `params.vouchCredential` of that entry. A card that declares the extension twice, or that also has a credential at its top level, is refused. The digest of such a card leaves out the credential and A2A's own top-level `signatures`. A verifier of the Vouch Credential does not verify those signatures, so anyone can add, change or remove them without affecting its result.

### 10.5 Algorithm Migration

The Sidecar boundary makes cryptographic algorithm migration drop-in. The LLM never sees algorithm-specific material; transitioning from Ed25519 to the dual-proof post-quantum profile (Section 13) requires no LLM-side changes.

### 10.6 Reference Sidecar (Informative)

This subsection is informative implementation guidance, not normative.

The reference sidecar is one program, the Go binary `vouch-sidecar` (`go-sidecar/cmd/vouch-sidecar`). Every language uses it. `vouch sidecar` (Python) and `vouch-sidecar-ts` (the TypeScript SDK) are launchers that find the binary and run it, and they do not implement a sidecar of their own. The binary runs the protocol rules on the shared Rust core (`core/vouch-core`) and keeps the host's jobs for itself: the HTTP server, the key, the replay store and fetching. It is published as release binaries for Linux, macOS and Windows (with a `SHA256SUMS` file) and as the container image `ghcr.io/vouch-protocol/sidecar`.

The sidecar holds one signing key and signs as one DID. It will not start without a policy file (Section 10.7) or without a key, and it never makes up a lasting key. It signs only what the policy's rules allow for its own DID, and it refuses to start when the rules have nothing for that DID unless `signing.allowAnyAction` is on. An `except` in the policy holds also then.

**Key.** `VOUCH_KEY` (or `--key`, which wins) says where the key is: a key file, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral[:<domain>]` (Section 4.2). `VOUCH_KEY_PASSPHRASE` opens a locked identity and `VOUCH_DID` picks an identity when a keystore holds more than one.

**Policy keys.** The sidecar reads these parts of the policy file:

| Policy key | What it sets |
|---|---|
| `rules` | What the sidecar may sign for its own DID. `checks.requireResource` refuses a credential with no resource. |
| `signing.defaultValidity`, `signing.maxValidity` | How long a credential lasts (5 minutes and 1 hour when unset; the limit is 12 hours at most). |
| `signing.hybrid` | Signs the dual-proof post-quantum profile (Section 13.2). On by default. |
| `signing.consent` | `never`, `first-use` or `always`: whether a person is asked before the sidecar signs content for a page. |
| `signing.allowGrants` | Lets the sidecar, and the MCP signer's `delegate` tool, sign an intent that names a delegatee, for a resource whose whole subtree the rules allow. Off by default. |
| `network.allowedOrigins`, `network.allowedHosts` | The browser origins that may call it and the `Host` names it answers. |

**Address and token.** The sidecar listens on `127.0.0.1:8877` (`--host`, `--port`). On any other address it requires the bearer token in `VOUCH_SIDECAR_TOKEN`.

**HTTP API.**

- `GET  /health`: readiness, the DID, the key source, the validity settings and the last signature time
- `GET  /did`: the sidecar's DID and its verification method
- `GET  /pubkey`: the public keys as Multikeys
- `GET  /.well-known/did.json`: the DID Document for the signing key
- `POST /sign`: sign a Vouch Credential for an intent, with an `eddsa-jcs-2022` proof
- `POST /sign/hybrid`: the same, with the post-quantum proof set
- `POST /sign/content`: sign page content for a browser client (only with `signing.consent` on)

A signing request carries `intent` and may add `validSeconds`, `reputationScore`, `credentialStatus` and `parentCredential`. A field the sidecar does not know is a 400 that names it. To sign under a grant, the caller sends the grant, or the grant chain (root first), as `parentCredential`. The sidecar checks the intent against it with the rules of Section 9, builds the delegation links itself and never signs links sent to it. An operator can also name one grant for everything the sidecar signs (`VOUCH_GRANT`, a file). A request that then brings a grant of its own is refused, and the answer to an intent that names a delegatee is the whole grant chain, root first.

Heartbeat session validation (Section 11) runs in a separate validator service (`vouch validator`).

This subsection is informative and does not impose normative requirements on implementations. An implementer MAY write a sidecar in any language. The behavior a conformant sidecar needs is in Sections 10.2, 10.3 and 17.2.

### 10.7 Policy File and Guard Rules (Informative)

A deployment states what it trusts and what it allows in one JSON file, `vouch-policy.json`. The sidecar, the MCP signer, the guards on the receiving side and the heartbeat validator all read it, so the rules a server applies to a credential it receives are the rules a sidecar applies before it signs one. The file has `"version": 1` and is described by a JSON Schema (`vouch/policy/vouch-policy-1.json`, `$id` `https://vouch-protocol.com/schemas/vouch-policy-1.json`). An unknown key is an error, so a typo never widens what is allowed. A duration is a string of digits and one unit (`s`, `m`, `h` or `d`), such as `90s`, and a bare number is refused. The reference command line writes one for a server (`vouch policy init --root yourcompany.com`) or for a signer (`vouch policy init --signer --action ACTION`), and lists every problem in one (`vouch policy check`).

| Section | What it holds |
|---|---|
| `trust` | `issuers` (DIDs accepted as issuers), `keys` (DIDs pinned to an Ed25519 Multikey, and optionally ML-DSA and SLH-DSA ones, `mldsa` and `slhdsa128`, which then make those proofs required from that issuer), `roots` (the starting points of delegation chains), `acceptDelegates`, `allowAnyIssuer` |
| `credential` | `maxLifetime` (default 1 hour, at most 12 hours), `maxPresentationLifetime` (default 30 days, at most 366 days), `clockSkew` (default 30 seconds), `requirePostQuantum` (default true; a job card's owner must then have a pinned ML-DSA key, and the card, approvals and stops are checked with the pinned keys; calls and grants under a card carry both proofs too, Section 9.2.1), `requirePostQuantumJobCards` (the same for job cards alone, when `requirePostQuantum` is false), `requireSuites` (Section 13.2), `maxBytes` (default 256 KiB), `maxGrantLifetime` (not set by default; from 1 minute to 400 days, below) |
| `checks` | `revocation` (on by default), `chain` (`auto`, `required` or `optional`), `requireResource` (on by default), `revokedList` (the file with the agents and grants this server has revoked, below) |
| `rules` | What each issuer DID may do (below) |
| `freshness` | `defaultTier`, `authorityEpochMaxStep` and the settings of each consequence tier (below) |
| `network` | The replay store, DID resolution, fetch hosts and budget, the allowed hosts and origins, and limits on workers and pending checks |
| `heartbeat` | `trustedValidators` and `quorum` for a verifier, `client` for an agent, and `validator` for the validator service (Section 11.3) |
| `signing` | What a signer may issue (Section 10.6) |
| `robotics` | `maxInputBytes` and `maxItems`, the input limits of the robotics log and history checks (default 64 MiB and 1,000,000 items, at most 1 GiB and 50,000,000) |

**Rules.** `rules` is a list of blocks. A block has a `did` (an issuer DID, or `*` for any issuer the `trust` section accepted) and an `allow` list. The same reading holds when a sidecar or the MCP signer checks its own DID before it signs: a `*` block covers the signer only when the `trust` section accepts its DID as a caller, or when it signs under a grant that starts at a root in `trust.roots` and it has checked every signature in that grant. A signer whose key material for the grant's issuer is not at hand does not sign by a `*` block. A grant covers everything under its resource, so the rules let a signer issue one only when they allow everything under it. The MCP signer also needs a block that names the delegatee, because a model chooses who receives the grant. The sidecar and the MCP signer issue grants only with `signing.allowGrants`, and the sidecar then to the delegatee its caller names. Each entry in `allow` has an `action`, a `resource` and optionally an `id`, a `target`, a `tier` (`routine`, `sensitive` or `critical`) and an `except` list (below). An `action` or `target` of `*` means any. A `resource` is a glob over `/`-separated segments: `*` matches exactly one segment, `**` matches zero or more segments, everything else is literal, and matching is case-sensitive. A resource or pattern longer than 16384 characters (Unicode code points) is invalid as a resource and fails to load as a pattern. Before it is matched, the path part of a call's resource has its `.` and `..` segments resolved, and a resource that climbs above its start is invalid. A `.` or `..` segment that is percent-encoded or sits behind a backslash makes the resource invalid, because the service that receives it might still resolve it. A resource that is a web address has one form: an optional method word (a letter followed by letters, digits, `_` and `-`, such as `GET` or `M-SEARCH`; a pattern may write `*` or `**` there for any method) and one space, then a scheme of two or more characters, `://` and a host, then an optional path, query and fragment (as in `GET https://api.example/items?page=2`). The host is a name of ASCII letters and digits, `.`, `-`, `_`, `~` and the letters and marks of other scripts that Unicode 15.0 assigns and later versions keep in the same category (listed in `test-vectors/policy-rules/host-letters.json`), or an IPv6 address in brackets, followed by an optional `:` and port number. A pattern may also hold `*` in the host and the port. A port is a number from 1 to 65535; a port of 0 or above 65535 makes a resource invalid and a pattern fail to load. A web address, in a resource and in a pattern alike, is read in one form before it is matched, after every check in this section has run on it as written. Its method word is in upper case, its scheme in lower case, and its port has no leading zeros. For `http`, `https`, `ws`, `wss`, `ftp` and `file`, its host's ASCII letters are also in lower case, the scheme's default port (80 for `http` and `ws`, 443 for `https` and `wss`, 21 for `ftp`) is left out, and its path segments, query and fragment are written the way a web guard signs them: each percent escape in upper case, an escape of an ASCII letter, digit, `-`, `.`, `_` or `~` written as that character, a `%` that starts no escape written `%25`, and every character other than those and `!`, `$`, `&`, `(`, `)`, `*`, `+`, `,`, `;`, `=`, `:`, `@` and `/` (and `?` in the query and fragment) written as the escapes of its UTF-8 bytes. So `https://API.example:0443/my report` and `https://api.example/my%20report` are one address. For those schemes a host that holds an upper-case letter outside ASCII (a letter of Unicode category Lu or Lt, listed under `upper` in `test-vectors/policy-rules/host-letters.json`) makes a resource invalid and a pattern fail to load. For those schemes URL parsers read a host whose last label (after one trailing dot is set aside) is a number, written in digits or as `0x` and hex digits, as an IPv4 address, in decimal, octal or hex parts. Such a host must be four decimal numbers from 0 to 255 with no leading zeros, such as `127.0.0.1`, or a resource is invalid and a pattern fails to load; the reason names the four-number form when the host has one, as `127.1` and `0x7f.0.0.1` both read as `127.0.0.1`. A pattern may write `*` for any of the four numbers. Any other scheme keeps its host, path, query and fragment as written, because the software that reads such an address may tell those spellings apart. For the schemes `http`, `https`, `ws`, `wss`, `ftp` and `file`, which URL clients fetch, the host has no user name before it and is not empty, except in a `file:` address. Any other scheme may leave the host empty, or put one user name before it, made of ASCII letters, digits, `.`, `-`, `_`, `~` and at most one `:`, and ended by `@`. Any other character in the host or user name, a second `@`, a port that is not a number, a `//` in the path, or a space at the end of the address makes a resource invalid and a pattern fail to load, because some URL parsers end the host at such a character and connect to the text before it, and some drop trailing spaces before they resolve dot segments. A web address is read differently in three ways. First, its host is a segment of its own, also when it is empty. A pattern's `**` in the host spot is read as a host of `*:*` and then `**`, so a host is never matched as a path segment. A `*` in a pattern's host never matches an empty host and never matches across an `@`, and a user name is compared exactly. The host name and the port are matched apart. A host name of `*` alone matches any host name that is not empty. An IPv6 address in brackets is one whole: any other pattern host name matches it only when the two are equal, so a pattern host such as `*.*.*.*` never matches one. Any other host name is compared label by label, between the dots, with the same number of labels, and each `*` in a label matches one or more characters of that label. A pattern with no port matches only a resource with no port, a port of `*` matches any port and also none, and any other port is compared the way a label is. Second, its path and its tail, everything from its first `?` or `#`, are matched apart: the pattern's path segments against the resource's, then the pattern's tail against the resource's, so no `*` or `**` in the path reaches into the tail. A pattern with a tail matches it piece by piece: `*` stops at `/`, `\`, `&`, `;`, `#` and their percent-encoded forms, an empty piece between them matches only an empty piece, and a `**` that ends the pattern's tail matches the rest of it. Each key the pattern's query names, the text before the first `=` of a piece between `&` and `;` when it holds no `*`, must appear in the resource's query exactly as many times as in the pattern's, compared in the one form, because servers that read one value per key differ on which one they read. So `?user=alice&**` does not match `?user=alice&user=bob`, while `?**` and a pattern without a tail still match repeated keys. A pattern whose tail is `?**` also matches a resource with no tail or with a tail that starts with `#`. A pattern without a tail whose last segment is `*` or `**` matches any tail, and any other pattern without one matches only resources with no tail. A `/` at the end of the path counts: it leaves an empty last segment, which only `**` or an empty pattern segment matches, while a path of `/` alone is the same as none. In the path, as in the tail, a `*` stops at `;` and `%3B`: a pattern segment and a resource segment are split there, must have the same number of pieces with the same marks between them, and each piece is matched on its own, so `docs/*.pdf` does not match `docs/a.txt;.pdf`. Third, its `.` and `..` segments are not resolved: one in its path, as its host name or a user name or password, plain or percent-encoded, or as any piece of its tail, makes it invalid. In the tail a piece ends at `/`, `&`, `=`, `;`, `#` and `?`, so `?dir=..` and `?x=..&y=.` are invalid while `?v=1.2` and `?range=1..5` are not. So does a control character (U+0000 to U+001F, U+007F to U+009F) written as a percent escape anywhere in it, and `%252e`, `%252f` or `%255c` in any case, because a server that decodes twice reads them as `.`, `/` or `\`. So do a backslash anywhere and `%2F`, `%5C`, `%3F` or `%23` in its path. A resource or pattern that starts like a web address but is not in this form is invalid as a resource and fails to load as a pattern, because URL parsers accept such spellings and read them as an address with a host. Such a start is a scheme of two or more characters followed by `:` and a `/` or `\`, after optional leading slashes or spaces and an optional method word and spaces. A single letter before `:/` is a drive letter and stays a name. A rule whose web address ends in `/**` after a `?` or `#` loads with that `/**` removed. Outside a web address, `?` and `#` are ordinary characters, so a percent-encoded or backslash `.` or `..` segment anywhere in such a name makes it invalid. So does a plain `.` or `..` segment after its first `?` or `#`, also when written `%3F` or `%23`, because a reader that takes the `?` or `#` as the start of a query or fragment would not resolve it. So does a `.` or `..` segment anywhere in a name that holds a `scheme:/` or `scheme:\`, because a reader may take that part for a web address. So does such a name when the text after `scheme:` and its slashes, up to the next `/`, holds a `?`, `#`, `@` or `\`, one of them or a `/` percent-encoded, or a look-alike slash or `@` (the ones listed below, U+FF20 and U+FE6B), because a reader may take less of that text for the host than a pattern sees. A scheme there is two or more ASCII letters, digits, `+`, `.` and `-`, starting with a letter. A pattern written that way fails to load, because no resource can match it. A pattern written as a web address matches only resources that are web addresses. Everywhere, to find a `.` or `..` segment, every percent escape is decoded first, as UTF-8, and a resource or pattern whose escapes do not spell UTF-8 text is invalid as a resource and fails to load as a pattern. A segment counts as `.` or `..` when it is one up to its first `;`, `?` or `#` once these characters are removed from both of its ends: tab, space, `+`, U+00A0, U+1680, U+2000 to U+200B, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF, and the control characters U+0000 to U+001F and U+007F to U+009F. It counts too when it is one once its percent escapes are decoded a second time. This is because some servers drop path parameters after a `;`, some readers end a path at a `?` or `#`, some clients and servers drop spaces and control characters around a segment before they resolve dot segments, and some decode twice. For the same reason U+FF0E, U+2024 and U+FE52 count as `.`, U+2025 and U+FE30 as `..`, U+FF1B and U+FF1F as `;` and `?`, and U+FF0F, U+FF3C, U+2215, U+2044, U+29F8, U+2216, U+FE68, U+00A5 and U+20A9 as `/`, because some systems map them to those characters. The answer is default deny: a malformed rule document, an unusable resource, no matching rule or an except that covers the call all refuse. The rules give one of these reasons, and they are stable strings that callers branch on: `allowed`, `unknown did`, `no matching rule`, `resource outside scope`, `invalid resource`, `malformed rules`.

**Except lists.** An entry in `allow` may also have `except`: a list of 1 to 64 patterns, each written like `resource` and at most 4096 characters (Unicode code points). An except leaves part of the entry's resource out, and what it covers is refused whatever any entry allows. It covers every name it matches and everything under each of them, at any depth. So `reports/private` and `reports/private/**` cover the same folder, and `reports/*/private` covers `reports/eu/private` and all it holds. For example, an entry with `"resource": "reports/**"` and `"except": ["reports/private/**"]` allows `reports/q3.txt` and refuses `reports/private/salaries.csv`, also when another entry, in the same block or in the `*` block, allows all of `reports/**`.

An except holds for every call that its own entry's action and target cover. It holds in the caller's own block, in the `*` block, and in the block of every DID in the caller's delegation chain: each link's issuer and subject, the root included. So a root can keep part of a resource away from everyone it delegates to, and a delegate's own broader rules do not reach it. The blocks of the DIDs in a chain only add excepts: their entries never allow a call. A guard asks the rules twice: first for the issuer the credential claims, without its chain, then for the issuer and the chain it verified. A signer applies the excepts of the grant it signs under (each grant's issuer and the delegatee it names) the same way, also when `signing.allowAnyAction` is on. Code that asks the rules without saying what the caller's chain is gets the excepts of every block. A grant covers everything under its resource, so a signer does not issue one that reaches into an except: under the entry above, a grant for `reports` is refused, because it would cover `reports/private`.

Where an except holds for a call, the call's resource, as sent, must be in one of two strict forms. Anything else is refused there.

- A path: an optional `/`, then one or more parts joined by single `/`. Each part holds only ASCII letters, digits, `.`, `_` and `-`, is not `.` or `..`, and does not end in `.`. The path does not end in `/` and does not start with `-`. So `reports/q3.txt` and `/etc/hosts` are in this form, and `reports/my file.txt`, `reports/`, `reports/private./x` and `-f/etc/passwd` are not.
- An https address: an optional method word of upper-case ASCII letters and one space, then `https://`, then a host name of two or more labels joined by `.`, each label of lower-case ASCII letters, digits and `-` that does not start or end with `-`, the last label not all digits. Then an optional path of parts as above, or `/` alone, then an optional `?` and a query of ASCII letters, digits, `.`, `_`, `~`, `=`, `&`, `-` and `%` followed by two hex digits. After a method word the address may end in `#sha256:` and 64 lower-case hex digits, the body digest a web guard writes. So `https://api.example/items?page=2`, `GET https://api.example/items` and `https://api.example/` are in this form, and `http://api.example/x`, `https://api.example:8443/x`, `https://169.254.169.254/x`, `https://localhost/x` and `https://u@api.example/x` are not.
- A web guard builds the address of a call from the request's Host header (see below). For such a call the scheme may also be `http`, and the host may be any host and port the guard accepted, because it counts for nothing there.

These forms are an allow-list. A tool may read a name in some other spelling as another name: an escape, a wildcard, a quoted name, a shell variable, a home folder, an option, a stream name such as `::$DATA`, a short name such as `PRIVAT~1`, a drive, a user name before a host, a scheme that opens a local file, or a dot at the end of a part that a file system drops. None of those can be written in the two forms, so none needs a rule of its own. A call whose resource is its arguments as JSON is not in either form, so a tool under an except needs a resource of its own. A refusal for this reason carries, for the server's log and a signer's owner, the same words in every implementation: they say which two forms are allowed.

An except is written in a strict form too, and may also hold `*`: a path as above, or a web address with an optional method word (or `*`), a scheme of lower-case letters and digits, a host of labels of letters, digits, `-` and `*` (or `**` alone), an IPv4 address written as four decimal numbers, or no host for `file:`, an optional port, and a path of parts as above. It has no user name, query or fragment.

An except then compares the call in that one form, more widely than `resource` does:

- It compares ASCII letters in either case, so `reports/PRIVATE/x` is refused too.
- For a web address, the call's query and fragment, and a `/` at the end of its path, are set aside, so an except of `GET https://api.example/private` refuses `GET https://api.example/private?x=1`.
- Every scheme counts as the same, except `file`, which counts only as itself and whose host is set aside there, because many clients reach one server and path on several schemes. So an except of `http://api.example/private` or `ssh://api.example/private` covers `https://api.example/private`.
- A method word counts only when the except and the call both have one, so an except of `https://api.example/private` covers every method. An except for `GET` also covers `HEAD`, which many servers answer with their GET handler. An except with any method word also covers `POST`, because many servers run a POST as the method it names in a `_method` field or an `X-HTTP-Method-Override` header. So an except of `DELETE https://api.example/items/**` covers `POST https://api.example/items/7?_method=DELETE`.
- An except with no port covers every port. One with a port covers that port alone, and a call that names no port is on its scheme's own port.
- A `*` that is the whole first label of a host covers one label or more, so `https://*.corp.example` covers `a.b.corp.example`.
- A path is also read as a file on the server's computer and as an address with no scheme whose host is its first part, as curl reads `api.example/private`. So an except of `file:///etc/**` covers `/etc/passwd`, and one of `https://api.example/private` covers `api.example/private`. A first part that is a number is read as the IPv4 address a URL reader takes it for, and as the one a reader that takes every number as decimal does, so `2852039166/latest`, `0251.0376.0251.0376/latest` and `0169.0254.0169.0254/latest` are all `169.254.169.254`. An except whose host is a `*` alone covers such a path when its first part has two or more labels between dots, is `localhost` or is such a number, so `https://*/admin` covers `x.example/admin`, and not `reports/admin`.
- An except written as a path whose first part looks like a host in the same way, such as `169.254.169.254` or `admin.corp.example/**`, is also read as an address with no scheme. It then covers that host on every scheme and port, as in `https://admin.corp.example/x` and `169.254.169.254/latest`.
- A web guard builds the address of a call from the request's Host header, which the client picks. For such a call an except covers its path on every host and port. So in a web guard an except that names a host and no path refuses every request that its entry's action and target cover. Such an except belongs on the entry for a tool that fetches addresses, with its own action or target. Code that builds an address from the Host header itself asks the rules with `any_host` set (`anyHost` in TypeScript).

A call an except refuses gets the reason `resource outside scope` and no detail, the same as any call outside what is allowed, so a caller cannot tell an except from a path no rule allows. Only the server's own log names the entry whose except refused the call, and says when the call was refused because it is not in a strict form. The rules do not load when an except is not a list, when the list is empty or longer than 64, or when a pattern in it is empty, is too long, does not load as a pattern, has a query or fragment, is not in a strict form, lies outside its entry's resource, or covers all of it, read as covering everything under its names (so `*` covers all of `**`, and `reports/**` all of `reports/*`).

They do not load either when a block with an except names a DID that no caller's DID can match, because the except would hold for nobody. Such a DID is one of these:

- one not written as `did:`, a method in lower case, `:` and then printable ASCII with no space (the block for every caller is written `*`), in a policy file and in a stand-alone rules file alike;
- one with `#` or `?`, which make a DID URL;
- one that ends in `:`;
- a `did:web` or `did:webvh` whose domain holds an upper-case letter or ends in a dot;
- a `did:web` or `did:webvh` whose domain is not labels of lower-case ASCII letters, digits and `-`, with no empty label, no `-` at either end of a label, at most 63 characters in a label and at most 253 in all;
- a `did:web` or `did:webvh` whose domain is an IP address or ends in a number;
- a `did:web` or `did:webvh` with a port that is not a number from 1 to 65535 with no leading zero;
- a `did:web` or `did:webvh` with a path part that is empty, is `.` or `..`, or holds anything but ASCII letters, digits, `.`, `_` and `-`;
- a `did:webvh` with no 46-character SCID, or whose domain has one label only or ends in `localhost`.

The reason says what is wrong. When a fixed DID would load, the reason shows that DID too.

The reference command line writes one with `vouch policy init --except PATTERN`, as given.

The starter verifiers that `vouch onboard` writes check the action alone, so they refuse to start on a policy where an entry for their issuer says more than one named action (not empty and not `*`) on any target and resource, or where any entry in any block has a key other than `id`, `action`, `target` and `resource`, because an except in another block may hold for their issuer through a grant; a guard checks all of it.

Security considerations for except lists. An except compares text, in the form described above. It covers the names a server sees in the call, and not every name the server may know the same item by. A server that gives one item more than one name (a symbolic or hard link, a mount, a full path beside a relative one, `/items/7.json` beside `/items/7`, a route named in the query, an IP address beside a host name, one loopback address beside another such as `0.0.0.0` beside `127.0.0.1`, a tool that puts a default host in front of a bare `owner/name`, or a file system that folds letters outside ASCII) confines those other names itself, or has an except for each. The same goes for a server that reads more than one name from one resource, such as a list with commas. The two strict forms leave out the other spellings that common file systems, web servers, shells and URL readers take for the same name, so the comparison reads each call only in the few ways above. A server or tool that reads a strict name in yet another way confines that reading itself. An except names hosts by name, and not the addresses they resolve to: a host name that resolves to a fenced address, such as a name some DNS service maps to `169.254.169.254`, is not covered by an except for that address, so a server that fetches addresses confines where it connects itself. A web guard takes the host of a call from the client, so an except it applies holds on every host and port, and one that names only a host refuses every request its entry covers. A model that asks the MCP signer about a resource gets the same words for an except as for a resource no rule allows, with no command in either. An except only ever refuses: adding one never allows a call. The rules a guard applies to a chain come from its own policy, and the chain DIDs only add excepts, so a credential that names extra DIDs in its chain can only refuse itself. A guard reads the blocks of those DIDs once it has verified the chain, so a chain that is only claimed costs it no work.

**Grant lifetime.** `credential.maxGrantLifetime` limits how long a grant may last, from its `validFrom` to its `validUntil`. It is optional, and a policy that sets it outside 1 minute to 400 days does not load. When it is set, a guard refuses a call when any grant in its delegation chain lasts longer than the limit, or has no `validFrom` or `validUntil`, with the reason `credential did not verify` and the detail `a grant in the chain lasts longer than this server accepts`. Every grant counts, so a short last grant does not cover a long one above it. A grant that lasts exactly the limit keeps it. The guard reads each window from the signed grant the link carries, after the chain has verified, so a grant whose window was changed is refused for its signature, never for its length, and a refused call is not marked used. A verifier that checks a grant on its own under the policy applies the same limit to that grant, and a sidecar or the MCP signer whose policy sets it does not issue a grant that lasts longer. Implementations agree on this check through the shared vectors in `test-vectors/grant-lifetime/`.

**Guard.** A guard is the receiving side of a call. It reads the credential (from the `Vouch-Credential` header, or from MCP `_meta` as in Section 10.4), verifies it under the policy, checks that its `intent.resource` is the resource of this exact call (Section 5.6), applies the rules for the issuer, and decides. A tool that spends can also tell the guard the amount this call really spends, read from its own arguments; the guard then accepts the credential only when its `intent.amount` equals that amount, both being finite numbers of at most 2^53 - 1 in size. On a web route the guard reads that amount from the place the handler reads it (the path, the query or the JSON body), and refuses a request that names it in another of those places too. A guard that can see the handler's own default, and that nothing else on the route can read the amount with another, counts that default for a request that leaves the amount out, and any other guard refuses such a request. A credential is accepted once. A refusal carries one of these reasons, and where one applies a detail:

| Reason | Meaning |
|---|---|
| `no credential` | None was sent. |
| `credential not readable` | One was sent and it cannot be used. Details: `not valid JSON`, `nested too deeply`, `credential must be a JSON object`, `credential too large`. |
| `request body too large` | An HTTP body the credential is bound to is larger than `credential.maxBytes`, so it was not read. |
| `untrusted issuer` | The issuer is not in `trust`. The detail repeats its DID, and with `trust.roots` set it adds `with no grant from a trusted root`. |
| `credential did not verify` | The signature, the issuer binding or the validity window failed. Details include `delegation chain required`, `delegation chain is not trusted`, `scope exceeds the delegating grant`, `validity window is longer than this server accepts`, `a grant in the chain lasts longer than this server accepts` and `replay store unavailable`. |
| `credential does not match request` | The credential is for another call. When the action or the target differs, the detail repeats the credential's own value and names the called action or this server's target. Other details: `a delegation grant is not a call credential`, `arguments cannot be canonicalized`, `an argument does not fit the resource template` (then a colon, which argument, and why), `intent.resource does not match these arguments`, `intent.amount does not match the amount this call spends`, `the call's amount is not a finite number the guard can compare`. |
| `credential already used` | It was accepted before. |
| `credential revoked`, `credential suspended`, `revocation status unavailable` | The credential's status (Section 11.2), or this server's own revoked list (below): `credential revoked` with the detail `this server revoked the agent, or one above it`, and `revocation status unavailable` with `this server's revoked list cannot be used`. |
| `grant revoked`, `grant suspended`, `grant status unavailable` | The same, for a grant in its delegation chain. On this server's own list the detail is `this server revoked it`. |
| `tool is not protected` | The call names a tool the guard does not cover. |
| `too many credential checks in progress`, `too many credential checks in progress for this issuer` | The guard is at its limit and does not answer by guessing. |
| `no live session`, `trust below threshold`, `authority not fresh`, `intent not fresh` | The freshness tier asked for a live pass, more trust, a current authority state, or an intent sealed recently enough (below). The detail of `no live session` says which live pass problem it was: `no live pass came with the call`, `the live pass has expired`, `the live pass is not valid yet`, `the live pass is not for this identity`, or `the live pass did not verify` for anything else, so a bad signature is never told apart from a wrong key. The note of `intent not fresh` is the intent recheck reason of Section 11.9, such as `intent_seal_missing`, `intent_seal_stale`, `intent_seal_expired` or `escrow_receipt_invalid`. On every tier, `authority not fresh` with the detail `a delegating grant is not under its delegate's current authority epoch` is a grant epoch that does not hold (Section 11.11). |
| the rule reasons above | The rules refused the call. |

**A server's own revoked list.** A server can revoke an agent or one grant for itself, with no status list and nothing to publish. The list is a JSON file next to the policy (`vouch-revoked.json`, or the file `checks.revokedList` names), and a guard reads it again for each call:

```json
{
  "version": 1,
  "revoked": [
    {"did": "did:key:z6Mk...", "at": "2026-12-21T09:00:00Z"},
    {"grant": "uEi...", "issuer": "did:web:yourcompany.com", "until": "2027-01-20T09:00:00Z"}
  ]
}
```

An entry names one `did` or one `grant`; `at`, `until`, `issuer`, `delegatee` and `note` are for people. A DID on the list is refused as the issuer of the credential and as anyone named in its delegation chain. A `grant` is the multibase base64url (prefix `u`) SHA-256 multihash of the JCS form of the grant without its `proof`, so a grant that is signed again with the same content is the same entry. A credential is refused when it, or any grant in its delegation chain, is on the list. A validator on the list does not count when a guard checks a session voucher (Section 11.4), and a validator service whose own DID is on its list issues none. An escrow on the list, by the `did:key` of its key, by the DID its receipt names or by a DID the policy pins that key for, is no witness: the guard refuses a call whose tier asks for an intent seal, with the note `escrow_revoked`. An authority on the list does not count (Section 11.11): the guard refuses a call whose tier asks for an authority state when that state, or the session voucher's `authorityIssuer`, names it, and a validator service takes no state from it and issues no voucher under one, both with `authority_revoked`. What the authority said before it was listed does not count either: the epochs it published to the guard, and the states of it that the validator holds. A list that is larger than 1 MiB, does not parse, has another version, or holds an entry or a member the guard does not know refuses every call. So does a list that is missing, once the policy names it or the running guard has read one for that policy. The shared cases are in `test-vectors/revoked-list/vector.json`.

This list works for the servers that read it. To revoke a grant at every server, its issuer gives it a `credentialStatus` (Section 11.2).

**Freshness tiers.** A rule may name a consequence tier, and `freshness` sets what each tier needs. When a credential carries a chain, the tier is the strictest one among the tier of the rule that allowed the call and the tiers of the blocks that name a signer in the chain, so passing a permission on never lowers what is asked. The reference values are:

| Tier | Status list at most | Trust at least | Authority epoch checked | Live co-sign | Intent seal at most |
|---|---|---|---|---|---|
| `routine` | 30 days old | 0.5 | no | no | not required |
| `sensitive` | 1 day old | 0.75 | yes | no | not required unless set |
| `critical` | 1 hour old | 0.9 | yes | yes | not required unless set |

The authority checks apply where the guard has a source of authority state (Section 11.11). The seal rule is Section 11.9, and it applies only to a tier whose policy sets `intentSealMaxAge`: the call credential's `credentialSubject.justification` must carry an escrow receipt that verifies under the escrow key the guard was given, and the receipt's `depositedAt` must come after the caller's last heartbeat pulse (when the guard knows it) and be no older than the tier allows. A guard with no escrow key refuses every call on such a tier. The co-sign is described in Section 11.11. A deployment sets its own values per tier in `freshness.tiers`.

---

## 11. Credential Lifecycle and the Heartbeat Protocol

### 11.1 The Heartbeat Protocol

For long-running agents, the Vouch Protocol defines a continuous credential renewal mechanism, the Heartbeat Protocol. It inverts the traditional PKI trust model from "Trusted until Revoked" to **"Untrusted until Renewed"**. The Heartbeat Protocol is described in defensive disclosure [[PAD-016](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-016-dynamic-credential-renewal.md)] (Dynamic Credential Renewal) and complemented by [[PAD-020](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-020-ratchet-lock-protocol.md)] (Ratchet Lock Protocol) for cryptographic continuity. For high-stakes agent actions where minimum elapsed wall-clock time between credential issuances must be cryptographically self-evident without trust in any clock authority, [[PAD-047](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-047-vdf-rate-limited-agent-actions.md)] (Verifiable Delay Functions for Cryptographic Rate-Limiting) describes a complementary rate-limiting primitive that uses VDF outputs as proof-of-elapsed-time.

The Heartbeat Protocol shares conceptual ground with two adjacent W3C-CCG work items:

- **Cryptographic Event Logs ([cel-spec](https://w3c-ccg.github.io/cel-spec/)) and [did:cel](https://w3c-ccg.github.io/did-cel-spec/).** Like CEL, a Vouch heartbeat chain is an append-only sequence of hash-linked entries that any verifier can replay deterministically. Vouch heartbeats differ in that each entry carries an explicit behavioral attestation payload (counters, anomaly votes, ratchet state) over and above the link hash, and that the chain terminates a per-session trust budget rather than a per-identity history. The two formats are not mutually exclusive: a Vouch heartbeat chain MAY be serialized as a CEL stream, and a verifier accepting CEL entries can validate a Vouch chain by treating heartbeat payloads as CEL event data.
- **VCALM (Verifiable Credential API for Lifecycle Management).** The Heartbeat Protocol is not a credential-lifecycle-management API. It is an in-session renewal mechanism that produces short-lived Session Vouchers from a longer-lived issuer credential, with the agent's signed heartbeat gating each renewal. VCALM-style operations (issuance, revocation, suspension, status updates against a registry) are out of scope for the Heartbeat Protocol and SHOULD be carried by the surrounding VCALM-compatible service when one is present.

### 11.2 Credential Status

Vouch Credentials MAY include a `credentialStatus` property referencing a BitstringStatusList [VC-BITSTRING-STATUS-LIST] for credential-level revocation or suspension. When a credential carries `credentialStatus`, a verifier MUST check it unless the relying party explicitly turns status checking off. For each entry (one object, or every entry of an array), the verifier:

1. Fetches the status list credential at `statusListCredential` over HTTPS, without following redirects, with a response-size limit, a limit on the number of JSON values and a total deadline.
2. Verifies the list's Data Integrity proof with a verification method in the `assertionMethod` of the credential issuer's DID, and requires the list's `issuer` to equal the credential's `issuer`. A list follows the proof-set rule a credential follows (Section 13): every proof present names a verification method listed under the issuer's `assertionMethod` and verifies with that key. A proof that names a method not listed there refuses the list, whether or not the verifier requires post-quantum proofs, and a post-quantum key the issuer publishes or the host hands over makes that suite's proof required on the list.
3. Checks that the current time is within the list's validity window.
4. Applies the strict profile: `statusListIndex` is a string matching `^(0|[1-9][0-9]*)$`; `statusPurpose` is a defined purpose and equals the list's; the list's `type` is an array containing exactly the string `BitstringStatusListCredential`; `encodedList` is `u` followed by base64url without padding, holding exactly one gzip member with nothing after it, decompressed with a hard limit of 16 MiB, to at least 131,072 bits.
5. Reads the bit.

A set `revocation` or `suspension` bit refuses the credential. Any failure to fetch or check refuses it as well (the reference implementations report `status_unavailable`); a failure is never cached. Delegation grants that carry `credentialStatus` are checked the same way. Implementations SHOULD cache status lists locally, never past the list's own `validUntil`.

A reference implementation of both the issuer and verifier sides of BitstringStatusList ships across the Python, TypeScript, and Go SDKs. The three implementations share a single cross-language test vector at `test-vectors/bitstring-status-list/vector.json` and produce equivalent decoded bitstrings (Python and TypeScript produce byte-identical encoded output; Go's `compress/flate` produces a valid DEFLATE stream that decodes to the same bitstring, the equivalence W3C requires). Each implementation provides:

- A `StatusList` class encapsulating the W3C-compliant gzip + base64url multibase bitstring of minimum length 131,072 bits per W3C §4.2, with deterministic gzip headers (mtime fixed to 0, OS field normalized to 0xff) so issuers can publish reproducible status credentials.
- A `BitstringStatusListCredential` builder that produces an unsigned credential ready for Data Integrity proof attachment and publication at a stable URL.
- A `credentialStatus` entry builder that constructs the W3C-shaped reference attached to a Vouch Credential, with index, purpose, and structural validation.
- A `verify_status` function that decodes a fetched status list credential, validates structural fields (id, type, purpose, encoded list presence), and returns the bit value for the credential's index.
- A persistence path via `to_state_dict` / `from_state_dict`, carrying the encoded bitstring and the allocation cursor (which is NOT recoverable from the encoded list alone) so issuers can survive restarts without re-allocating already-used indices. A reference `FilesystemStatusListStore` ships in the Python SDK; production deployments substitute Redis, Postgres, S3, or equivalent.
- An HTTP fetcher (`vouch.net.fetch.StatusListFetcher` in the Python SDK) with an in-memory TTL cache, HTTPS only, no redirects, a configurable response-size limit, a total deadline, and a `force_refresh` parameter for a fresh copy.
- The full status check of steps 1 to 5 above, run by default by the Python and TypeScript verifiers, and exposed by the Rust core (`check_credential_status`) and the Go module (`CheckCredentialStatus`, or a status fetcher passed to `VerifyWith`). A verifier built on the Rust or Go functions MUST call that check.

Complementary to credential-level status, the Python SDK additionally ships an informative DID-level revocation registry (`vouch.status.registry`) with pluggable Memory, Redis, and HTTP-remote backends. This is useful for operators that need to revoke all credentials issued under a compromised agent identity in a single operation, distinct from credential-by-credential status updates. Implementers MAY use the BitstringStatusList path, the DID-level registry, both in combination, or substitute their own.

An issuer MAY advertise its status list in its DID Document with a `service` entry of type `BitstringStatusList` whose `serviceEndpoint` is the https URL of a `BitstringStatusListCredential`. That credential MUST be issued by the DID that lists the service, and its Data Integrity proof MUST verify against a verification method in that DID Document's `assertionMethod`. A verifier or grader that reports an issuer as revocation-capable SHOULD fetch the endpoint and check the issuer, the validity period, the `encodedList`, and the proof, rather than treating the presence of a service entry as evidence.

A revocation that an issuer has published is final. The reference command line never takes a bit back from a list it published: to let the holder act again, the issuer makes a new grant.

### 11.3 Heartbeat Request

Every T seconds (where T is shorter than the voucher's validity window), the agent submits a heartbeat request. The request is signed by the agent. It is the agent's own report: it shows the agent is running, in sequence, and holding its canary chain. The action Merkle root and the behavioral digest are what the agent chose to report, and the validator checks their structure and that the root matches the leaf hashes.

```json
{
  "version": "1.0",
  "type": "heartbeat_request",
  "subject_did": "did:key:z6MkAgent...",
  "session_id": "urn:uuid:13e1d5e4-4c2a-48f8-9c8c-bae38b4b25c8",
  "interval_index": 4207,
  "issued_at": "2026-04-26T10:00:00Z",
  "actionMerkleRoot": "<multibase-merkle-root-of-actions>",
  "actionLeafHashes": ["<multibase-hash>", "..."],
  "behavioralDigest": {
    "apiCalls": 47,
    "tokensConsumed": 12400,
    "resourcesAccessed": ["database:read", "api:weather"],
    "lastCallAt": "2026-04-26T09:59:41Z"
  },
  "canaryCommitment": "<multibase-sha-256-of-new-secret>",
  "canaryReveal": "<multibase-previous-secret>",
  "canaryEarlierReveals": ["<multibase-older-secret>", "<multibase-previous-secret>"],
  "authorityEpoch": 5,
  "authorityStateDigest": "uEiB...",
  "predecessor": {"session": "urn:uuid:0b6f2f0e-..."},
  "audience": "did:key:z6MkValidator...",
  "proof": { ...DataIntegrityProof... },
  "authorityState": { ...the signed AuthorityState... },
  "lineage": [ { ...an earlier signed opening... } ]
}
```

`subject_did` is a DID in DID syntax, and a validator refuses a request whose `subject_did` is anything else. `canaryEarlierReveals`, `authorityEpoch`, `authorityStateDigest`, `predecessor` and `audience` are optional. `authorityEpoch` is a whole number from 0 to 2^53 - 1. It is the agent's own claim, and a validator never copies it into a voucher (11.11). `authorityStateDigest` is the digest of the AuthorityState the heartbeat carries (11.11). `predecessor` names the session this one follows, on a session's first heartbeat (11.10).

`behavioralDigest` holds facts only, counted by the agent over the interval: `apiCalls` and `tokensConsumed` (whole numbers from 0 to 2^53 - 1), `resourcesAccessed` (at most 64 strings, each once), `resourcesTruncated` and `resourcesTotal` (both present only when the list was cut, `resourcesTotal` being the true count), and `lastCallAt` (a protocol time, present once a call was recorded in the interval). A validator checks their form and shows them, and never decides with them. A digest with any other member is refused (`behavioral_digest_invalid`). Earlier drafts carried an `intentDriftScore`, a number the agent scored itself; it is gone, because a score an agent gives itself cannot be trusted to warn about that agent.

Two fields ride beside the signed body and are left out of the proof and of every content digest: `authorityState`, the AuthorityState itself (at most 8 KiB), and `lineage`, up to 4 earlier openings of the agent (each signed on its own, at most 12 KiB). The heartbeat signs the state's digest, so the state cannot be swapped. `audience` names the validator (or, for a quorum, the list of validators) the heartbeat is meant for, and a validator refuses a heartbeat that names another validator. A validator MAY be configured to refuse a heartbeat that names none. `canaryEarlierReveals` is a list of 1 to 16 canary secrets, oldest first, that repeats the reveals of the heartbeats just before this one (the reference agent sends 2). It is signed with the rest of the request. A list that is not in that shape is refused as a canary chain error. The first heartbeat of a session has no `canaryReveal`.

**Action Merkle root.** `actionMerkleRoot` commits the agent to the list of actions it recorded in the interval, in the order it recorded them. It is the root of a binary hash tree that follows Section 2.1 of [RFC 6962], with SHA-256 as the hash. An agent MUST build it as follows, where `||` joins byte strings:

1. **Leaf data.** Each action is one byte string. The agent chooses how to write an action as bytes, and the JCS form [RFC 8785] of the action's JSON is RECOMMENDED. The bytes stay with the agent: a heartbeat carries only hashes.
2. **Leaf hash.** The hash of a leaf is `SHA-256(0x00 || leaf data)`.
3. **Inner node.** The hash of an inner node is `SHA-256(0x01 || left || right)`, where `left` and `right` are the 32 raw bytes of the two nodes below it.
4. **Shape.** The nodes of each level are paired from left to right. A last node without a partner moves up to the next level unchanged. It is never paired with a copy of itself, so a list and the same list with its last action repeated have different roots.
5. **Encoding.** `actionMerkleRoot` is `u` followed by the 32 raw bytes of the root in base64url without padding, 44 characters in all. Each entry of `actionLeafHashes` is one leaf hash in the same encoding, in the order of the actions. These values carry no multihash prefix, unlike a grant digest (Section 9.2.1).
6. **Empty interval.** With no actions, the root is the leaf hash of zero bytes of leaf data, `SHA-256(0x00)`, and `actionLeafHashes` is an empty list. This is the one difference from [RFC 6962], whose empty tree is the SHA-256 of zero bytes. An interval with a single action of zero bytes has the same root, and its `actionLeafHashes` has one entry instead of none.

The two prefixes keep leaves and inner nodes apart. Without them, an action whose bytes are `left || right` would hash to the same value as the inner node above `left` and `right`, so two different lists of actions could have one root. With them, the input of a leaf hash and the input of an inner node always differ in their first byte.

For three actions with the UTF-8 bytes `action-0`, `action-1` and `action-2`, the values are:

| Value | Encoded |
|---|---|
| Leaf hash of `action-0` | `udc4G_w17n6W_gLLofjjcKMuCtW8JKrZXpkI3ZP3ZIvA` |
| Leaf hash of `action-1` | `u5Pne1A8UtFi8sDr9is46C7lfsQM44Xi0EVfmYTboQXk` |
| Leaf hash of `action-2` | `u4C25G8uBnkNU-2rxlXJRcNYNkT5QZmVZ2b9htsgMpWk` |
| Inner node above `action-0` and `action-1` | `ujDsI6P7HUc7iR1_tQG4AGvxvMtq-IfiTLZfvdgVP4-k` |
| `actionMerkleRoot` | `uWRr_HGF9AXlDEptvMt2fGq4bjvQzl00rZf2ELCWl7ok` |
| `actionMerkleRoot` of an empty interval | `ubjQLnP-zepicpUTmu3gKLHiQHT-zNzh2hRGjBhevoB0` |

The shared vectors are in `test-vectors/merkle/vector.json`.

An agent MUST write each entry of `actionLeafHashes` in the spelling of step 5. A validator MUST refuse a heartbeat with an entry that does not decode to 32 bytes, such as one that is too short or too long, has no `u` prefix, or holds characters outside ASCII. A validator MAY also refuse an entry that decodes to 32 bytes in another spelling. The reference validator refuses such an entry, for example one with padding, one in the standard base64 alphabet, one with other printable ASCII characters such as `!` inside, or one whose last character is not the canonical one. It reads each entry only in the spelling of step 5, so one list of hashes has one form. A validator recomputes the root from `actionLeafHashes` and MUST refuse a heartbeat whose `actionMerkleRoot` is not equal to it. The reference validator also refuses, by default, a heartbeat that carries no `actionLeafHashes`, and its service takes at most 10,000 of them in one heartbeat. The check shows that the list and the root agree. It does not show what the actions were or how many there were, because one 32-byte hash looks like any other, so both remain the agent's report. A party that is later shown an action MUST compute the leaf hash from the action's own bytes, and not accept a digest in place of them, before it checks the path to the root.

A validator refuses a heartbeat it cannot accept with an HTTP 4xx answer that carries the reasons: 422 for a refused heartbeat, 400 for one it cannot read, 403 for a revoked agent, 415 for a body that is not `application/json`. 503 means revocation could not be checked.

**Validator routes.** The reference validator service (`vouch validator`) serves these routes:

| Route | Who calls it | What it does |
|---|---|---|
| `POST /heartbeat` | The agent | Takes a heartbeat. Answers 200 with the Session Voucher, or a refusal as above. |
| `GET /healthz` | Anyone | `ok`, the validator's DID, and when they apply the quorum members (an agent names all of them in `audience`), `max_missed` (an agent sends at least that many earlier canary reveals) and `session_lineage` (the lineage mode, Section 11.10). |
| `GET /sessions/{did}/{session_id}` | Anyone, no credential | Whether the session has an active voucher, and whether it is lapsed, canary-broken, superseded or revoked. |
| `GET /vouchers/{did}/{session_id}` | A verifier | The session's current voucher, with an `ETag` and a `Cache-Control` of at most 30 seconds and never past `validUntil`. 404 when there is none, when the session is latched or when the agent is revoked. |
| `POST /authority-state` | Anyone | Hands the validator an AuthorityState (Section 11.11), 8 KiB at most. It is kept only when it verifies under a trusted authority. Refused pushes are rate limited per client (429). |
| `GET /equivocations/{did}` | Anyone | The equivocation proofs that froze the agent (Section 11.10). |
| `GET /lineage/{did}` | An agent | The agent's chain head as this validator knows it, for an agent that lost its own lineage file. |
| `POST /revoke` | The operator | Revokes an agent DID (`did`, and optionally `reason` and `revoked_by`). Off until the operator sets a bearer token or an authorizer (403 `revocation_not_enabled` before that, 401 for a wrong token). |
| `POST /reset` | The operator | Under the same switch: clears the lapse or broken canary chain of one session (`did` and `session_id`), rotates an agent's key after a freeze (`did` and `new_key`), or drops the authority records kept for an agent (`did` and `authority_issuer`, `*` for every issuer). |

The validator's settings are the `heartbeat.validator` keys of the policy file (Section 10.7).

If a send fails or its answer is lost, the agent resends the same heartbeat with a fresh `issued_at`, at its next heartbeat time rather than in a tight loop (each resend is dated later than the one before). A resend may be signed again without its `audience`, and it is still the same heartbeat. The validator answers a resend once, and the canary chain stays intact. An exact copy of a resend is a replay and is refused. The agent never dates a heartbeat before one it already sent. A heartbeat older than the last one the validator accepted is refused as out of order, and its canary values are not checked, unless it is dated after the newest heartbeat the validator accepted (11.7).

A quorum member (11.4) refuses a heartbeat whose `issued_at` is more than 15 seconds before its own clock, as well as one more than 2 seconds ahead of it. A resend carries a fresh `issued_at`, so a lost answer can still be asked for again.

### 11.4 Session Voucher

Upon successful validation, the Validator (or each Validator of a quorum) issues a Session Voucher (a Verifiable Credential of type `SessionVoucher`):

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
  "id": "urn:uuid:3789787d-89fc-4000-9518-7f4efa98ba1a",
  "type": ["VerifiableCredential", "SessionVoucher"],
  "issuer": ["did:key:z6MkValidator..."],
  "validFrom": "2026-04-26T10:00:00Z",
  "validUntil": "2026-04-26T10:02:00Z",
  "credentialSubject": {
    "id": "did:key:z6MkAgent...",
    "decayLambda": 0.01,
    "initialTrust": 1.0,
    "maxTtl": 3600,
    "scope": ["agent_actions"],
    "sessionId": "urn:uuid:13e1d5e4-4c2a-48f8-9c8c-bae38b4b25c8",
    "authorityStateDigest": "<digest of the AuthorityState the validator verified>",
    "authorityEpoch": 5,
    "authorityStatus": "active",
    "authorityIssuer": "did:web:treasury.example.com"
  },
  "proof": { ...DataIntegrityProof... }
}
```

By default a voucher and a heartbeat each carry two proofs, `eddsa-jcs-2022` and the ML-DSA one, and both are checked. The ML-DSA key MUST come from the verifier's own configuration or the signer's DID document, never from the message. A quorum voucher lists every approving validator in `issuer` and carries both proofs of each validator. The voucher is valid between `validFrom` and `validUntil`. The reference validator issues a voucher that lasts two minutes by default.

A voucher records authority state only from an AuthorityState the validator verified itself (11.11): `authorityStateDigest`, `authorityEpoch`, `authorityStatus` and `authorityIssuer`, all four or none. A voucher that carries some of them but not all is malformed. A voucher that carries `authorityEpoch` alone was written from an agent's claim by an older validator, and a verifier treats it as carrying no epoch. When the voucher records a state, its `validUntil` is no later than the state's. `sessionId` names the heartbeat session the voucher renews, so a verifier can see two sessions of one agent overlap.

A verifier checks a voucher with the validator's key: the proof must verify, the voucher must be inside its validity window, and its issuer must differ from its subject (an agent cannot vouch for itself). Its proof must also not verify under the agent's own key, whatever DID the proof names. A verifier that was asked to require a voucher refuses a call that carries none (`voucher_missing`). A verifier that expects several validators counts a validator only when a proof by that validator's own DID verifies under that validator's key, and requires at least M of the N it trusts. One key counts for one validator.

Validators that run apart, each under its own operator and key, can issue the same voucher. Each is given the same list of quorum members and the same settings. A quorum member refuses a heartbeat whose `issued_at` is more than 2 seconds ahead of its own clock, so members that read the same heartbeat reach the same answer. All members of a quorum are upgraded together, because the content that the voucher's `id` is derived from includes `canaryEarlierReveals`. The voucher's `id` is derived from the heartbeat's content and the member list, `validFrom` is the heartbeat's `issued_at`, and `issuer` lists every member. Each validator signs its own copy, and the verifier combines the copies. Copies that differ are refused (`voucher_copies_differ`).

### 11.5 Trust Entropy

Trust decays continuously via an exponential function:

```text
trust(t) = initialTrust * e^(-decayLambda * (t - issuedAt))
```

Verifiers apply operation-specific thresholds. The reference values are:

| Operation Category | Trust Threshold | Window after issue with `decayLambda` 0.01 |
|---|---|---|
| High stakes (financial transaction, code deploy) | 0.90 | about 10.5 seconds |
| Medium stakes (sensitive data read) | 0.75 | about 28.8 seconds |
| Low stakes (status query) | 0.50 | about 69.3 seconds |

A voucher clears a threshold for `ln(initialTrust / threshold) / decayLambda` seconds after it is issued. A deployment tunes `decayLambda` and the heartbeat interval so a fresh voucher is available when the action needs it.

Trust Entropy is described as a defensive disclosure in [[PAD-030](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-030-zk-reputation-portability.md)] (ZK Reputation Portability) and [[PAD-036](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-036-aggregated-reputation-scoring.md)] (Aggregated Reputation Scoring). It provides a mathematical, deterministic alternative to subjective reputation scoring, verifiers compute trust by formula rather than consulting a third-party reputation service.

### 11.6 Federated Validator Quorum

Renewal requires independent M-of-N approval from Validators evaluating different safety dimensions:

- **Policy Validator**: Governance rules, regulatory compliance, kill switches.
- **Behavioral Validator**: Anomaly detection over the activity each heartbeat reports.
- **Budget Validator**: Resource consumption limits, cost ceilings.

Each Validator signs independently with its own key. A verifier that expects several Validators counts a Validator only when a proof by that Validator's own DID verifies under that Validator's key, and requires at least M of the N it trusts. A voucher signed by fewer than M expected Validators is refused, and one key counts for one Validator. The federation pattern is described in [[PAD-037](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-037-credential-federation.md)] (Credential Federation).

### 11.7 Canary Commitments and Cryptographic Mortality

The Heartbeat Protocol incorporates a commit/reveal chain per session:

1. Each heartbeat **reveals** the previous interval's secret (showing the sender holds the chain).
2. Each heartbeat **commits** to a new secret.
3. A heartbeat whose reveal does not match the last accepted commitment is refused. The chain stays broken until the session is reset, and a later heartbeat with the right reveal does not repair it.
4. A second heartbeat for the interval the validator accepted last, with different content, also breaks the chain. The content compared leaves out `audience` and `issued_at`. An agent resends a heartbeat with the same content, so two different heartbeats for one interval mean that two chains are being sent in one session, which happens when a second copy of the agent's key is sending heartbeats.
5. A heartbeat for an older interval than the one the validator accepted last, dated (in whole seconds) after the newest heartbeat it accepted, also breaks the chain. An agent never dates a heartbeat before one it already sent, and only a holder of the agent's key can date one, so it comes from a second copy of the key that fell behind (for example a machine restored from an older snapshot). A replay of a genuine older heartbeat is dated earlier, and is refused only as out of order.

A validator that holds a chain broken answers every later heartbeat of the session with the reason `canary_chain_broken` and with `evidence`: the signed heartbeats that broke the chain, as they arrived (the one it accepted last and the one that conflicted with it), each kept only when its JCS form is at most 12,288 bytes. A validator that leaves one out for its size says so in `warnings`, as `evidence_too_long:<bytes>`. A refusal is not signed, so the agent checks the claim itself. It treats the chain as broken by a second key holder only when one of those heartbeats is for its own session, verifies under its own key, and is not a heartbeat it signed. Otherwise it reports the answer as a claim it could not check.

A validator that missed some heartbeats (for example a quorum member that was down) can rejoin without a reset. When the reveal does not match, the validator looks for the secret it saw committed last in `canaryEarlierReveals`. If the heartbeat opens that commitment, the chain is accepted and the intervals it skipped count as missed. A heartbeat that opens nothing the validator committed to still breaks the chain. A heartbeat that carries fewer earlier reveals than the intervals the validator missed cannot be checked: the validator lapses the session (`missed_heartbeats_unverifiable`) instead of calling the chain broken. An agent therefore sends at least as many earlier reveals as the validator's missed-interval limit. A rejoin proves that the sender holds the agent's signing key and saw the agent's recent heartbeats, which is less than a regular heartbeat proves. The skipped intervals count against the missed-interval limit, so a validator that missed more than the limit still lapses the session.

A heartbeat that never arrives is handled by the validator's missed-interval limit, which lapses the session. The validator counts missed intervals from the time it accepted the last heartbeat, by its own clock, kept to at least the millisecond. A heartbeat's `issued_at` is in whole seconds and does not enter this count, so an interval shorter than a second, such as 250 ms, lapses a session only when it really went quiet. A lapsed session, like a session whose canary chain broke, stays refused until an operator resets it. Time does not clear it, however long the agent keeps resending. A session that stays quiet past the validator's idle time (10 heartbeat intervals by default) is not kept: it ends, and the agent's next heartbeat starts a new session with a fresh chain. A validator that restarts keeps no session state in memory, so the next heartbeat starts a new chain.

A validator keeps the refusal of a lapsed or broken session only within bounds. A deployment lists the agents it knows, and it keeps their refusals until a reset. The refusals of agents that are not on that list share at most a quarter of the validator's session room, the oldest is let go first, and each is let go a day after it was set.

This pattern, combined with the Cryptographic Mortality Protocol described in [[PAD-032](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-032-cryptographic-mortality-protocol.md)], lets a verifier tell an agent that is silent (legitimately idle) from a session whose chain was broken.

### 11.8 Adaptive TTL (informative)

A deployment MAY vary the validity of a Session Voucher with an agent's heartbeat history, for example a short window for a new agent and longer windows for an agent with many clean heartbeats. The values below are illustrative. The reference validator issues a fixed validity window (two minutes by default), set with `heartbeat.validator.voucherValidity` in the policy file.

| Agent State | Clean Heartbeats | Illustrative TTL |
|---|---|---|
| New / Unknown | 0 | 5 seconds |
| Probationary | 50 | ~10 seconds |
| Established | 200 | ~18 seconds |
| Trusted | 500 | ~28 seconds |
| Veteran | 2000 | ~45 seconds |
| Anomaly Detected | Any | Reset to 5 seconds |

### 11.9 Event-Triggered Intent Recheck

The Heartbeat Protocol proves an agent is alive across an interval. It does not
prove the agent's intent is current at the moment of a specific action. A
justification sealed early in an interval still passes for an action executed
much later in the same interval. A sophisticated actor who knows the pulse
interval can therefore time a sensitive action to land in the gap between two
heartbeats, riding on an intent that was locked in earlier while nothing is
re-verified.

Event-triggered intent recheck binds seal freshness to the action. Each reasoned
action carries a seal timestamp (`sealedAt` in the justification block, or, when
an escrow receipt is attached, the receipt's `depositedAt`). A verifier maps the
action's consequence tier to a freshness requirement:

| Consequence tier | Fresh seal required | Max age |
|---|---|---|
| Routine, Low, Medium (0..2) | No | not applicable |
| High (3) | Yes | only when the deployment sets one |
| Critical (4) | Yes | only when the deployment sets one |

A max age is opt-in, as for `intentSealMaxAge` in Section 10.7: with none set, a
fresh seal only has to post-date the last heartbeat boundary. A deployment that
wants one sets it per tier (for example 300 seconds for High and 60 seconds for
Critical).

For a tier that requires a fresh seal, the verifier checks that the seal was made
after the most recent heartbeat boundary and, when the deployment set a max age,
within it. A seal
made before the last boundary is rejected with the stable reason string
`intent_seal_stale:sealed_at=<t>,last_pulse=<t>`; a seal within the window but
older than the max age is rejected with `intent_seal_expired:sealed_at=<t>,max_age=<n>s`;
a sensitive action carrying no seal timestamp is rejected with
`intent_seal_missing:tier=<n>`. An agent produces a fresh seal by re-locking its
current intent at execution time (the reseal helper). Routine actions inherit the
last pulse's assurance and are unaffected. This mechanism reuses the existing
justification and escrow primitives (Section 10.7 and the Reasoned Action Proofs)
and adds no new cryptography. It is the adversarial mirror of authority-freshness,
which addresses the same interval gap from the principal's side. The reference
values above are deployment-tunable; a deployment substitutes its own tier policy.

A justification is for one action. The intent it carries MUST equal the intent the credential signs (the same action, target, resource and other members). A signer MUST NOT sign a credential whose justification names another intent, and a verifier that checks the justification refuses it with `justification_intent_mismatch`.

---

### 11.10 Session Lineage

An agent's sessions form a chain. The first heartbeat of a session (its opening) names the session it follows in its signed body: `"predecessor": {"session": "<previous session id>"}`, or `"predecessor": "genesis"` for the agent's first session. A validator keeps one chain head per agent DID: the session it accepted an opening for last.

1. A validator that has never seen the DID accepts any predecessor and records it (first use).
2. An opening for the head's own session is a resend, never a conflict.
3. An opening that names the head starts the next session. When the head is live, it is superseded: the validator refuses it from then on (`session_superseded`). An agent that receives this answer reports it and opens a new session that names its own last session. A lapsed head may be followed too, because a lapse is no evidence of a second key holder. A validator MAY ask for an operator's reset before a lapsed head is followed (`predecessor_lapsed`).
4. An opening that names anything else is refused (`predecessor_mismatch`), unless the `lineage` it carries links the head to it. Each link is an earlier opening of the agent, checked under the agent's key. A validator that missed some sessions catches up this way. A later heartbeat of a session may carry that session's opening in `lineage` for a validator that missed it.
5. Two openings with the same subject, the same verification key and the same predecessor, in different sessions, prove that the key is held twice. The validator keeps both as an equivocation proof, `{"type": "VouchHeartbeatEquivocation", "agent": <DID>, "heartbeats": [<opening>, <opening>]}`, and freezes the DID for that key (`agent_frozen`, with the proof). Anyone can check the proof with the agent's two public keys. Each opening needs both proofs, unless the verifier is set to accept the Ed25519 proof alone. A validator may bound the openings it keeps. The reference validator keeps up to 12,288 bytes for each opening, and all of a longer one for an agent its operator lists. Of another agent's longer opening it keeps the size, still freezes the DID on a second opening, and publishes a proof with the openings it holds and `notKept`, which names the session and the size of each one it does not hold. Such a proof cannot be checked by others. Two heartbeats of one session (the next interval, a copy that differs only in audience, a re-dated resend) never prove anything.

A freeze does not run out. Only a key rotation clears it: the operator names the agent's new key, openings signed with it start a new chain, and the old key stays frozen. An agent that receives a freeze checks the proof before it acts on it. When the proof holds and one of the openings is not one the agent signed, a second key holder exists. When both are its own, the agent lost track of its own chain.

An agent keeps its chain head on disk, written before an opening is sent, and holds one lineage lock per DID, so two processes with one key cannot run. After a restart it sends an unconfirmed opening again before it opens the next session. A validator keeps heads, freezes and their proofs in durable storage, written before it answers an opening.

A validator runs lineage in one of three modes: `off`, `report` (it records and reports, refusing nothing, and accepts openings without a predecessor) and `enforce`. Heads are kept per validator, so a copy that only uses other validators is not seen there; vouchers carry `sessionId` so verifiers can see overlapping sessions. A quorum detects equivocation when its acceptance threshold is more than half of its members. Validators SHOULD require an audience, so an opening cannot be replayed to another validator.

Each running copy of an agent gets its own DID through a replica grant from the parent agent: a delegation grant that names the replica and is marked as not to be delegated further. A verifier refuses a chain that goes on past a replica grant, and an equivocation proof against the parent or the replica refuses the replica's calls.

### 11.11 Authority State by Reference

An authority issues an AuthorityState about an agent (its subject is the agent's DID). The agent carries it beside each heartbeat, and the heartbeat signs its digest: `"u"` followed by base64url (no padding) of `0x12 0x20` and the SHA-256 of the JCS form of the credential without its proof. Text with a key named twice in one object is refused.

An AuthorityState is a credential of type `AuthorityState`. Its subject is the agent, and it carries a monotonic `authorityEpoch` (a whole number from 0 to 2^53 - 1) and a `status`: `active`, `suspended`, `incident`, `exposure_breached` or `revoked`. Only `active` lets an action that needs fresh authority go ahead, and every other status is a change of authority that bumps the epoch.

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
  "id": "urn:uuid:11111111-1111-4111-8111-111111111111",
  "type": ["VerifiableCredential", "AuthorityState"],
  "issuer": "did:web:treasury.example.com",
  "validFrom": "2026-07-26T10:00:00Z",
  "validUntil": "2026-07-26T10:05:00Z",
  "credentialSubject": {
    "id": "did:web:agent.example.com",
    "authorityEpoch": 5,
    "status": "active"
  },
  "proof": { ...DataIntegrityProof... }
}
```

A validator is configured with the authorities it trusts, each a DID bound to one key. A state counts only when it verifies under the key of the DID it names as its issuer. A state signed with another trusted authority's key is refused. The validator also checks that the subject is the heartbeat's agent, that the state is inside its validity window, and that its lifetime is no longer than the validator's limit.

The validator keeps the highest verified epoch per (issuer, subject). It never forgets it when a session goes quiet; only an operator's reset clears it. A state older than the one kept is refused (`authority_state_stale`). Once a state was seen for an agent, a heartbeat that carries none, or an expired one, is refused (`authority_state_missing`). Anyone may hand the validator a newer state (`POST /authority-state` on the reference validator). A state it holds that is not active refuses every voucher of the agent (`authority_status_not_active`).

A verifier verifies the state attached to a call itself, with its own trusted authorities, and checks that its digest equals the voucher's `authorityStateDigest`. It never learns an epoch from a voucher. It refuses with `authority_state_missing`, `authority_state_digest_mismatch` or `authority_issuer_untrusted`, the same text in every implementation. Quorum members are configured with the same trusted authorities, and take the voucher fields only from the carried state, so their copies agree.

**Epoch step.** A signer that publishes states (the reference MCP signer does, through `create_authority_state`) keeps the last epoch it published for each subject. The next epoch must be greater than the last and at most the last plus `freshness.authorityEpochMaxStep` (default 1).

**Live co-sign.** For the `critical` tier (Section 10.7) a verifier does not rely on a kept epoch. It challenges the authority with a nonce and requires a co-sign made at action time by the authority's M-of-N group: an object of type `AuthorityStateCosign` that carries the `authority`, the `authorityEpoch`, the `status`, the verifier's `nonce`, a `created` time and a `proofValue`, an Ed25519 signature that verifies under the group's key. The verifier refuses a co-sign with a different nonce, one made more than 30 seconds earlier (or dated ahead of its clock by more than that), and one whose status is not `active`.

**Grant epochs.** A grant may record the authority epoch its delegate holds when the grant is issued, as `intent.delegateeEpoch`, a whole number from 0 to 2^53 - 1. It is part of the signed intent, so changing it breaks the grant's proof. A guard that knows its callers' epochs, from an epoch source such as one that keeps the highest epoch in the AuthorityStates its trusted authorities publish, refuses a delegated call unless the grant that delegates to the caller records an epoch equal to the one the guard knows for the caller, and every earlier grant that records an epoch records the one the guard knows for that grant's delegate. The comparison is equality: a grant behind the known epoch has ended, and a grant ahead of it is refused until the guard learns the newer state. A missing or malformed epoch, a delegate whose epoch the guard does not know and a source that cannot answer are refused too. The check runs before the credential is marked used, so a refused call uses nothing and can be sent again once the guard has caught up. The refusal is `authority not fresh` with the detail `a delegating grant is not under its delegate's current authority epoch`, and its note is one of `grant_epoch_missing`, `grant_epoch_malformed`, `authority_epoch_unknown`, `epoch_source_failed:<error>`, `grant_epoch_stale:grant=<G>,current=<C>` and `grant_epoch_ahead:grant=<G>,current=<C>`, with `link=<index>` first for an earlier grant. A guard whose authority source serves epochs checks grant epochs on every tier, with no setting that turns the check off; a guard with no live state does not check them.

To end every grant a delegate holds, its authority signs the delegate's next AuthorityState and publishes it to every guard. An issuer that records epochs does not issue a grant under an epoch until the state for that epoch has been published, and a failed publication blocks new grants until a retry succeeds. A guard that has not yet learned a newer epoch refuses grants issued under it, so a delayed or partial publication fails closed.

## 12. Security Considerations

This section is structured as a STRIDE-shaped threat model per the W3C Security Interest Group's [Threat Modeling Guide](https://www.w3.org/TR/threat-modeling-guide/). Once implementer interest broadens and operational deployments accumulate, this section and Section 14 (Privacy Considerations, LINDDUN-shaped) are expected to be factored into a companion *Vouch Protocol Threat Model* document.

**Assets in scope:** the issuer's private signing key; the integrity of the `intent` payload (action, target, resource); the authenticity of the issuing agent's DID; the audit chain produced by the Heartbeat Protocol; the verifier's correct accept/reject decision.

**Adversary capabilities assumed:** an active network attacker (read, drop, modify, replay traffic); a fully prompt-injected or jailbroken LLM process; a compromised individual verification key; a malicious credential issuer attempting to impersonate another agent; a colluding intermediate validator in a heartbeat federation (Section 11.6). Out of scope: physical extraction of HSM-resident keys; attacks on the underlying Ed25519 or ML-DSA-44 primitives themselves; supply-chain compromise of the verifier binary.

### 12.1 Spoofing

| Threat | Mitigation |
|---|---|
| Attacker presents a credential claiming to be issued by another agent's DID. | The credential is signed by an Ed25519 key and, under the dual-proof profile, an ML-DSA key whose public counterpart is published in the issuer's DID Document (Sections 4, 6). A verifier MUST resolve the DID, fetch the Multikey of the verification method the proof names, and reject any credential whose signature does not validate against it, or whose method is not the issuer's and listed under the DID's `assertionMethod` (Section 8.3). |
| An agent that may pass on part of its permission, and can also forge Ed25519 signatures, grants to another agent's DID and names an ML-DSA key of its own for it. | The chain is sound and gives no more than that agent's own grant. What the verifier says of the borrowed name does not apply: a DID the policy names is checked with a key the verifier got for it another way (Section 9.2.2). A relying party that keys anything of its own to the caller's DID reads `keyNamedBy` first, because a name no part of the policy mentions can still be borrowed in this way. |
| Attacker changes the line an agent sends to the party that will grant to it. | The line holds the agent's DID and its public keys, and it is not signed. With other keys in it the agent's own calls are refused. With another DID in it the grant goes to that DID. So the line is sent the way a DID is sent that must be trusted. |
| Attacker registers a look-alike domain (e.g. `did:web:agent.acme.exаmple` with Cyrillic "а") and serves a DID Document. | Verifier policy (out of scope of this specification) SHOULD apply IDN-homograph checks before trusting a newly-seen DID. Vouch does not address domain-name infrastructure trust directly. |
| Prompt-injected LLM impersonates the agent to a downstream API by inventing a token. | The signing key lives in the Identity Sidecar (Section 10), never in the LLM context window. A jailbroken LLM cannot mint a credential because it does not hold the key. |

### 12.2 Tampering

| Threat | Mitigation |
|---|---|
| Attacker modifies the `intent` payload of a signed credential in flight. | The Data Integrity proof (`eddsa-jcs-2022`) covers the JCS-canonicalized credential bytes (Section 7). Any modification of a covered field invalidates the proof. |
| Attacker replays a previously-issued credential against a different resource. | The REQUIRED `intent.resource` field binds the credential to a specific resource (Section 5.4.1). Implementations MUST reject credentials where `resource` is missing or is not a non-empty string, and a relying party compares it to the resource being accessed. |
| Attacker replays an unmodified credential to the same resource within its validity window. | Vouch Credentials carry `validFrom` and `validUntil` (default 300 s window). A verifier SHOULD keep a replay store, and the reference verifiers keep one by default. After the proof and the validity window pass, the verifier checks and records the credential in one atomic step, under the key SHA-256(issuer UTF-8 \|\| 0x00 \|\| SHA-256(proofValue UTF-8)) in hex, and refuses a second presentation, reporting the code `nonce_replay` (Section 9.3.1). An entry MUST be kept until `validUntil` plus the largest clock skew a verifier may allow (120 seconds), whatever skew this verifier uses. In a proof set, `proofValue` is the one of the Ed25519 proof. The key does not use `id`, so a credential without an `id` is covered too. A store that cannot answer refuses the credential. So does a store that has dropped entries and cannot tell what was used before, because the verifier's clock was set back. Single use applies to credentials whose validity window is no longer than the verifier's replay window (12 hours in the reference verifiers). A longer-lived credential, such as a badge or a certificate, is meant to be presented many times, so it is neither refused nor remembered, whatever its `intent` says. No entry is kept past its credential's `validUntil` plus 120 seconds, plus any grace period a shared store is set to add before it deletes an expired entry. A relying party that acts on a credential MUST therefore refuse one whose validity window is longer than its replay window. The reference guards do: `credential.maxLifetime` is at most 12 hours (Section 10.7). The reference fleet chain and identity chain checks (Sections 9.2.1 and 18.2) do not. They accept a last credential whose validity window is longer than the replay window each time it is shown, so a relying party that acts on it refuses such a credential itself. Several verifier instances share one store, which also keeps the guarantee across restarts. Because every entry is kept for the largest clock skew, instances that share one store and the same replay window can each allow a different clock skew, and a credential one of them accepted stays used at all of them. A relying party MAY turn replay protection off explicitly. |
| Attacker downgrades the cryptosuite to a weaker algorithm. | The cryptosuite is declared explicitly in `proof.cryptosuite`. There is no negotiation surface; a verifier that requires the post-quantum proof (the default of the reference verifiers, Section 13.2) MUST reject any credential whose `proof` array does not include a valid ML-DSA proof. A verifier that knows the issuer's ML-DSA key MUST reject it even if it has opted out of the requirement. |
| Agent claims, under an `actionMerkleRoot` it already sent, a list of actions other than the one it committed to. | Leaf hashes and inner nodes are hashed with different prefixes, and an unpaired node is never paired with a copy of itself (Section 11.3). An inner node cannot be passed off as an action, and repeating the last action changes the root. The root commits to what the agent reported: it does not prove that the agent reported every action. |

### 12.3 Repudiation

Vouch Credentials are non-repudiable by design: each carries a Data Integrity proof signed by the agent's key, the canonical bytes are reproducible by any party, and the proof binds the issuer's DID to the asserted `intent` at the asserted `created` timestamp. An issuer that later disputes "I signed credential X" can be confronted with the bytes plus the resolvable public key from the DID Document. (The privacy tension this creates for human principals is addressed under LINDDUN in Section 14.3.)

### 12.4 Information Disclosure

| Threat | Mitigation |
|---|---|
| Prompt injection causes the LLM to leak the signing key. | The Identity Sidecar (Section 10) physically isolates the key. The LLM emits a tool-call object; the orchestration layer asks the Sidecar to sign; the Sidecar returns a credential bound to that action. The key is never in the LLM's context window, so it cannot leak through prompt injection. |
| Intent payload contains regulated data (PHI, financial routing) and is visible to any party on the wire. | Vouch Credentials in v1.0 are non-confidential. Implementers transmitting sensitive intents SHOULD use a confidentiality layer (TLS at minimum) and SHOULD minimize what they put into the intent payload (see Section 14.5 for the LINDDUN privacy frame). A future OPTIONAL confidentiality profile using post-quantum key encapsulation is anticipated. |
| Reasoning unfaithful to retrieved context (RAG hallucination) leads to a signed credential for an action the agent should not have taken. | [[PAD-045](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-045-proof-of-non-hallucination-retrieval-anchoring.md)] describes a mechanism for cryptographically anchoring the agent's reasoning to specific retrieved documents, so downstream verifiers can detect whether the agent's output diverged from its retrieval. Informative for v1.0. |
| Model-weight substitution or unauthorized fine-tune produces a different agent under the same DID. | [[PAD-043](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-043-cryptographic-weight-binding.md)] describes a mechanism for binding the agent's DID to a fingerprint of its model weights at issuance time. Informative for v1.0. |
| Attacker sends trial credentials and reads the refusals to learn which roots, keys and limits a verifier uses. | An answer to a remote, untrusted caller MAY be coarser than the rejection code, which goes to the relying party (Section 9.3.1). The reference guards keep back which check of a signature, a key or a binding failed. They do tell any caller, with the reasons and details of Section 10.7 and the code where those already say as much, that an issuer is not accepted, that the credential's action, target, resource or amount is not the one of this call, what this server's own target name is, that a chain is required, that a chain does not start at a trusted root, that a grant's scope or time does not cover the call, and that a validity window or a size is over the server's limit. The issuer, the action, the target, the resource, the root and the limits are checked before any signature, so a caller that holds no trusted key can learn the target name and test one DID or one limit at a time. A deployment that has to hide its roots or limits answers untrusted callers with one fixed refusal. |

### 12.5 Denial of Service

| Threat | Mitigation |
|---|---|
| Attacker floods the Sidecar with sign requests, exhausting the signing key's rate budget or the Sidecar's compute. | The Sidecar's deterministic policy engine (Section 10.3) SHOULD enforce per-source and per-action rate limits. [[PAD-047](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-047-vdf-rate-limited-agent-actions.md)] describes a verifiable-delay-function pattern for cryptographically rate-limited issuance where wall-clock guarantees matter. |
| Attacker submits credentials with extremely long `proof.proofValue` or pathological JCS-canonical inputs to exhaust the verifier. | Verifiers SHOULD bound the maximum credential size they accept (a dual-proof credential with a 4-entry delegation chain is about 77 KB) and SHOULD enforce a per-source verification-rate limit. The reference verifiers refuse a delegation chain whose JCS form is larger than 1 MiB (UTF-8) before checking any signature. For a fleet chain, only the Rust core and the SDKs built on it do (Section 9.4). The Python and TypeScript fleet checks have no size or depth budget, so a relying party that takes fleet chains from untrusted callers bounds their size itself. |
| Attacker provokes the verifier into expensive DID-resolution storms by submitting credentials referencing many distinct, unresolvable DIDs. | Verifiers SHOULD cache DID resolutions with a bounded LRU and fail-fast for resolution failures rather than retrying inline. |

### 12.6 Elevation of Privilege

| Threat | Mitigation |
|---|---|
| Issuer's private key is compromised; attacker mints credentials with the agent's full authority. | (a) The DID Document MUST be updated to remove or rotate the compromised key, immediately invalidating credentials signed under it for verifiers that re-resolve. (b) Under the Heartbeat Protocol (Section 11), a Session Voucher expires at its `validUntil` (two minutes by default in the reference validator), so renewal stops when heartbeats stop. (c) The canary chain (Section 11.7) refuses a heartbeat whose reveal does not match the last accepted commitment. (d) The credential's `credentialStatus` MAY be set to revoked via the BitstringStatusList mechanism for an immediate signal to caching verifiers. |
| Jailbroken LLM crafts an `intent` outside its allow-listed action vocabulary. | The Sidecar's deterministic policy engine enforces a pre-declared intent allow-list ([PAD-056](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-056-allow-list-bounded-ai-assistant-signing.md)) as a structural predicate that does not consult the LLM. Even a fully-jailbroken LLM cannot cause the Sidecar to sign for an `intent.action` outside the allow-list. |
| Attacker uses a credential issued for one resource to access a related, more-privileged resource (confused deputy). | Resource binding via the REQUIRED `intent.resource` field (Section 5.4.1). Verifiers MUST compare the request's effective resource against `intent.resource` and reject when they do not match. |
| A delegate, or a rule added later, reaches part of a resource the owner meant to keep out of reach. | An allow entry's `except` list (Section 10.7) refuses what it covers whatever any other entry allows, in the caller's block, the `*` block and the block of every DID in the caller's delegation chain. A signer does not sign into one, nor issue a grant that reaches into one. It covers everything under the names it matches. Where an except holds, the resource must be a plain path or an https address with a host name, so another spelling of the same name is refused. |
| An agent, or text it read, tries to do more than its job card allows, or to widen the card. | Only the owner's key signs a card, and the agent never holds it. A card may sit only on the first grant of a chain (Section 9.2.1), so an agent cannot sign itself a card or change the one it holds. The call signs the hash of its arguments, so a guard checks the arguments the agent signed. Limits are counted for the whole family in one locked step, and an ask line needs the owner's own signed approval of that exact call, used once. |
| Compromised intermediate validator in a heartbeat federation issues unauthorized Session Vouchers. | Each Validator signs independently with its own key. Quorum policy (Section 11.6) is M-of-N: a verifier that expects several Validators refuses a voucher signed by fewer than M of them, and one key counts for one Validator. |

**Job cards: limits of the counter.** The counter of a job card (Section 9.2.1) is one store on one computer. Guards on other computers cannot share it, so a card counted there is refused by them unless the card gives them a share of their own (Section 9.2.1), and a family spread over several servers that draw on one limit as they go needs a counting service that this revision does not define. Each device counts its own share, so one signed call shown at two devices takes a slot at each: the card's limit still holds, and the call may run at both. The counter counts calls that reach a guard. It does not see what the agent does that never passes through a guard, such as code the agent writes and runs itself, which runs with the rights of the account it runs as. An owner key kept where the agent can read it lets the agent sign as the owner, approvals included. On Linux with Landlock the reference command line runs the agent inside a fence that cannot reach the key store or the counter. Elsewhere it refuses an owner key that is not locked with a passphrase unless the owner says otherwise, and marks such a card. The suggester that turns a prompt into a card matches words. Its ask-first group is a floor for the suggestion, and the owner's reading of the card before signing it is the real check. A stop file is checked against the card it comes with, and anyone can write a card that names a device's store, so a stop is held to that one card: a stranger's stop of a card of their own stops only that card. A counter that keeps its counts in memory forgets its counts, its stops and the approvals it used when the process ends. Its requests carry a text of that start, so an approval from before a restart is no approval after it, but the owner's stop files have to be applied again when it starts. A card signed with two signatures names the owner's ML-DSA key itself, under its Ed25519 proof. Without a pin (or a key in the owner's DID document), that key adds no protection beyond Ed25519: an attacker who could forge Ed25519 signatures could write a card of their own that names a key of their own, and sign it with both. The two signatures then protect only the approvals and stops of a card already accepted. A verifier that needs protection against a broken Ed25519 MUST pin the owner's ML-DSA key, and SHOULD refuse a card whose owner has no pinned key: a guard does so with `credential.requirePostQuantumJobCards`, which asks nothing of the agent's own calls. That switch acts only on calls under a job card, so full protection also needs the owner's delegates confined to job resources by the guard's rules, or `credential.requirePostQuantum`. The reference command line prints the pin line for the owner to give to guards.

**Job cards: signatures of helpers.** Calls and grants under a card carry both proofs (Section 9.2.1). The ML-DSA key of a helper is known from its grant alone, so it is worth as much as the proofs of the card and of every grant above it: a verifier that pins the owner's ML-DSA key checks an unbroken ML-DSA chain down to the call. An owner who sets `requirePostQuantum` to false gives that up for calls whose signers no grant or pin names a key for. Someone who could forge Ed25519 signatures could then forge such a call, or a grant under the card, for as long as the card and the grants it uses are valid, within what the card allows and the family's shared limits. Heartbeats, job pass requests, live passes, session proofs, count answers and reports of refused calls carry both proofs by default. The proof that an agent's key is held twice is judged on its Ed25519 proofs: asking for more there would let a copied Ed25519 key escape the freeze.

### 12.7 Foundational Cryptographic Choices

The threat model above rests on a small set of primitive choices. Each is summarized here for traceability:

| Component | Algorithm | Rationale |
|---|---|---|
| Default signature | Ed25519 [RFC 8032] | Modern, fast, small signatures, no known weaknesses |
| Dual-proof signature (default) | Ed25519 + ML-DSA-44 [FIPS 204] | Quantum-safe migration path; see Section 13 |
| Cryptosuite | `eddsa-jcs-2022` [VC-DI-EDDSA] | W3C Data Integrity standard with JCS canonicalization |
| Canonicalization | JCS [RFC 8785] | Deterministic, parser-independent, no JSON-LD overhead |
| Key encoding | Multikey [W3C Controlled Identifiers] | Algorithm-agnostic, future-compatible |
| Key encryption | ChaCha20-Poly1305 | AEAD cipher, timing attack resistant |
| Key derivation | Scrypt | Memory-hard, GPU/ASIC resistant |

---

## 13. Crypto-Agility and Quantum-Safe Profile

### 13.1 Motivation

Several regulatory frameworks, including U.S. National Security Memorandum 10, NIST CNSA 2.0, and CNSSP-15, require migration to quantum-resistant cryptography on defined timelines. The "harvest-now, decrypt-later" threat model is recognized: while Vouch Credentials are short-lived (default 5 minutes), retroactive forgery of historical credentials in a post-quantum era could undermine non-repudiation guarantees relied upon for audit, regulatory submissions, and liability determinations.

### 13.2 Dual-Proof Post-Quantum Profile

Implementations SHOULD pair a classical signature with a post-quantum signature on the same Vouch Credential by attaching **two independent Data Integrity proofs** to the credential, rather than minting a bespoke composite cryptosuite. Each proof is a standalone, standards-aligned Data Integrity proof; together they provide post-quantum resilience while remaining verifiable by any verifier that understands either cryptosuite.

The dual-proof profile is defined as follows:

- The agent's DID Document publishes an Ed25519 Multikey and an ML-DSA-44 [FIPS 204] Multikey under separate `verificationMethod` slots.
- The credential's `proof` field is an array containing two Data Integrity proof objects:
  - One proof with `cryptosuite: "eddsa-jcs-2022"` (the default classical cryptosuite of Section 7).
  - One proof with `cryptosuite: "mldsa44-jcs-2024"`, the identifier defined for ML-DSA-44 over JCS canonicalization by the W3C Quantum-Resistant Cryptosuites specification.
- Each proof's signing input is computed with the W3C Data Integrity hashing algorithm: the SHA-256 digest of the RFC 8785 JCS-canonicalized proof configuration, joined with the SHA-256 digest of the RFC 8785 JCS-canonicalized unsecured document, proof configuration digest first.
- Both proofs are computed over the **same** unsecured document, so the document digest is shared between them. The proof configuration digests differ, because each proof configuration names its own cryptosuite and verification method. Both cryptosuites use JCS canonicalization, so a single canonicalization rule reconstructs the signing input for either proof. The shared-document property is documented as [PAD-040](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-040-hybrid-composite-signature-same-canonical-bytes.md).
- The `eddsa-jcs-2022` proof value is a base58btc Multibase value. The `mldsa44-jcs-2024` proof value is a base64url-nopad Multibase value, as specified for that cryptosuite family.
- Verifier policy decides which proofs must validate:
  - **Mode A (classical-only):** validate the `eddsa-jcs-2022` proof. Useful for verifiers that have not yet been upgraded to ML-DSA-44.
  - **Mode B (post-quantum-only):** validate the `mldsa44-jcs-2024` proof. Useful for verifiers operating under strict PQ migration mandates.
  - **Mode C (both required, recommended for regulated audit credentials):** validate both proofs. The credential is accepted only if every proof in the array verifies.

The verifier policy is local to the verifier and is not embedded in the credential itself, which keeps the wire format identical regardless of the verifier's posture. The reference verifiers require the post-quantum proof by default, so a credential carrying only a classical proof is refused unless the relying party opts out (`requirePostQuantum` false). They use Mode C, even with the opt-out, whenever the relying party supplies the issuer's ML-DSA key or the issuer's DID Document lists one under `assertionMethod`. A supplied ML-DSA-44 key applies to the credential itself. A delegation grant needs its post-quantum proof when the post-quantum profile is required or the grant issuer's own ML-DSA-44 key is known. Each proof in the set MUST have exactly the expected `type` and `cryptosuite`.

**Accepted earlier forms.** Verifiers accept two forms carried by credentials issued under earlier revisions, and implementations do not emit either of them: the identifier `mldsa44-jcs-2026` in place of `mldsa44-jcs-2024`, and a signing input consisting of a single SHA-256 digest over the JCS-canonicalized credential with its unsigned proof attached. An ML-DSA-44 proof value MUST use the `u` (base64url without padding) form of Section 5.5; a verifier MUST refuse a base58btc (`z`) proof value on an ML-DSA-44 proof.

**A further post-quantum proof: SLH-DSA.** A proof set MAY also carry one proof with `cryptosuite: "slhdsa128-jcs-2024"`, the identifier the W3C Quantum-Resistant Cryptosuites specification defines for SLH-DSA-SHA2-128s [FIPS 205] over JCS canonicalization. Its signing input is built the same way as for the other proofs, and its proof value is a base64url-nopad Multibase value. The issuer publishes the SLH-DSA key as a third Multikey (`#key-3` in the reference implementations).

A proof set therefore holds exactly one `eddsa-jcs-2022` proof and one or more post-quantum proofs, with at most one proof per post-quantum cryptosuite. The `eddsa-jcs-2022` proof is always present. The reference verifiers check every proof in the set and accept the credential only when all of them verify, so they need the key for each proof the set carries. An SLH-DSA key supplied by the relying party, or listed under `assertionMethod` in the issuer's DID Document, makes the `slhdsa128-jcs-2024` proof required in the same way an ML-DSA-44 key makes the `mldsa44-jcs-2024` proof required.

**Higher levels.** A proof set MAY use `mldsa65-jcs-2024` (ML-DSA-65, SHA-384) in place of `mldsa44-jcs-2024`, as the Quantum-Resistant Cryptosuites draft defines it. A key has one level, read from its Multikey header, and a proof whose suite level differs from its key's level MUST be refused. The draft does not yet define an ML-DSA-87 suite, and the reference verifiers refuse `mldsa87-jcs-2024`.

**Key encoding.** ML-DSA public and secret keys are written as base64url Multibase values (`u`) with the draft's multicodec headers (public `0x1210`, `0x1211`, `0x1212`). A verifier MUST refuse an ML-DSA key written in base58btc (`z`).

**Keys for a `did:key` issuer.** A `did:key` names only the Ed25519 key, so a verifier needs the issuer's ML-DSA key from somewhere it trusts: a pin next to the Ed25519 key, or the grant above it in a delegation chain (Section 9.2.2). With the second, a relying party pins the keys of the root alone. A post-quantum proof for which the verifier has no key MUST be refused.

**Required cryptosuites.** A verifier MAY name the cryptosuites a credential must carry (`credential.requireSuites` in the policy file of the reference implementations, with the values `eddsa-jcs-2022`, `mldsa44-jcs-2024`, `mldsa65-jcs-2024` and `slhdsa128-jcs-2024`). A credential whose proofs do not include every named cryptosuite is refused before any signature is checked, with the reason that the credential's proofs do not include a required cryptosuite. The setting is off by default. It adds to `requirePostQuantum`, which is on by default.

**Why a proof set rather than a composite cryptosuite.** An earlier revision of this specification defined a single composite cryptosuite (`hybrid-eddsa-mldsa44-jcs-2026`) whose `proofValue` was a concatenation of an Ed25519 signature and an ML-DSA-44 signature. The proof-set formulation is preferred because (a) each proof uses a separately-standardized cryptosuite identifier, avoiding the need to register a Vouch Protocol-specific composite identifier; (b) the Data Integrity `proof` field is already specified as an array, so a proof set is a natural use of existing primitives; (c) future expansion to additional cryptosuites (ML-DSA-65, SLH-DSA, hash-based schemes) becomes additive rather than requiring a new composite identifier; and (d) verifiers that understand only one cryptosuite remain interoperable without needing to parse a bespoke composite proofValue. As of release 4.0, verifiers refuse the composite identifier `hybrid-eddsa-mldsa44-jcs-2026` with the reason that a proof uses an unsupported cryptosuite, and implementations emit proof sets only. A credential issued with the composite proof is issued again as a proof set.

### 13.3 Migration Guidance

The conformance level of the dual-proof profile is expected to evolve in step with external post-quantum migration milestones (NIST CNSA 2.0 phased adoption, NSM-10 obligations, CNSSP-15 timelines), rather than fixed Vouch-internal dates:

- **This revision:** `eddsa-jcs-2022` is the conformance cryptosuite every implementation supports. Pairing it with an additional `mldsa44-jcs-2024` Data Integrity proof on the same credential is RECOMMENDED (SHOULD) for every deployment, and the reference implementations do it by default.
- **Basis for the current level:** the external milestones this ladder is indexed to have begun to materialize. United States Executive Order 14412 (June 22, 2026) sets December 31, 2031 as the deadline for post-quantum digital signatures on federal high-impact systems, and its implementing guidance (OMB M-26-15, June 2026) endorses hybrid classical-plus-post-quantum architectures and crypto-agility. The EU coordinated post-quantum roadmap calls for national transition roadmaps and pilots by December 31, 2026. The W3C Verifiable Credentials Working Group published the First Public Working Draft of Quantum-Resistant Cryptosuites v1.0 on June 16, 2026, standardizing ML-DSA-44 Data Integrity cryptosuites compatible with the proof-set approach used here.
- **As classical-only signatures reach end-of-life under those policies:** a dual-proof or pure-PQ profile is expected to be REQUIRED (MUST) for new deployments.

Implementers operating in regulated sectors are advised to align dual-proof adoption with the post-quantum migration schedule applicable to them.

### 13.4 Payload Considerations

ML-DSA-44 produces signatures of approximately 2,420 bytes and public keys of approximately 1,312 bytes. A credential carrying both an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` proof therefore exceeds typical HTTP header size limits. A credential with a proof set is about 4.5 KB before any delegation chain, and a chain adds the grants it carries. With ML-DSA-44 keys named in each grant (Section 9.2.2), a call under one grant is about 11 KB and a call under two grants about 18 KB, so a call under two grants no longer fits a 16 KiB header. The reference guards read the credential from the `Vouch-Credential` header (Section 5.6) and accept a header up to the policy's `credential.maxBytes` (256 KiB by default), so a deployment that carries the dual-proof profile sets the header limit of every HTTP server and proxy on the path (many default to 8 KiB or 16 KiB for one header) high enough for the largest credential it accepts. In nginx that is `large_client_header_buffers`, for example `large_client_header_buffers 4 64k;`. In Apache httpd it is `LimitRequestFieldSize`, for example `LimitRequestFieldSize 65536`. In Node.js it is `--max-http-header-size`, which counts all headers together. A call over MCP carries the credential in the message, so no header limit applies to it. The request-body form of Appendix B.1 is available to a deployment that cannot raise those limits and controls both ends, but the reference guards do not read it. SLH-DSA-SHA2-128s has a 32-byte public key and a 7,856-byte signature, so a proof set that carries it is larger still.

The defensive disclosure portfolio includes additional optimizations for post-quantum payloads:
- [[PAD-033](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-033-zk-pq-signature-compression.md)] ZK PQ Signature Compression (zero-knowledge proof compression of post-quantum signatures).
- [[PAD-034](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-034-composite-threshold-swarm-consensus.md)] Composite Threshold Swarm Consensus (BLS aggregation paired with ML-DSA for multi-agent authorization).
- [[PAD-035](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-035-async-chunked-edge-pq-signatures.md)] Async Chunked Edge PQ Signatures (chunked verification of large hash-based signatures).

These are referenced as informative prior art and are not normative requirements of v1.0.

### 13.5 Algorithm Identifiers

| Algorithm | Multicodec | Cryptosuite Identifier |
|---|---|---|
| Ed25519 | `ed25519-pub` (`0xed01`), registered | `eddsa-jcs-2022` |
| ML-DSA-44 | `mldsa-44-pub` (`0x1210`); private key `mldsa-44-priv` (`0x1317`). Both are listed as draft in the multicodec table. | `mldsa44-jcs-2024` (provisional; to be aligned with the W3C Data Integrity Working Group's selection, expected to converge with the Digital Bazaar `mldsa44-rdfc-2024-cryptosuite` family's forthcoming JCS variant) |
| SLH-DSA-SHA2-128s | Public key `0x1220`; private key `0x131d`, as listed by the W3C Quantum-Resistant Cryptosuites specification. | `slhdsa128-jcs-2024` |

The dual-proof profile of Section 13.2 uses two independent Multikey entries (one Ed25519, one ML-DSA-44) in the issuer's DID Document, each with its own multicodec; no separate composite multicodec is defined. An ML-DSA-44 Multikey is therefore `z` followed by the base58btc encoding of the varint for `0x1210` and the 1,312-byte key. An SLH-DSA-SHA2-128s Multikey is `u` followed by the base64url-nopad encoding of the varint for `0x1220` and the 32-byte key. Final cryptosuite identifiers will be coordinated with the W3C Data Integrity Working Group and the multicodec registry.

### 13.6 Algorithm Quorum Verification (Optional)

During the post-quantum transition period, verifiers MAY require that a credential carry signatures from M-of-N independent cryptosuites (for example, Ed25519 plus ML-DSA-44 plus SLH-DSA-128s), so that compromise of any single algorithm family does not compromise the credential. Each signature attests to the same RFC 8785 JCS-canonicalized payload. The verifier accepts the credential only if at least M of the N signatures verify; the specific M-of-N policy is declared by the verifier, not embedded in the credential itself.

This pattern is described in [[PAD-046](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-046-algorithm-quorum-cryptosuite-diversity.md)] (Algorithm Quorum Verification via M-of-N Cryptosuite Diversity) and is non-normative for v1.0. Implementations that require defense-in-depth against future algorithmic breaks SHOULD consider it. The dual-proof post-quantum profile of Section 13.2 is the simplest 2-of-2 case (Ed25519 + ML-DSA-44 both required, expressed as two Data Integrity proofs on the same credential); algorithm quorum generalizes to arbitrary M-of-N configurations and to threshold tolerance for partial breaks.

### 13.7 Adjacent Work in the CCG

Two closely related developments from the W3C-CCG ecosystem are tracked here as forward-pointers and complement (rather than substitute for) the profile in this Section:

- **Bloom-filter publishing of cryptographic digests for key-compromise reporting.** A compact, append-only signal that a previously-issued verification key is now considered compromised, designed so verifiers can fail-closed against an entire compromised key without round-tripping to a status-list registry per credential. Vouch verifiers MAY consume such a signal (when standardized) as a pre-check before validating a Data Integrity proof; this is complementary to the credential-level `BitstringStatusList` path in Section 11.2.
- **Post-quantum protection over pre-quantum signatures.** Schemes that bind a classical Ed25519 (or ECDSA) signature to a post-quantum commitment, so that a classical-only credential issued today can still be evidenced as PQ-safe at verification time once the commitment registry is available. Vouch is interested in this pattern as an alternative compatibility path for issuers that cannot yet emit a full dual-proof credential; tracking the W3C-CCG/Digital Bazaar work in this area is a stated goal.

These items are informative for v1.0 and will be re-examined when their specifications mature.

---

## 14. Privacy Considerations

This section is structured as a LINDDUN-shaped threat model, the privacy counterpart to STRIDE for Section 12. The categories below are: **L**inkability, **I**dentifiability, **N**on-repudiation (the privacy reading), **D**etectability, **D**isclosure of Information, **U**nawareness, and **N**on-compliance.

**Privacy assets in scope:** the human or organizational principal behind an agent's DID; the relationship between distinct credentials issued by the same agent; the contents of `intent` payloads; the membership of delegation chains; the behavioral attestation payloads in heartbeats. **Data subjects:** human end-users whose data the agent acts upon; principals whose authority the agent invokes; operators whose infrastructure issues credentials.

### 14.1 Linkability

A persistent agent DID lets a single verifier (or two colluding verifiers) link multiple credentials as having come from the same agent. This is inherent to public-key cryptography: the same public key validating two signatures *means* the same private key produced both.

Mitigations available to implementers:

- Privacy-sensitive deployments MAY rotate agent DIDs on a schedule with no cross-DID linkage, accepting the audit-chain discontinuity as the trade-off.
- `did:key` (rather than `did:web`) avoids tying the agent identifier to a domain that may also host other services.
- A future revision MAY incorporate blind-witness commitments in heartbeat chains so an external auditor can attest "the agent kept renewing trust" without learning what the agent did. This is an open research direction informed by the Cryptographic Event Log work cited in Section 11.1.

### 14.2 Identifiability

The agent DID resolves to a DID Document which, for `did:web`, is published at a domain that may identify a real organization. The delegation chain (Section 9) further reveals the human or organizational principal who delegated authority. A passive observer of the public credential bytes can identify the parties involved at each link of the chain.

Implementations MAY support selective disclosure of delegation chains, omitting intermediate links if the verifier only needs to verify the root and leaf. Issuers SHOULD avoid populating `intent.target` and `intent.resource` with values that themselves identify a third party (e.g. a specific patient identifier) when a less-identifying value (a record-class identifier) suffices.

### 14.3 Non-repudiation (privacy reading)

Vouch Credentials are non-repudiable by design (Section 12.3 covers the security reading). The privacy reading is that this design choice removes plausible deniability from the human principal whose key signed the credential. In contexts where the principal would prefer the ability to deny having authorized an action (e.g. whistleblower-adjacent scenarios), the cryptographic non-repudiation cuts against them.

Vouch is intentionally non-repudiable; this is a feature for the regulated-workload audience the specification primarily targets. Principals who need deniability SHOULD use a different identity layer (such as unlinkable group signatures) for the actions in question. Vouch is not the right tool for that case.

### 14.4 Detectability

A passive observer who sees the HTTP request body containing a Vouch Credential can detect that an agent action took place at that time, even without being able to read the `intent` payload (under a hypothetical confidentiality layer). The size and shape of the credential, the destination host, and the timing leak information.

Where action concealment matters, implementers can:

- Pad credentials to a fixed size class so the wire-shape does not reveal which `action` was invoked.
- Route traffic through a mixed-traffic network layer (Tor, Oxen, mixnets) when concealment matters more than performance.
- Emit decoy heartbeats during legitimately idle periods so an observer cannot distinguish silence-from-inactivity from silence-from-incapacitation.

### 14.5 Disclosure of Information

Vouch Credentials in the v1.0 profile are non-confidential: the `intent` payload is readable by any party that can read the credential. For sensitive intent payloads (PHI, financial routing instructions, proprietary corporate data), this is a privacy concern.

Always transmit credentials over a confidentiality-providing transport: TLS 1.3 with strong cipher suites at minimum. Minimize the information in `intent.target` and `intent.resource`; opaque record handles are preferred over human-readable identifiers when the verifier only needs to confirm scope. A future OPTIONAL confidentiality profile for `intent` using post-quantum key encapsulation is anticipated, but the mechanism is intentionally not specified in this revision.

### 14.6 Unawareness

Human principals whose authority an agent exercises may not be aware, at the moment of any specific action, that a Vouch Credential is being issued in their name. This is unlike a click-through consent flow where the human is in the loop on each action.

Deployments SHOULD provide principals with an audit interface (a "what has been signed on my behalf" view) and SHOULD log heartbeat-renewal events to that interface. For high-impact actions (irreversible transactions, deletions, regulated disclosures), implementations SHOULD require an explicit human-in-the-loop confirmation distinct from the agent's automated allow-list. Behavioral digests in heartbeat requests SHOULD be aggregated (rather than individual action logs) when used for outbound reporting that the principal cannot opt out of.

### 14.7 Non-compliance

Issuing Vouch Credentials creates personal data and audit-log data subject to GDPR, HIPAA, the EU AI Act, and analogous regimes. Verifiers and Sidecars that retain credentials must comply with retention, access, and erasure requirements in the relevant jurisdiction.

Implementer obligations under these regimes:

- Verifiers SHOULD NOT store Vouch Credentials beyond the retention period needed for audit purposes, and SHOULD support a credential-erasure path keyed by `credential.id` for in-jurisdiction subject-access requests.
- Issuers SHOULD document, per regulated workload, which legal basis under GDPR Article 6 (or the equivalent in the applicable regime) the credential issuance relies on, and SHOULD make that documentation discoverable through the principal's audit interface (Section 14.6).
- The companion `docs/compliance/*` collection maps Vouch primitives to the major regimes; implementers in regulated sectors should consult it.

---

## 15. State Verifiability (Informative)

> **Editor's note (informative).** Sections 15 and onward provide architectural context and implementer guidance. A subsequent revision is expected to factor this material into a separate companion document, leaving the present Report focused on the normative credential format, conformance, and the Heartbeat Protocol. The reader who wants only the conformance surface may stop at the end of Section 14; the reader who wants the operating model continues here.


This section is informative and describes the architectural layer that Vouch Protocol occupies relative to adjacent specifications.

Agent identity in 2026 is addressed by multiple specifications, including but not limited to:

- **Identity layer**: Decentralized Identifiers, Verifiable Credentials.
- **Authorization layer**: ZCAP-LD, OAuth 2.1 with mTLS.
- **State verifiability layer**: Vouch Protocol.

The State Verifiability layer answers operational questions that arise *after* an agent has been identified and authorized:

1. **Continuous attestation**: Is the agent still running, and still allowed to act? A heartbeat answers that. It does not show the agent is behaving: guards decide that, one call at a time.
2. **Cryptographic continuity**: Is the session's heartbeat sequence and canary chain unbroken since its last verification?
3. **Behavioral provenance**: Can we cryptographically reconstruct what the agent did, in what order, with what resources?
4. **Quantum-safe non-repudiation**: Will the cryptographic proofs we accept today still bind the agent in 2030 and beyond?
5. **Federated trust evaluation**: Can multiple independent observers (policy, behavior, budget) agree on continued trust without a central authority?

Vouch Protocol provides primitives, Heartbeat, Trust Entropy, Validator Quorum, Canary Commitments, dual-proof post-quantum signatures, that compose with identity and authorization specifications. The protocol does not replace those specifications; it adds a continuous-state dimension beneath them.

Cross-implementation byte-identical canonicalization, achieved through RFC 8785 JSON Canonicalization, is what makes multi-party trust state in a heterogeneous Vouch deployment deterministically computable. Three independent implementations (Python, TypeScript, Go) of the same canonical form produce byte-identical credentials given the same input; this property is documented as [[PAD-039](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-039-jcs-deterministic-multi-party-trust-state.md)] (JCS Deterministic Multi-Party Trust State). The metadata-schema conventions used by Vouch issuers across runtime variants, ensuring that `agent_runtime`, `model_provider`, and `agent_version` are populated consistently for downstream auditability, are documented as [[PAD-042](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-042-standardized-metadata-schema-agent-ledger.md)] (Standardized Metadata Schema for AI Agent Ledger Signatures).

For high-frequency agent-to-agent negotiation where on-chain or per-action credential issuance is too expensive, [[PAD-044](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-044-ephemeral-zk-state-channels.md)] (Ephemeral ZK-State Channels for Agentic Layer 2 Scalability) describes a layer-2-style channel pattern in which agents open a ZK-anchored state channel, exchange credentials off-channel, and settle a single proof on the trust ledger. This is informative in this revision and may be normatively integrated in a future revision.

A future revision of this specification is expected to make portions of the State Verifiability layer normative, including required behavioral attestation fields and validator quorum thresholds for regulated deployments, as implementer experience accumulates and regulatory expectations mature.

### 15.1 Profiles and Companion Capabilities (Informative)

The reference implementation carries the protocol into areas that build on the sections above. Each uses the same credential format, the same proofs and the same verifier, and none changes Sections 5 to 8.

- **Robotics profile.** A set of credential types and checks for physical agents, in the Python package `vouch.profiles.robotics` and in the Rust core, with the shared vectors under `test-vectors/robotics/`. It covers hardware-rooted robot identity, model and configuration provenance, a physical capability scope that a delegated scope may only narrow (Section 9.3), a robot-to-robot trust handshake, a black box and kill switch, a scannable robot passport, a living trust heartbeat, credential revocation, an accountable safety record, perception provenance, an offline delegation lease, a physical quorum, lifecycle and decommissioning, regulatory conformance reports, post-quantum signing, identity continuity across embodiments, custody handoff, infrastructure access, fused-sensor provenance, wear and degradation, and bystander consent. The profile is described in `docs/robotics.md`. Its checks run on the Rust core in every language. A log or history longer than one call should hold is checked in segments, with a small state carried from one segment to the next and the same answer as a check of the whole.
- **Disconnected operation.** Bounded-staleness revocation lets a verifier that cannot reach a status list decide whether its last snapshot is fresh enough for the consequence tier of an action, and fail closed when it is not. The MCP signer exposes it as `evaluate_freshness` and `verify_disconnected_edge` (Section 10.4.1).
- **Authority freshness.** The AuthorityState credential, the epoch rule and the live co-sign of Section 11.11.
- **Session lineage and replicas.** One heartbeat session per agent DID, equivocation proofs, and a DID per running copy through a replica grant (Sections 9.2.1 and 11.10).
- **did:webvh.** An optional issuer DID method with a verifiable log of its own changes (Section 6.1.3).
- **Policy and guards.** One policy file read by signers, guards and validators (Section 10.7).
- **SPIFFE bridge.** An agent can tie its DID to the SPIFFE ID of the workload it runs as with a `VouchSpiffeBinding` credential: its issuer and its subject `id` are the agent's DID, its subject carries the `spiffeId` and the `trustDomain`, it has an `eddsa-jcs-2022` proof made with the agent's own key, and it lasts at most 30 days (one day by default). An implementation that makes it from an SVID it was given together with the trust bundle, or that it read from the SPIFFE Workload API, first checks that SVID against the bundle; from a certificate alone, it checks the dates and the SPIFFE ID in it. The binding is the agent's own statement of where it runs and grants nothing by itself: the call still has to be signed by that agent and come from that workload. A guard given the bindings it accepts and the SPIFFE ID of the mutual TLS peer allows a call only when a valid binding, signed by the credential's verified issuer, names exactly that peer. For an issuer that is not a `did:key`, the binding is checked with the key the credential was verified with, unless the operator configured another source of keys. Otherwise the guard answers `untrusted issuer` with one fixed detail, and the credential stays unused. A guard that has no bindings refuses a call that comes with a peer's SPIFFE ID, so a server that reads the peer and compares it with nothing does not pass unnoticed. The Python and Go implementations make the same binding byte for byte (`test-vectors/spiffe/`), and the bridge is described in `docs/spiffe-bridge.md`.

---

## 16. Implementer Interest and Charter Sponsors

### 16.1 Reference Implementations

This specification is accompanied by open-source reference implementations of the protocol primitives. Each one runs the protocol's rules (the verifier's decision, issuance, delegation and grant chains, trusted roots, authority state, heartbeat lineage, JCS) on the same Rust core, `core/vouch-core`, and keeps for itself the host's jobs: fetching, keys, the replay store and its own API.

- **Python**: `vouch-protocol` package on PyPI. Source at
  `https://github.com/vouch-protocol/vouch/tree/main/vouch/`. Includes
  the reference Signer, Verifier, BitstringStatusList, delegation chain
  validator, the guards, the MCP signer, the heartbeat validator service
  and the State Verifiability runtime (Section 15).
- **TypeScript**: `@vouch-protocol-official/sdk` on npm. Source at
  `https://github.com/vouch-protocol/vouch/tree/main/packages/sdk-ts/`.
  Includes the TypeScript Signer, Verifier, guard, BitstringStatusList, and
  the dual-proof post-quantum profile. The Rust core comes with it as
  `@vouch-protocol-official/core-wasm`.
- **Go**: `github.com/vouch-protocol/vouch/go-sidecar` on Go modules.
  Source at `https://github.com/vouch-protocol/vouch/tree/main/go-sidecar/`.
  Provides the Go signer and verifier and the Identity Sidecar binary
  (Section 10.6) with key file, keyring or cloud KMS key storage and the
  dual-proof post-quantum profile.

Wrappers for C, C++, .NET, the JVM and Swift call the same core. All the implementations interoperate at the credential wire
format level. Test vectors at `test-vectors/` cover JCS canonicalization,
the `eddsa-jcs-2022` cryptosuite, the dual-proof Ed25519 + ML-DSA-44
post-quantum profile (Section 13), BitstringStatusList, delegation chains,
the verifier's decision, did:webvh and the heartbeat and authority-state
rules (Appendix C).

These implementations are reference implementations only and do not
imply endorsement of any specific deployment by their maintainers.

### 16.2 Developer Onboarding Tooling (Informative)

To lower the friction of evaluating and adopting this specification, four open-source developer-tooling packages accompany the protocol. Each package targets an AI tool ecosystem that developers already pay for and use daily, so the protocol's documentation, integration patterns, and audit guidance are available directly inside the developer's existing workflow without operating new infrastructure. The architectural pattern of distributing protocol-specific developer capabilities as packages consumed by the developer's own AI tool subscription, rather than as hosted services the protocol vendor operates, is documented in [[PAD-057](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-057-byo-llm-distribution-via-ai-tool-packaging.md)].

| Surface | Where it runs | Source |
|---|---|---|
| **Claude Skill** | Anthropic Claude Code (CLI) | `https://github.com/vouch-protocol/vouch/tree/main/claude-skill` |
| **OpenAI Custom GPT** | ChatGPT (Plus / Team / Enterprise) | `https://github.com/vouch-protocol/vouch/tree/main/openai-gpt` |
| **Gemini Gem** | Google Gemini (Free / Advanced / Workspace) | `https://github.com/vouch-protocol/vouch/tree/main/gemini-gem` |
| **Hosted Web Assistant** | vouch-protocol.com (the protocol's website) | `https://github.com/vouch-protocol/vouch/tree/main/website-agent` |

All four surfaces share a single canonical knowledge base (the reference documents under `claude-skill/skills/vouch-protocol/reference/`, covering credential format, delegation, the sidecar, revocation, the post-quantum profile, state verifiability, integrations, and troubleshooting), so the guidance is consistent regardless of which surface a developer chooses.

Capabilities exposed across these surfaces include: answering integration questions grounded in the protocol's documentation; generating starter code in Python, TypeScript, or Go; auditing a developer's repository for places where Vouch credentials would be appropriate; explaining verification failures by mapping verifier reason codes to remediation steps; and (for the Hosted Web Assistant) signing real Vouch credentials as a live demonstration of the protocol.

For organizations evaluating the protocol for production deployment, these tooling surfaces materially reduce the proof-of-concept timeline. A developer can install the Claude Skill or build the Custom GPT in approximately ten minutes and receive protocol-grounded integration guidance specific to the organization's stack, without any data leaving the developer's existing AI subscription. This is intended to make implementer onboarding tractable for organizations that lack dedicated standards-implementation resources.

### 16.3 Implementer Interest, Sponsors, and Reviewers

Organizations indicating implementer interest, sponsorship of the work item, or formal review will be listed here as the work item progresses through CCG incubation. Organizations interested in being listed are invited to contact the editor at the address above.

---

## 17. Conformance Levels

A conforming Vouch Protocol implementation MUST satisfy one of three levels. Higher levels are strict supersets of lower levels: an L3 implementation satisfies all L2 and L1 requirements; an L2 satisfies all L1 requirements. Specifications referencing Vouch Protocol MAY require a specific minimum level; deployments SHOULD publish the level they target.

### 17.1 Level 1 (L1): Credential

The credential layer alone. Suitable for ad hoc agent-action attestation where the agent does not need continuous attestation and the deployment does not enforce structural capability bounds.

An L1-conforming implementation MUST:

- Issue and verify Vouch Credentials per Section 5 (Credential Format).
- Use the `eddsa-jcs-2022` cryptosuite (Ed25519 over RFC 8785 JCS-canonicalized payloads) per Section 7.
- Resolve issuer DIDs per Section 8.3, supporting at minimum `did:web` and `did:key`.
- Never report a credential valid without verifying its proof (Section 8.1).
- Enforce credential expiry against `validFrom` / `validUntil` per Sections 5.3 and 8.2.
- Keep a replay store per Section 12.2, so a credential presented twice is accepted once, and report the refusal to the relying party with the code `nonce_replay` (Section 9.3.1).

An L1 verifier that accepts a delegation chain MUST enforce the non-expansion rule (Section 9.3, step 6). Non-expansion is a core validity property of any presented chain, so any verifier that accepts a chain enforces it, even at L1.

L1 implementations MAY omit: delegation chains, the Identity Sidecar pattern, status-list revocation, and the State Verifiability layer.

### 17.2 Level 2 (L2): Sidecar + Delegation + Revocation

The structural-security profile. Suitable for production deployments where the agent runtime includes an LLM and the deployment requires per-action capability bounds and revocation.

An L2-conforming implementation MUST satisfy all L1 requirements, plus:

- Deploy the Identity Sidecar pattern per Section 10: the signing key is held by a separate process; the LLM proposes intents over a local IPC channel; the Sidecar enforces a deployment-configured intent allow-list before signing.
- Support delegation chains per Section 9, including the non-expansion rule (no link broader than its parent on any of action, target, resource, time, rate and policy; restate or attenuate), the burst-safe rate rule, trusted roots for every chain, and the binding rule that ties every grant to its exact parent (Section 9.2.1). There is no fixed depth limit; a verifier MAY apply cost budgets of its own (Section 9.4).
- Report the refusal of a delegation chain to the relying party: with the code, for a condition listed in Section 9.3.1, and with its reason, for any other. A guard is a verifier too: the server it protects receives the code on the guard's own decision. A verifier SHOULD also report the dimension of a `scope_exceeds_parent` and the limit of a `verifier_budget_exceeded` (Section 9.3.1).
- Support BitstringStatusList revocation per Section 11.2, including status-list polling on a configurable interval.
- Refuse, with a stated reason, any signing request the policy rules do not allow. The reasons are the rule reasons of Section 10.7 (`unknown did`, `no matching rule`, `resource outside scope`, `invalid resource`, `malformed rules`). A guard that refuses a call uses the guard reasons of Section 10.7, and over HTTP answers with the statuses of Section 5.6 (401, 403, 413 and 503).

L2 implementations MAY omit: the dual-proof post-quantum profile, the Heartbeat Protocol, the validator quorum.

### 17.3 Level 3 (L3): State Verifiable + Post-Quantum

The full protocol. Suitable for long-running agents in regulated or adversarial environments, and for deployments preparing for the post-quantum migration.

An L3-conforming implementation MUST satisfy all L2 requirements, plus:

- Support the dual-proof post-quantum profile per Section 13: every Vouch Credential SHOULD carry two independent Data Integrity proofs over the same unsecured document, one `eddsa-jcs-2022` and one `mldsa44-jcs-2024`. Verifiers MUST support Mode C, in which both proofs must verify (Section 13.2). Modes A (classical-only) and B (post-quantum-only) are OPTIONAL.
- Deploy the Heartbeat Protocol per Section 11.1: long-running agents renew their Session Voucher on a configurable interval (default 60 seconds).
- Enforce trust entropy decay per Section 11.5 against a deployment-configured threshold for each action class.
- Generate per-interval behavioural attestation digests and canary commit/reveal chains per Sections 11.3 and 11.7.
- Support M-of-N validator quorum per Section 11.6, where validators MAY specialize by role (policy, behaviour, budget).

L3 is the recommended target for any deployment processing high-stakes actions (financial transfers, regulated submissions, clinical record access, deploying production code).

### 17.4 Conformance Claim

A deployment claiming conformance at any level SHOULD publish a machine-readable declaration at a stable URL:

```json
{
  "@context": ["https://vouch-protocol.com/contexts/conformance/v1"],
  "type": "VouchConformanceDeclaration",
  "deployment": "did:web:example.com",
  "level": "L2",
  "implementations": ["vouch-protocol==4.0.0", "vouch-sidecar"],
  "validated": "2026-12-04T00:00:00Z",
  "testVectorsPassing": [
    "jcs",
    "eddsa-jcs-2022",
    "bitstring-status-list",
    "delegation-chain",
    "proof-set",
    "http-resource"
  ]
}
```

The deployment SHOULD re-validate against the cross-language test vector suite on each Vouch Protocol minor release.

---

## 18. Root of Trust for Machine Identity

The Vouch Credential format (Section 5) is self-issued: the agent is both the `issuer` and the `credentialSubject`, so a signature proves control of a key and, through the DID method (Section 6), binds that key to a domain or to the key itself. This section defines an OPTIONAL authority layer that lets a verifier anchor an agent's identity to a single trust root without an external certificate authority and without a central per-agent lookup. A verifier that has pinned one root DID can then verify any agent offline by walking a short credential chain.

The model is federated. A root recognizes issuers, and each recognized issuer attests the identity of its own agents or robots. The root does not enumerate agents, and verification requires no network call beyond resolving the DIDs in the chain, which for `did:key` is performed in process.

### 18.1 Trust-Layer Credential Types

Three credential types compose the authority layer. Each is a Verifiable Credential secured with an `eddsa-jcs-2022` Data Integrity proof (Section 7). A trust-layer credential MUST carry exactly one of the three type values defined below in addition to `VerifiableCredential`. A credential that carries two or more of these types MUST be rejected, so that one signed object cannot be presented in a different position in the chain.

#### 18.1.1 Root of Trust Credential

A `VouchRootOfTrust` credential is self-issued by the root.

- `issuer` MUST equal `credentialSubject.id`, and both MUST be the root DID.
- `credentialSubject.rootOfTrust.name` is a human-readable name for the root.
- `credentialSubject.rootOfTrust.scope` is an array naming what the root anchors, for example `"ai-agent"` or `"robot"`.

The Root of Trust credential is descriptive. A verifier anchors trust by pinning the root DID out of band (Section 18.3); the credential lets the root describe itself and lets a verifier confirm the root is self-issued.

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
  "type": ["VerifiableCredential", "VouchRootOfTrust"],
  "issuer": "did:web:root.example",
  "validFrom": "2026-01-01T00:00:00Z",
  "validUntil": "2126-01-01T00:00:00Z",
  "credentialSubject": {
    "id": "did:web:root.example",
    "vouchVersion": "1.0",
    "rootOfTrust": { "name": "Example Machine Identity Root", "scope": ["ai-agent", "robot"] }
  }
}
```

#### 18.1.2 Recognized Issuer Credential

A `RecognizedIssuerCredential` is issued by the root to authorize an issuer.

- `issuer` MUST be the root DID.
- `credentialSubject.id` MUST be the DID of the recognized issuer.
- `credentialSubject.recognizedActions` MUST be an array of action identifiers the issuer is permitted to perform. This specification defines `issueAgentIdentity` and `issueRobotIdentity`.
- `credentialSubject.recognizedIn` SHOULD reference the root DID, chaining the recognition to its anchor.

A holder presents this credential alongside the identity it supports, so the verifier does not contact the root at verification time.

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
  "type": ["VerifiableCredential", "RecognizedIssuerCredential"],
  "issuer": "did:web:root.example",
  "validFrom": "2026-01-01T00:00:00Z",
  "validUntil": "2027-01-01T00:00:00Z",
  "credentialSubject": {
    "id": "did:web:issuer.example",
    "recognizedActions": ["issueAgentIdentity"],
    "recognizedIn": "did:web:root.example"
  }
}
```

#### 18.1.3 Agent Identity Credential

An `AgentIdentityCredential` is issued by a recognized issuer to bind an agent's key to real attributes. Here the `issuer` and the `credentialSubject` differ.

- `issuer` MUST be the DID of a recognized issuer.
- `credentialSubject.id` MUST be the DID of the agent or robot the credential describes, and MUST NOT equal `issuer`.
- `credentialSubject.identity` is an object of attributes bound to the subject, for example `owner`, `model`, `capabilityClass`, and `createdAt`. For a robot, it MAY reference a hardware-rooted key.

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
  "type": ["VerifiableCredential", "AgentIdentityCredential"],
  "issuer": "did:web:issuer.example",
  "validFrom": "2026-01-01T00:00:00Z",
  "validUntil": "2027-01-01T00:00:00Z",
  "credentialSubject": {
    "id": "did:web:agent.example",
    "identity": { "owner": "Example Corp", "model": "example-model", "capabilityClass": "shopping" }
  }
}
```

### 18.2 Verification Algorithm

A verifier is given an Agent Identity Credential, its Recognized Issuer Credential, and a pinned trusted root DID. It MAY also be given the agent's action credential (Section 5) and the Root of Trust credential. The verifier MUST perform the following checks and MUST reject the identity if any check fails:

1. Verify the Recognized Issuer Credential's Data Integrity proof (Section 8), resolving the public key from its `issuer` DID. The proof's `proofPurpose` MUST be `assertionMethod` and the `verificationMethod` MUST belong to the `issuer`.
2. The Recognized Issuer Credential's `issuer` MUST equal the pinned trusted root DID.
3. The required action, `issueAgentIdentity` by default, MUST appear in `credentialSubject.recognizedActions`, which MUST be an array.
4. Verify the Agent Identity Credential's proof, resolving the public key from its `issuer` DID, with the same proof-purpose and verification-method checks.
5. The Agent Identity Credential's `issuer` MUST equal the `credentialSubject.id` of the Recognized Issuer Credential.
6. If a Root of Trust credential is supplied, it MUST verify, MUST be self-issued, and its subject MUST equal the pinned trusted root DID.
7. If an action credential is supplied, it MUST verify (Section 8) and its issuer MUST equal the Agent Identity Credential's `credentialSubject.id`.
8. If that action credential carries a delegation chain, the chain MUST start at the pinned trusted root DID. A public key the verifier holds in advance for some DID (a pinned key) only tells it which key checks that DID's signatures: it MUST NOT make that DID a starting point for the chain. An action credential with no delegation chain needs none. A chain that does not start at the trusted root is refused with `action_chain_untrusted_root`. This is separate from a guard policy's `trust.keys`, where a key the guard keeps does make that DID a trusted caller.

Each credential MUST be within its validity window (Section 5) at verification time. Because the Recognized Issuer Credential is re-checked on every verification, an Agent Identity Credential is honored only while the recognition that authorized its issuer remains valid.

A verifier MUST return a structured reason on failure so that callers can distinguish, for example, an issuer that is not recognized by the pinned root from an identity that was not issued by the recognized issuer.

### 18.3 Trust Anchor and Offline Operation

The pinned root DID is the single trust decision a verifier makes in advance. It MAY be obtained by direct configuration, by resolving a well-known `did:web` root, or from a trust list. All subsequent checks follow cryptographically from that anchor.

When every DID in the chain is a `did:key`, verification is fully offline, because each key is derived from its identifier (Section 6.1.2). A `did:web` DID in the chain requires HTTPS resolution and inherits the trust of that domain. A verifier MAY instead hold that DID's public key in advance (a pinned key), which keeps verification offline; the pinned key only finds the key and adds no trust.

### 18.4 Revocation

A Recognized Issuer Credential or an Agent Identity Credential MAY carry a `credentialStatus` entry referencing a BitstringStatusList (Section 11). A verifier that enforces revocation MUST reject a credential whose status is revoked. A root revokes an issuer by revoking that issuer's Recognized Issuer Credential, which withdraws the authority behind every identity that issuer attested.

### 18.5 Conformance

Support for the Root of Trust for Machine Identity is OPTIONAL. An implementation that claims support MUST implement the verification algorithm in Section 18.2 and MUST pass the interoperability vector published at `test-vectors/root-of-trust/vector.json` (Appendix C).

---

## 19. Acknowledgements

The editor thanks the following individuals and organizations for review, feedback, and adjacent contributions to the agent identity ecosystem:

- Manu Sporny (Digital Bazaar), co-sponsor of this work item in the W3C Credentials Community Group, for review of the v1.6 draft and for foundational work on Verifiable Credentials, Data Integrity, and the `eddsa-jcs-2022` cryptosuite.
- Alan Karp, for review of the delegation design: the non-expansion rule, the verifier cost budgets, and the policies for narrowing, ending and revoking a chain (Section 9).
- Amir Hameed Mir, for asking why the protocol is scoped to AI agents, which led to the scope note in Section 1.3.
- The W3C Verifiable Credentials Working Group, for the body of standards on which this work composes.
- The W3C Credentials Community Group for hosting and reviewing this incubation effort.
- The IETF JOSE working group for ongoing work on PQ/T composite signatures.
- The C2PA technical committee for content provenance complementarity.
- *[Additional individuals to be listed as the document matures]*

---

## Appendix A: Relationship to Existing Standards

This appendix describes how Vouch Protocol relates to existing standards. The framing is additive, Vouch Protocol is designed to compose with these specifications, not to replace them.

| Standard | Relationship |
|---|---|
| **W3C Verifiable Credentials Data Model 2.0** | Vouch Credentials are W3C VCs. Full compliance with [VC-DATA-MODEL-2.0]. |
| **W3C Data Integrity** | Vouch uses Data Integrity proofs ([VC-DATA-INTEGRITY]) with the `eddsa-jcs-2022` cryptosuite. No JOSE/JWS dependency. |
| **W3C Decentralized Identifiers** | Vouch uses DIDs as the identity format. Full DID Core compliance. `did:web` and `did:key` as primary methods. |
| **W3C Controlled Identifiers (Multikey)** | Vouch uses Multikey for verification methods. Algorithm-agnostic, supports Ed25519 and ML-DSA-44. |
| **ZCAP-LD (Authorization Capabilities for Linked Data)** | Vouch delegation chains share semantic intent with ZCAP-LD. Vouch uses JCS canonicalization rather than JSON-LD canonicalization, and requires explicit `resource` binding per link. |
| **IETF JWS / JOSE (RFC 7515)** | Vouch uses W3C Data Integrity proofs (`eddsa-jcs-2022`) rather than JWS Compact Serialization. Both are valid VC signature envelopes; Vouch chose Data Integrity for JSON-native canonicalization and cryptosuite agility. |
| **IETF JCS (RFC 8785)** | Vouch uses JCS canonicalization as required by `eddsa-jcs-2022`. |
| **draft-ietf-jose-pq-composite-sigs** | The PQ/T composite pattern in the IETF JOSE working group treats hybrid Ed25519 + ML-DSA-44 as a single composite signature; the Vouch dual-proof profile of Section 13 represents the same security guarantee as two independent W3C Data Integrity proofs over the same JCS-canonicalized bytes. The two designs are interchangeable in security level; Vouch chose dual proofs for alignment with the W3C Data Integrity `proof`-as-array semantics. |
| **W3C BitstringStatusList** | Used for revocation via `credentialStatus`. |
| **C2PA** | Vouch provides identity for C2PA Content Credentials. Companion specification. |
| **SPIFFE/SPIRE** | Vouch extends workload identity concepts to AI agents with behavioral attestation. |
| **OAuth 2.1** | Vouch is complementary at the API layer. OAuth handles authorization grants for human-driven sessions; Vouch handles agent identity, intent attestation, and continuous state verifiability. |

### A.1 Out-of-Scope Companion Disclosures

A companion series of disclosures, [[PAD-048](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-048-write-only-async-context-ledger.md)] through [[PAD-055](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-055-cross-session-policy-re-anchoring.md)], addresses operational governance of LLM coding assistants in developer workflows: in-session policy declaration via inline rule tags, write-only filesystem ledgers, deterministic egress interception at `git push` time, ephemeral rule semantics, hierarchical policy inheritance, and cross-session re-anchoring. These mechanisms are out of scope for this report (which addresses agent identity and accountability at runtime, not developer-time tooling), but are referenced for completeness. The full series and a reference implementation are available at `https://github.com/vouch-protocol/vouch/tree/main/docs/disclosures/`.

Where the coding-assistant series produces structured policy decisions that warrant cryptographic anchoring as long-term audit evidence (regulatory record-retention periods of 7+ years are common in regulated sectors), the **Vouch-Amnesia Attestation Bridge** described in [[PAD-059](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-059-vouch-amnesia-attestation-bridge.md)] composes the coding-assistant series with the Vouch Credential format defined by this specification. The bridge signs the *decision output* of the deterministic policy evaluator (block / attest / allow) rather than the source events, binding it to a content-addressed hash of the active policy snapshot at decision time. When issued under the dual-proof post-quantum profile of Section 13, the resulting audit credentials remain verifiable against post-quantum adversaries without re-signing or re-issuance, making the Vouch Credential format a candidate substrate for multi-year audit log retention in regulated environments. The bridge itself is informative companion material; it does not impose any normative requirement on this specification, and conforming Vouch implementations are not required to support it.

The companion disclosure [[PAD-060](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-060-single-use-audited-override-of-egress-block.md)] (Single-Use Audited Override of a Deterministic Egress Block) addresses the operational pattern of one-time, time-bounded overrides of policy blocks and is bundled with the coding-assistant series for the same reason: it is operational tooling that composes with the Vouch Credential format but does not extend the protocol surface.

---

## Appendix B: IANA Considerations

### B.1 Media Type Registration

This specification registers the media type `application/vc+vouch` for transport of Vouch Credentials in HTTP request bodies. The identifier follows the `application/vc+<variant>` family pattern emerging across W3C Verifiable Credential subtypes (e.g. `application/vc+ld+json` for JSON-LD-canonicalized credentials, `application/vc+jwt` for JWT-encoded credentials), which a verifier can branch on with a single `Accept` / `Content-Type` parse.

The prior identifier `application/vouch+credential+json`, used by Vouch reference implementations through v1.6.x, is retained as a transitional alias for backward compatibility; new implementations SHOULD emit `application/vc+vouch` on the wire and accept either form during the transition window. The reference guards read the credential from the `Vouch-Credential` header (Appendix B.2 and Section 5.6) and do not read a credential sent as a body with either media type.

### B.2 HTTP Header Field Registration

This specification registers the HTTP header field `Vouch-Credential` for header-based transport of Vouch Credentials. The field value is the credential's JSON text.

### B.3 Multicodec Registration

The multicodec entries used by this specification are:

- `mldsa-44-pub` (`0x1210`): the ML-DSA-44 public key, listed as draft in the [multicodec table](https://github.com/multiformats/multicodec/blob/master/table.csv).
- `mldsa-44-priv` (`0x1317`): the ML-DSA-44 private key, listed as draft.

No composite hybrid multicodec is defined: the dual-proof profile of Section 13.2 uses two independent Multikey entries (one Ed25519, one ML-DSA-44) in the issuer's DID Document, each with its own multicodec, so a separate `hybrid-...` codec is not needed.

### B.4 W3C Data Integrity Cryptosuite Registration

This specification will coordinate with the W3C Data Integrity Working Group for the registration of:
- `mldsa44-jcs-2024` (the post-quantum cryptosuite used as the second proof in the dual-proof profile of Section 13; to be aligned with the Digital Bazaar `mldsa44-rdfc-2024-cryptosuite` family's forthcoming JCS variant)

The earlier composite identifier `hybrid-eddsa-mldsa44-jcs-2026` is refused by the reference implementation as of release 4.0 (a verifier answers that the proof uses an unsupported cryptosuite) and will not be submitted for W3C registration.

---

## Appendix C: Test Vectors

Test vectors are published in the companion repository at `https://github.com/vouch-protocol/vouch/tree/main/test-vectors/` and are REQUIRED for conformance testing. The test vector suite includes:

- **C.1 JCS canonicalization vectors**: Edge cases including Unicode normalization, numeric formatting, and key ordering, derived from RFC 8785 §3.2.
- **C.2 Ed25519 signing vectors**: Reference credentials with known keys and expected `proofValue` outputs, at `test-vectors/data-integrity-eddsa-jcs-2022/`, and strict-key cases (non-canonical and small-order keys and signature points) at `test-vectors/ed25519-strict/`.
- **C.3 DID Document examples**: `did:web` and `did:key` documents with Multikey verification methods.
- **C.4 Delegation chain vectors**: Chains demonstrating valid attenuation on each dimension (action, target, resource, time, rate, policy), a valid restatement (re-delegation with unchanged scope), invalid widening on each dimension, a chain rejected by a verifier cost budget, and flat chains with the binding checked on every link. Python, TypeScript and Go MUST produce identical accept/reject decisions and identical rejection reasons for every vector. The shared vectors are at `test-vectors/delegation-attenuation/vector.json`, and the flat-chain and binding vectors at `test-vectors/delegation-chain/flat.json`. In the first file, every refused case names its code from Section 9.3.1. That file runs the scope check on its own, over links that carry no signed grant.
- **C.5 Heartbeat sequence vectors**: Sample heartbeat request/response pairs with canary reveal/commitment chains.
- **C.6 Dual-proof post-quantum vectors**: Reference credentials carrying two independent Data Integrity proofs (one `eddsa-jcs-2022`, one `mldsa44-jcs-2024`) over the same unsecured document, published at `test-vectors/proof-set/vector.json`, with runners in Python, TypeScript, Go and the Rust core. The vector at `test-vectors/hybrid-eddsa-mldsa44/vector.json` holds the earlier composite `hybrid-eddsa-mldsa44-jcs-2026` proof, which every verifier refuses. SLH-DSA vectors are at `test-vectors/slhdsa128-jcs-2024/vector.json`, a proof set carrying all three proofs is at `test-vectors/proof-set/all-suites.json`, and required-cryptosuite cases are at `test-vectors/require-suites/vector.json`.
- **C.7 Root of Trust vectors**: The three authority-layer credential types (`VouchRootOfTrust`, `RecognizedIssuerCredential`, `AgentIdentityCredential`) built from fixed seeds and timestamps, published at `test-vectors/root-of-trust/vector.json`, with a chain that verifies an agent identity against a pinned root.
- **C.8 Protocol time vectors**: Accepted and refused times for the grammar of Section 8.2, at `test-vectors/time/`.
- **C.9 Status list vectors**: Encoding and the strict profile of Section 11.2, at `test-vectors/bitstring-status-list/`.
- **C.10 did:webvh vectors**: Parsing, log verification in the order of Section 6.1.3.3, resolver options and creation, at `test-vectors/did-webvh/vector.json`, run by Python, TypeScript, Go and Rust.
- **C.11 Verifier decision vectors**: The verifier's decision with the keys, documents, status lists, trust settings and clock supplied as input, at `test-vectors/verify-decision/`; trusted-root spellings at `test-vectors/trusted-roots/`; the replay key shared by every implementation at `test-vectors/replay-key/`; and credential issuance at `test-vectors/issuance/`.
- **C.12 HTTP resource vectors**: The resource string an HTTP request binds to (Section 5.6), at `test-vectors/http-resource/vector.json`.
- **C.13 Heartbeat-family vectors**: Trust entropy (Section 11.5), validator quorum (11.6), Merkle roots (11.3, `test-vectors/merkle/`), the canary chain (11.7), behavioural attestation, heartbeat validation (11.3), session lineage and equivocation proofs (11.10, `test-vectors/heartbeat-equivocation/`), authority state (11.11, `test-vectors/authority-state/`) and the intent recheck (11.9, `test-vectors/intent-recheck/`).
- **C.14 Policy rule vectors**: The rules decisions and reasons of Section 10.7, at `test-vectors/policy-rules/`.
- **C.15 Other vectors**: Audit-trail hash chains (`test-vectors/audit-trail/`), identity recovery shares (`test-vectors/recovery/`), AAT delegation (`test-vectors/aat/`), the grader's evidence checks (`test-vectors/grade/`) and the robotics profile (`test-vectors/robotics/`).

Implementations claiming conformance MUST pass all test vectors in this revision. Cross-implementation interoperability testing is REQUIRED before an implementation may be listed in the Implementer Interest section.

---

## Appendix D: Changes Since 4 December 2026

This appendix is informative. It lists the main changes since the version of 4 December 2026, in the order of the sections.

- **Section 1.3:** why the report is scoped to AI agents, and how robotics relates to it.
- **Section 5.3:** says that replay protection does not use `id`. The rule itself is unchanged.
- **Section 5.4.1:** the exact forms of `action`, `target` and `delegatee`, and when a grant may leave `target` out.
- **Sections 5.5, 6.1.2 and 7.1:** a proof carries a copy of the credential's `@context`, and a `did:key` signer names its key by the key's value.
- **Sections 8.3 and 11.2:** a limit on the number of JSON values in a fetched DID Document or status list, and the proofs a status list needs.
- **Sections 9.2 to 9.4:** the fields every link carries, what `parentProofValue` holds, the check of a parent grant's signature at signing, `delegation_cycle`, `intent.amount` under `policy.maxSpend`, and which reference verifiers apply the budgets to fleet chains.
- **Section 9.3, step 6:** which policy names count as a ceiling or a floor (any other number is restated unchanged), and an amount under a policy that names a currency must be in that currency (`currency_mismatch`).
- **Sections 9.3.1, 9.4, 17.1 and 17.2:** fixed codes for the refusal of a delegation chain and of a credential that was already accepted. The dimension of a scope refusal and the limit of a budget refusal are reported beside the code. Reporting the limit is now recommended instead of required, because the reference guards report the code only.
- **Section 9.6:** when a link counts as revoked, and what a verifier reports. A grant revoked by its status is always reported as `delegation_revoked`. For an agent that a registry revoked, the code is now optional, because the reference guard reports that refusal with its own reason.
- **Sections 5.6 and 10.4 to 10.7:** the resource of a tool call, a relay that signs for a client, signing under a grant, a server's own revoked list, and more precise guard reasons.
- **Section 11.3:** how `actionMerkleRoot` is built, with example values, and the spelling of an entry of `actionLeafHashes`.
- **Sections 10.7 and 11.9:** the maximum age of an intent seal is a setting of the deployment.
- **Section 11.11:** grants that record an authority epoch.
- **Sections 12.2 and 12.4:** the code `nonce_replay`, the longest validity window of a credential that is acted on, and considerations for the action tree and for what a refusal tells a remote caller.
- **Section 13.2:** the one accepted encoding of an ML-DSA-44 proof value.
- **Section 15.1:** what a SPIFFE binding states.

---

## References

### Normative References

- **[BCP 14]** "Best Current Practice 14" aggregates the two keyword RFCs listed immediately below; the in-text citation `[BCP 14]` in Section 2 refers to this pair.
- **[RFC 2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC 8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC 8032]** Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, January 2017.
- **[RFC 8785]** Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785, June 2020.
- **[VC-DATA-MODEL-2.0]** Sporny, M., Longley, D., Sabadello, M., Reed, D., Steele, O., and C. Allen, "Verifiable Credentials Data Model v2.0", W3C Recommendation, 2024.
- **[VC-DATA-INTEGRITY]** Longley, D. and M. Sporny, "Verifiable Credential Data Integrity 1.0", W3C Recommendation.
- **[VC-DI-EDDSA]** Longley, D. and M. Sporny, "Data Integrity EdDSA Cryptosuites v1.0", W3C Recommendation. https://www.w3.org/TR/vc-di-eddsa/
- **[W3C DID Core]** Sporny, M., Longley, D., Sabadello, M., Reed, D., Steele, O., and C. Allen, "Decentralized Identifiers (DIDs) v1.0", W3C Recommendation, 19 July 2022.
- **[W3C Controlled Identifiers]** "Controlled Identifiers (Multikey, JsonWebKey)", W3C Working Draft.
- **[FIPS 204]** National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature Standard", FIPS 204, August 2024.
- **[FIPS 205]** National Institute of Standards and Technology, "Stateless Hash-Based Digital Signature Standard", FIPS 205, August 2024.

### Informative References

- **[RFC 6962]** Laurie, B., Langley, A., and E. Kasper, "Certificate Transparency", RFC 6962, June 2013.
- **[DID Web]** Caballero, O., "did:web Method Specification", W3C Community Group Report.
- **[ZCAP-LD]** Longley, D. and M. Sporny, "Authorization Capabilities for Linked Data", W3C Community Group Report.
- **[VC-BITSTRING-STATUS-LIST]** "Bitstring Status List v1.0", W3C Recommendation.
- **[draft-ietf-jose-pq-composite-sigs]** IETF JOSE Working Group, "PQ/T Composite Signatures for JOSE", Internet-Draft.
- **[C2PA]** "C2PA Technical Specification", Coalition for Content Provenance and Authenticity, v2.1, 2024.
- **[MCP]** "Model Context Protocol", Anthropic, 2024.

### Defensive Disclosures (Vouch Protocol Prior Art Portfolio)

The following defensive disclosures, published under CC0 to the Vouch Protocol prior art portfolio, are referenced as informative context for specific architectural choices. The complete portfolio of 60 disclosures is available at [https://github.com/vouch-protocol/vouch/tree/main/docs/disclosures/](https://github.com/vouch-protocol/vouch/tree/main/docs/disclosures/). Disclosures cited inline above are listed individually below; others in the portfolio are companion material outside the scope of this report.

- **[[PAD-003](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-003-identity-sidecar.md)]** Identity Sidecar Pattern.
- **[[PAD-010](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-010-semantic-consent-signing.md)]** Semantic Consent Signing.
- **[[PAD-016](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-016-dynamic-credential-renewal.md)]** Dynamic Credential Renewal (Heartbeat Protocol).
- **[[PAD-020](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-020-ratchet-lock-protocol.md)]** Ratchet Lock Protocol.
- **[[PAD-021](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-021-inverse-capability-protocol.md)]** Inverse Capability Protocol.
- **[[PAD-022](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-022-swarm-limits-protocol.md)]** Swarm Limits Protocol.
- **[[PAD-030](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-030-zk-reputation-portability.md)]** Zero-Knowledge Reputation Portability.
- **[[PAD-032](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-032-cryptographic-mortality-protocol.md)]** Cryptographic Mortality Protocol.
- **[[PAD-033](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-033-zk-pq-signature-compression.md)]** ZK Post-Quantum Signature Compression.
- **[[PAD-034](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-034-composite-threshold-swarm-consensus.md)]** Composite Threshold Swarm Consensus.
- **[[PAD-035](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-035-async-chunked-edge-pq-signatures.md)]** Asynchronous Chunked Edge Post-Quantum Signatures.
- **[[PAD-036](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-036-aggregated-reputation-scoring.md)]** Aggregated Reputation Scoring via Verifiable State Receipts.
- **[[PAD-037](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-037-credential-federation.md)]** Cross-Protocol Agent Credential Federation.
- **[[PAD-038](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-038-agent-capability-discovery.md)]** Decentralized Agent Capability Discovery Protocol.
- **[[PAD-039](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-039-jcs-deterministic-multi-party-trust-state.md)]** JCS-Deterministic Multi-Party Trust State.
- **[[PAD-040](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-040-hybrid-composite-signature-same-canonical-bytes.md)]** Dual-Proof Same-Canonical-Bytes Property (Ed25519 + ML-DSA-44 over JCS; formerly framed as "hybrid composite").
- **[[PAD-041](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-041-multikey-algorithm-agnostic-verification.md)]** Algorithm-Agnostic Verification via Multikey Multicodec Discrimination.
- **[[PAD-042](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-042-standardized-metadata-schema-agent-ledger.md)]** Standardized Metadata Schema for AI Agent Ledger Signatures.
- **[[PAD-043](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-043-cryptographic-weight-binding.md)]** Cryptographic Weight Binding for Model-Intrinsic AI Identity.
- **[[PAD-044](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-044-ephemeral-zk-state-channels.md)]** Ephemeral ZK-State Channels for Agentic Layer 2 Scalability.
- **[[PAD-045](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-045-proof-of-non-hallucination-retrieval-anchoring.md)]** Proof of Non-Hallucination via Cryptographic Retrieval Anchoring.
- **[[PAD-046](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-046-algorithm-quorum-cryptosuite-diversity.md)]** Algorithm Quorum Verification via M-of-N Cryptosuite Diversity.
- **[[PAD-047](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-047-vdf-rate-limited-agent-actions.md)]** Verifiable Delay Functions for Cryptographic Rate-Limiting of Autonomous Agent Actions.

#### Companion Series: LLM Coding-Assistant Governance (Out of Scope for this Report)

The following disclosures form a companion series addressing operational governance of LLM coding assistants in developer workflows. They are referenced in Appendix A.1 as out-of-scope companion material; they do not change any normative requirement of this specification.

- **[[PAD-048](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-048-write-only-async-context-ledger.md)]** Write-Only Asynchronous Context Ledger for LLM Coding Assistants.
- **[[PAD-049](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-049-decoupled-semantic-policy-extraction.md)]** Decoupled Semantic Policy Extraction via Passive Source Monitoring.
- **[[PAD-050](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-050-zero-context-deterministic-egress-interception.md)]** Zero-Context Deterministic Egress Interception via Pre-Push Hook.
- **[[PAD-051](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-051-parallel-intent-extraction-shadow-models.md)]** Parallel Intent Extraction via a Local Shadow Small Language Model.
- **[[PAD-052](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-052-ui-state-sniffing-closed-box-ai-tools.md)]** UI State Sniffing for Policy Extraction from Closed-Box AI Coding Applications.
- **[[PAD-053](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-053-time-bounded-ephemeral-rules.md)]** Time-Bounded Ephemeral Rules with Auto-Expiry for LLM Coding Assistant Sessions.
- **[[PAD-054](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-054-filesystem-hierarchy-policy-inheritance.md)]** Filesystem-Hierarchy Policy Inheritance for LLM Coding Assistant Workspaces.
- **[[PAD-055](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-055-cross-session-policy-re-anchoring.md)]** Cross-Session Policy Re-Anchoring via Pre-Flight Context Replay.
- **[[PAD-059](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-059-vouch-amnesia-attestation-bridge.md)]** Vouch-Amnesia Attestation Bridge for Deterministic Pre-Push Policy Decisions.
- **[[PAD-060](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-060-single-use-audited-override-of-egress-block.md)]** Single-Use Audited Override of a Deterministic Egress Block.

#### Companion Series: AI Assistant Architecture and Identity Hygiene (Out of Scope for this Report)

The following disclosures address operational deployment of Vouch-aware AI assistants and key-leak handling. They build on this specification's primitives but address operational concerns outside the protocol surface.

- **[[PAD-056](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-056-allow-list-bounded-ai-assistant-signing.md)]** Capability-Bounded AI Assistant Output via Intent Allow-List at the Identity Sidecar.
- **[[PAD-057](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-057-byo-llm-distribution-via-ai-tool-packaging.md)]** Bring-Your-Own-LLM Distribution of Protocol Capabilities via AI Tool Packaging.
- **[[PAD-058](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-058-automated-key-rotation-on-leak-detection.md)]** Automated DID Rotation and Verifier Broadcast Pipeline on Static Leak Detection.

---

*Copyright 2025-2026 Ramprasad Gaddam. Specification contributions under the W3C Community Contributor License Agreement; reference implementations under the Apache License, Version 2.0.*
