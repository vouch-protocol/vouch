# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 4.4.x (latest) | :white_check_mark: |
| < 4.4 | :x: |

Fixes go into the latest release. Please upgrade to it before reporting.

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security issue, please report it responsibly.

### How to Report

**DO NOT** create a public GitHub issue for security vulnerabilities.

Instead, please email: **security@vouch-protocol.com**

Or use GitHub's private vulnerability reporting:
1. Go to the [Security tab](https://github.com/vouch-protocol/vouch/security)
2. Click "Report a vulnerability"
3. Fill out the form with details

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response Timeline

| Action | Timeframe |
|--------|-----------|
| Acknowledgment | 48 hours |
| Initial assessment | 1 week |
| Fix timeline provided | 2 weeks |
| Security advisory published | After fix is released |

### Disclosure Policy

- We follow [responsible disclosure](https://en.wikipedia.org/wiki/Responsible_disclosure)
- We will credit reporters (unless you prefer anonymity)
- We aim to fix critical vulnerabilities within 30 days

## Security Best Practices

When using Vouch Protocol:

1. **Protect private keys** - Never commit keys to source control
2. **Use environment variables** - Store `VOUCH_KEY` (or the key file it names) securely
3. **Rotate keys** - Regenerate keys periodically
4. **Verify signatures** - Always verify tokens server-side
5. **Check expiration** - Tokens have short expiry for security

## Known Security Considerations

- **Ed25519 keys**: Default signature path uses EdDSA (Ed25519) per W3C `eddsa-jcs-2022`.
- **Post-quantum profile (optional)**: the credential carries a Data Integrity proof set, an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` (ML-DSA-44, FIPS 204) proof over the same document. Each proof verifies on its own and both must verify for the credential to be accepted, so an attacker has to break Ed25519 and ML-DSA-44 together. This suits regulated deployments aligning with NIST CNSA 2.0 / NSM-10 timelines.
- **Credential format (v1.0)**: Verifiable Credentials secured by Data Integrity proofs. JCS canonicalization (RFC 8785) produces a deterministic byte representation before hashing and signing.
- **No symmetric keys**: We only support asymmetric cryptography for identity proofs.

## Threat Model & Assumptions
Vouch Protocol is designed for "Agentic SOC" environments where the agent host itself may be compromised.
- **Key Storage:** We assume private keys are stored in a secure enclave (HSM/Vault), not in the agent's codebase.
- **Non-Repudiation:** All agent actions are signed via Ed25519, ensuring that a compromised log aggregator cannot forge an agent's history.

## Security Updates

Security updates are released as patch versions (e.g., 1.3.x). 

Subscribe to [GitHub releases](https://github.com/vouch-protocol/vouch/releases) for notifications.
