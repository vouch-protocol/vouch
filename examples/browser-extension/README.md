# Browser Extension Examples

This directory contains examples for the Vouch Chrome Extension integration.

## Overview

The Chrome Extension uses a "Hybrid" architecture:

1. **Sidecar Mode (Primary)**: When the signing sidecar is running (`vouch sidecar`), the extension acts as a proxy
2. **Local Mode (Fallback)**: When offline, uses IndexedDB + WebCrypto for secure local signing

## Files

### Core Components

- `background-usage.ts` - What the shipped background worker does: storage closed to content scripts, a sender check on every message, and sidecar calls that carry the bearer token (`~/.vouch/sidecar-token`). List the extension's origin in `network.allowedOrigins` of the sidecar's policy

### Secure Key Manager

- `secure-key-manager-usage.ts` - Using the SecureKeyManager class
