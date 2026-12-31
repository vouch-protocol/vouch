# Browser Extension Examples

This directory contains examples for the Vouch Chrome Extension integration.

## Overview

The extension signs with its own key, made and kept in the browser (IndexedDB and WebCrypto). It asks our short-link service to store what you sign, so that others can check it.

## Files

### Core Components

- `background-usage.ts` - How the shipped background worker guards itself: storage closed to content scripts, a sender check on every message, and short-link lookups that only go to our service

### Secure Key Manager

- `secure-key-manager-usage.ts` - Using the SecureKeyManager class
