# Cloudflare Worker Deployment Guide

This guide explains how to deploy the Vouch Verify API to Cloudflare Workers.

## Prerequisites

- Cloudflare account with domain `vouch-protocol.com` added
- Node.js 18+ installed
- npm or yarn

## Step 1: Install Wrangler CLI

```bash
npm install -g wrangler
```

## Step 2: Login to Cloudflare

```bash
wrangler login
```

This will open a browser window to authenticate.

## Step 3: Create KV Namespace

```bash
cd cloudflare-worker
wrangler kv:namespace create "SIGNATURES"
```

This will output something like:
```
🌀 Creating namespace with title "vouch-verify-api-SIGNATURES"
✨ Success!
Add the following to your configuration file in your kv_namespaces array:
{ binding = "SIGNATURES", id = "abc123..." }
```

**Copy the `id` value** and update `wrangler.toml`:

```toml
[[kv_namespaces]]
binding = "SIGNATURES"
id = "YOUR_KV_NAMESPACE_ID"  # Replace with actual ID
```

## Step 4: Deploy the Worker

```bash
wrangler deploy
```

This will deploy to a URL like:
```
https://vouch-verify-api.<your-subdomain>.workers.dev
```

## Step 5: Set Up Custom Domain (Optional but Recommended)

1. Go to Cloudflare Dashboard → Workers & Pages
2. Select your `vouch-verify-api` worker
3. Go to Settings → Triggers
4. Add Route: `vouch-protocol.com/api/*`
5. Select your zone (`vouch-protocol.com`)

Now your API is accessible at:
- `https://vouch-protocol.com/api/sign`
- `https://vouch-protocol.com/api/verify/:id`

## API Endpoints

The short-link service treats every record the same: each one gets a random short ID, and a stored signature expires after `FREE_TIER_EXPIRY_DAYS` days (365 by default, set in `wrangler.toml`).

### POST /api/sign

Store a new signature and get a short URL.

**Request:**
```json
{
  "text": "Content to sign",
  "email": "user@email.com",
  "key": "base64url_ed25519_public_key",
  "sig": "base64url_ed25519_signature"
}
```

`key` is the 32-byte Ed25519 public key and `sig` the 64-byte signature, in base64url or hex. The signature must cover the UTF-8 bytes of `text + "\n---\nBy: " + email` (or `text` alone when no email is sent), which is what the browser extension signs. The Worker checks it before storing and answers 400 when it does not verify. `email` is optional and is shown on the page as a name given by the signer, not checked.

**Response:**
```json
{
  "success": true,
  "id": "Xk3p9QwZ2a",
  "shortlink": "https://vch.sh/Xk3p9QwZ2a",
  "url": "https://vouch-protocol.com/v/Xk3p9QwZ2a",
  "keyFingerprint": "975cbaf20f2f98f0",
  "expiresAt": "2027-01-06T00:00:00Z"
}
```

### GET /api/verify/:id

Retrieve a signature by short ID.

**Response:**
```json
{
  "success": true,
  "text": "Content that was signed",
  "email": "user@email.com",
  "key": "base64_public_key",
  "sig": "base64_signature",
  "created": "2026-01-06T00:00:00Z",
  "expiresAt": "2027-01-06T00:00:00Z",
  "keyFingerprint": "975cbaf20f2f98f0",
  "signatureChecked": true
}
```

### POST /api/paper/register

Register a paper by its SHA-256 hash. `sha256` (64 hex characters), `author` and `signer` (up to 200 characters each) are required; `title` (up to 500) and `signature` are optional. The paper gets a random short ID, and its page says that its details come from the registrant and have not been checked.

A paper page says "Verified Paper" only for a record the project wrote itself with `"source": "project"`. Every other record shows as registered, with details that have not been checked. When you redeploy, add that member to each genuine project record in the `SIGNATURES` namespace (for example `wrangler kv key get` the `paper:<id>` key, add `"source": "project"`, and `wrangler kv key put` it back).

### GET /api/health

Health check endpoint.

## Browser access and rate limits

Browsers can call the API from https pages on vouch-protocol.com, vouch-protocol.org, vch.sh and their subdomains, and from the published browser extension. Add more origins (for example an unpacked extension during development) with the `EXTRA_ALLOWED_ORIGINS` variable, comma-separated.

The write routes (`/api/sign`, `/api/paper/register`) allow 60 requests per client IP per hour by default. Change it with the `WRITE_RATE_LIMIT_PER_HOUR` variable; `0` turns it off.

## Cloudflare limits

Free tier (Cloudflare Workers):
- 100,000 requests/day
- 1GB KV storage

For higher limits, upgrade to Workers Paid plan ($5/month).

## Updating the Extension

After deploying, update the API URL in `browser-extension/background.js`:

```javascript
const API_BASE_URL = 'https://vouch-protocol.com/api';
```

Then reload the extension in Chrome.
