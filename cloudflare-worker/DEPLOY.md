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

## Step 6: Configure Pro API Keys (Optional)

For pro tier support, add environment variable:

```bash
wrangler secret put PRO_API_KEYS
# Enter: key1,key2,key3 (comma-separated list)
```

## API Endpoints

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
  "tier": "free",
  "keyFingerprint": "975cbaf20f2f98f0",
  "signatureChecked": true
}
```

### POST /api/paper/register

Register a paper by its SHA-256 hash. `sha256` (64 hex characters), `author` and `signer` (up to 200 characters each) are required; `title` (up to 500) and `signature` are optional. A custom `id` needs a valid `X-Vouch-API-Key` header.

A paper page says "Verified Paper" (and `/api/paper/verify` returns `verified: true`) only when its KV record has `"source": "project"`. Every other paper shows "Registered Paper" with a note that its details were not checked. The API never sets `source`; only the owner can, directly in KV.

List all paper keys:

```bash
npx -y wrangler@3.114.16 kv key list --namespace-id 08413c23ad6147b78d406ba31f52ba1e --prefix paper:
```

Mark one of your own papers as a project paper (set `K` to the key, for example `paper:arxiv-1`; it stops without writing if the key is missing):

```bash
K=paper:arxiv-1; V=$(npx -y wrangler@3.114.16 kv key get "$K" --namespace-id 08413c23ad6147b78d406ba31f52ba1e | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const o=JSON.parse(s);o.source="project";process.stdout.write(JSON.stringify(o))})') && npx -y wrangler@3.114.16 kv key put "$K" "$V" --namespace-id 08413c23ad6147b78d406ba31f52ba1e
```

### GET /api/health

Health check endpoint.

## Browser access and rate limits

Browsers can call the API from https pages on vouch-protocol.com, vouch-protocol.org, vch.sh and their subdomains, and from the published browser extension. Add more origins (for example an unpacked extension during development) with the `EXTRA_ALLOWED_ORIGINS` variable, comma-separated.

The write routes (`/api/sign`, `/api/paper/register`) allow 60 requests per client IP per hour by default. Change it with the `WRITE_RATE_LIMIT_PER_HOUR` variable; `0` turns it off.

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
