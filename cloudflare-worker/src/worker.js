/**
 * Vouch Verify API - Cloudflare Worker
 *
 * Stores and retrieves Vouch Protocol signatures with short IDs.
 * Supports free tier (1 year expiry) and pro tier (no expiry).
 *
 * Shortlink: vch.sh/{id} -> 301 redirect -> vouch-protocol.com/v/{id}
 */

// =============================================================================
// Configuration
// =============================================================================

// Shortlink domain for sharing (301 redirects to VERIFY_DOMAIN)
const SHORTLINK_DOMAIN = 'vch.sh';

// Main domain where verification pages are served (for SEO)
const VERIFY_DOMAIN = 'vouch-protocol.com';
const VERIFY_PATH = '/v';

// Legacy domains that should 301 redirect to new shortlink
const LEGACY_SHORTLINK_DOMAINS = ['v.vouch-protocol.com', 'vouch.me'];

// Browser store links for the extension
const CHROME_STORE_URL = 'https://chrome.google.com/webstore/detail/geeolhekompbmeheekaaaefiecafhhfb';
const EDGE_STORE_URL = 'https://microsoftedge.microsoft.com/addons/detail/vouch-protocol/pmplohfpimnakaokhonojcgbdppbnjak';

// Helper: Generate canonical verification URL
function getVerifyUrl(id) {
    return `https://${VERIFY_DOMAIN}${VERIFY_PATH}/${id}`;
}

// Helper: Generate shortlink for display
function getShortlink(id) {
    return `https://${SHORTLINK_DOMAIN}/${id}`;
}

// =============================================================================
// CORS
// =============================================================================

// Sites that may call the API from a browser: these domains and their subdomains,
// over https.
const ALLOWED_ORIGIN_DOMAINS = ['vouch-protocol.com', 'vouch-protocol.org', 'vch.sh'];

// The published browser extension (Chrome Web Store and Edge Add-ons IDs).
const ALLOWED_EXTENSION_ORIGINS = [
    'chrome-extension://geeolhekompbmeheekaaaefiecafhhfb',
    'chrome-extension://pmplohfpimnakaokhonojcgbdppbnjak',
];

// Method and header lists sent with every CORS answer. The allowed origin is
// added per request by applyCors().
const corsHeaders = {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Vouch-API-Key',
    'Access-Control-Max-Age': '86400',
};

function extraAllowedOrigins(env) {
    return String((env && env.EXTRA_ALLOWED_ORIGINS) || '')
        .split(',')
        .map((o) => o.trim())
        .filter((o) => o);
}

function isAllowedOrigin(origin, env) {
    if (!origin || typeof origin !== 'string') return false;
    if (ALLOWED_EXTENSION_ORIGINS.includes(origin)) return true;
    if (extraAllowedOrigins(env).includes(origin)) return true;
    let url;
    try {
        url = new URL(origin);
    } catch {
        return false;
    }
    if (url.protocol !== 'https:' || url.port || url.origin !== origin) return false;
    const host = url.hostname;
    return ALLOWED_ORIGIN_DOMAINS.some((d) => host === d || host.endsWith('.' + d));
}

// A web page origin (http or https) that is not on the allow list.
function isForeignWebOrigin(origin, env) {
    if (!origin) return false;
    if (isAllowedOrigin(origin, env)) return false;
    if (origin === 'null') return true;
    return /^https?:\/\//i.test(origin);
}

function applyCors(response, request, env) {
    const res = new Response(response.body, response);
    const origin = request.headers.get('Origin');
    res.headers.delete('Access-Control-Allow-Origin');
    if (isAllowedOrigin(origin, env)) {
        res.headers.set('Access-Control-Allow-Origin', origin);
        for (const [k, v] of Object.entries(corsHeaders)) res.headers.set(k, v);
    }
    res.headers.append('Vary', 'Origin');
    res.headers.set('X-Content-Type-Options', 'nosniff');
    return res;
}

// Handle OPTIONS (CORS preflight)
function handleOptions(request, env) {
    const origin = request.headers.get('Origin');
    if (!isAllowedOrigin(origin, env)) {
        return new Response(null, { status: 403, headers: { Vary: 'Origin' } });
    }
    return new Response(null, {
        status: 204,
        headers: { ...corsHeaders, 'Access-Control-Allow-Origin': origin, Vary: 'Origin' },
    });
}

// =============================================================================
// Shared helpers
// =============================================================================

function jsonResponse(data, status, extraHeaders = {}) {
    return new Response(JSON.stringify(data), {
        status,
        headers: { ...corsHeaders, 'Content-Type': 'application/json', ...extraHeaders },
    });
}

// Escape a value for HTML text and for quoted attribute values.
function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
        .replace(/`/g, '&#96;');
}

// Format date as "10 Jan 2026 10:30:45" (UTC)
function formatDate(isoString) {
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return 'Unknown';
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const day = date.getUTCDate();
    const month = months[date.getUTCMonth()];
    const year = date.getUTCFullYear();
    const hours = date.getUTCHours().toString().padStart(2, '0');
    const mins = date.getUTCMinutes().toString().padStart(2, '0');
    const secs = date.getUTCSeconds().toString().padStart(2, '0');
    return `${day} ${month} ${year} ${hours}:${mins}:${secs}`;
}

function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Bytes(data) {
    const input = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
}

function bytesToBase64(bytes) {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
}

// Decode hex (exact length) or base64 / base64url. Returns null when the
// value is not well formed or does not decode to `length` bytes.
function decodeKeyMaterial(value, length) {
    if (typeof value !== 'string' || value.length === 0 || value.length > 512) return null;
    if (value.length === length * 2 && /^[0-9a-fA-F]+$/.test(value)) {
        const out = new Uint8Array(length);
        for (let i = 0; i < length; i++) out[i] = parseInt(value.substr(i * 2, 2), 16);
        return out;
    }
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) return null;
    let b64 = value.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    if (b64.length % 4 === 1) return null;
    while (b64.length % 4) b64 += '=';
    let bin;
    try {
        bin = atob(b64);
    } catch {
        return null;
    }
    if (bin.length !== length) return null;
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

// Short fingerprint of a public key: first 16 hex chars of SHA-256 over the
// raw key bytes (the same fingerprint the browser extension shows).
async function keyFingerprint(keyBytes) {
    return bytesToHex(await sha256Bytes(keyBytes)).slice(0, 16);
}

// The exact bytes the browser extension signs.
function signedMessage(text, email) {
    return email ? `${text}\n---\nBy: ${email}` : text;
}

async function importEd25519(keyBytes) {
    try {
        return await crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
    } catch (e) {
        // Older Workers runtimes name the algorithm NODE-ED25519.
        return await crypto.subtle.importKey(
            'raw',
            keyBytes,
            { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' },
            false,
            ['verify'],
        );
    }
}

// Check an Ed25519 signature over text (and email, when present).
// Returns { valid, keyBytes, fingerprint }.
async function checkTextSignature(text, email, key, sig) {
    const keyBytes = decodeKeyMaterial(key, 32);
    const sigBytes = decodeKeyMaterial(sig, 64);
    if (!keyBytes || !sigBytes || typeof text !== 'string') {
        return { valid: false, keyBytes: keyBytes || null, fingerprint: null };
    }
    const fingerprint = await keyFingerprint(keyBytes);
    let valid = false;
    try {
        const cryptoKey = await importEd25519(keyBytes);
        const algo = cryptoKey.algorithm && cryptoKey.algorithm.name === 'NODE-ED25519'
            ? { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' }
            : { name: 'Ed25519' };
        valid = await crypto.subtle.verify(
            algo,
            cryptoKey,
            sigBytes,
            new TextEncoder().encode(signedMessage(text, email || '')),
        );
    } catch {
        valid = false;
    }
    return { valid, keyBytes, fingerprint };
}

// Read and parse a JSON body with a size cap.
const MAX_BODY_BYTES = 256 * 1024;

async function readJsonBody(request) {
    const declared = parseInt(request.headers.get('Content-Length') || '0', 10);
    if (declared > MAX_BODY_BYTES) return { error: 'Request body too large', status: 413 };
    const raw = await request.text();
    if (raw.length > MAX_BODY_BYTES) return { error: 'Request body too large', status: 413 };
    let body;
    try {
        body = JSON.parse(raw);
    } catch {
        return { error: 'Invalid JSON body', status: 400 };
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return { error: 'Request body must be a JSON object', status: 400 };
    }
    return { body };
}

// True for strings without control characters (tabs and newlines allowed
// only when multiline is set).
function isCleanString(value, maxLength, { multiline = false, minLength = 1 } = {}) {
    if (typeof value !== 'string') return false;
    if (value.length < minLength || value.length > maxLength) return false;
    const pattern = multiline ? /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/ : /[\u0000-\u001F\u007F]/;
    return !pattern.test(value);
}

// =============================================================================
// Short IDs
// =============================================================================

const ID_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const ID_LENGTH = 10; // about 59 bits

// Random short ID from crypto.getRandomValues (rejection sampling, no bias).
function generateShortId(length = ID_LENGTH) {
    const n = ID_ALPHABET.length; // 62
    const limit = 256 - (256 % n); // 248
    let id = '';
    while (id.length < length) {
        const buf = new Uint8Array(length * 2);
        crypto.getRandomValues(buf);
        for (const b of buf) {
            if (b < limit) {
                id += ID_ALPHABET[b % n];
                if (id.length === length) break;
            }
        }
    }
    return id;
}

// Check if short ID already exists (as a signature or a paper)
async function idExists(env, id) {
    if ((await env.SIGNATURES.get(id)) !== null) return true;
    return (await env.SIGNATURES.get(`paper:${id}`)) !== null;
}

// Generate unique short ID (retry if collision)
async function generateUniqueId(env, maxRetries = 5) {
    for (let i = 0; i < maxRetries; i++) {
        const id = generateShortId();
        if (!await idExists(env, id)) {
            return id;
        }
    }
    // Fallback to longer ID if too many collisions
    return generateShortId(ID_LENGTH * 2);
}

// =============================================================================
// Rate limit for write routes
// =============================================================================

// Approximate per-IP hourly counter in KV (KV is eventually consistent, so the
// limit is soft). The client IP is stored only as a truncated hash.
async function isRateLimited(request, env) {
    const limit = parseInt((env && env.WRITE_RATE_LIMIT_PER_HOUR) || '60', 10);
    if (!(limit > 0)) return false;
    const ip = request.headers.get('CF-Connecting-IP');
    if (!ip) return false;
    const bucket = Math.floor(Date.now() / 3600000);
    const ipHash = bytesToHex(await sha256Bytes(`${bucket}:${ip}`)).slice(0, 32);
    const key = `rl:${ipHash}:${bucket}`;
    try {
        const count = parseInt((await env.SIGNATURES.get(key)) || '0', 10) || 0;
        if (count >= limit) return true;
        await env.SIGNATURES.put(key, String(count + 1), { expirationTtl: 7200 });
    } catch (e) {
        console.error('Rate limit store error:', e);
    }
    return false;
}

// =============================================================================
// HTML pages
// =============================================================================

const PAGE_STYLE = `
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 40px auto; padding: 20px; background: #f5f5f5; }
        .card { background: white; border-radius: 12px; padding: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
        .header { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }
        .logo { width: 40px; height: 40px; border-radius: 8px; }
        .verified { color: #22c55e; margin: 0; }
        .unchecked { color: #b45309; margin: 0; }
        .not-found { color: #ef4444; }
        .not-found.inline { margin: 0; }
        h1 { margin-top: 0; }
        .field { margin: 16px 0; }
        .label { font-size: 12px; color: #666; text-transform: uppercase; }
        .value { font-size: 16px; margin-top: 4px; word-break: break-all; }
        .text-content { background: #f8f9fa; padding: 16px; border-radius: 8px; border-left: 4px solid #22c55e; white-space: pre-wrap; font-family: inherit; word-break: break-word; }
        .text-content.bad { border-left-color: #ef4444; }
        .hash { font-family: monospace; font-size: 12px; background: #f0f0f0; padding: 8px; border-radius: 4px; overflow-wrap: break-word; }
        .note { color: #555; font-size: 14px; }
        .footer { margin-top: 24px; text-align: center; color: #666; font-size: 14px; }
        .verify-note { font-style: italic; color: #888; font-size: 13px; margin-top: 16px; text-align: center; }
        .cta-banner { margin-top: 24px; padding: 16px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 8px; text-align: center; }
        .cta-banner a { color: white; text-decoration: none; font-weight: 600; }
        .cta-banner a:hover { text-decoration: underline; }
        a { color: #3b82f6; }
        .tier-badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; text-transform: uppercase; margin-left: 8px; }
        .tier-free { background: #e5e7eb; color: #374151; }
        .tier-pro { background: #fef3c7; color: #92400e; }
    `;

let pageStyleHashPromise = null;

function pageStyleHash() {
    if (!pageStyleHashPromise) {
        pageStyleHashPromise = sha256Bytes(PAGE_STYLE).then((h) => `'sha256-${bytesToBase64(h)}'`);
    }
    return pageStyleHashPromise;
}

async function htmlHeaders() {
    return {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': [
            "default-src 'none'",
            "img-src https://vouch-protocol.org",
            `style-src ${await pageStyleHash()}`,
            "script-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ].join('; '),
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Cache-Control': 'no-store',
        Vary: 'User-Agent',
    };
}

function storeLinkFor(request) {
    const ua = (request && request.headers.get('User-Agent')) || '';
    return ua.indexOf('Edg/') > -1
        ? { href: EDGE_STORE_URL, edge: true }
        : { href: CHROME_STORE_URL, edge: false };
}

function renderPage(title, bodyHtml) {
    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${escapeHtml(title)}</title>
    <link rel="icon" type="image/png" href="https://vouch-protocol.org/assets/vouch-verified-icon.png?v=2">
    <style>${PAGE_STYLE}</style>
</head>
<body>
    <div class="card">
${bodyHtml}
    </div>
</body>
</html>`;
}

async function htmlResponse(title, bodyHtml, status) {
    return new Response(renderPage(title, bodyHtml), {
        status,
        headers: await htmlHeaders(),
    });
}

function footerHtml() {
    return `        <div class="footer">
            <a href="https://vouch-protocol.org">vouch-protocol.org</a>
        </div>`;
}

// =============================================================================
// Text signatures
// =============================================================================

const MAX_TEXT_LENGTH = 50000;
const MAX_EMAIL_LENGTH = 254;

// POST /api/sign - Store a new signature
async function handleSignature(request, env) {
    try {
        const parsed = await readJsonBody(request);
        if (parsed.error) return jsonResponse({ error: parsed.error }, parsed.status);
        const body = parsed.body;

        const { text, key, sig } = body;
        const email = body.email === undefined || body.email === null || body.email === '' ? null : body.email;

        if (!text || !key || !sig) {
            return jsonResponse({ error: 'Missing required fields: text, key, sig' }, 400);
        }
        if (!isCleanString(text, MAX_TEXT_LENGTH, { multiline: true })) {
            return jsonResponse({ error: `text must be a string of 1-${MAX_TEXT_LENGTH} characters` }, 400);
        }
        if (email !== null && !isCleanString(email, MAX_EMAIL_LENGTH)) {
            return jsonResponse({ error: `email must be a single-line string of at most ${MAX_EMAIL_LENGTH} characters` }, 400);
        }
        if (!decodeKeyMaterial(key, 32)) {
            return jsonResponse({ error: 'key must be a 32-byte Ed25519 public key (base64url or hex)' }, 400);
        }
        if (!decodeKeyMaterial(sig, 64)) {
            return jsonResponse({ error: 'sig must be a 64-byte Ed25519 signature (base64url or hex)' }, 400);
        }

        const check = await checkTextSignature(text, email, key, sig);
        if (!check.valid) {
            return jsonResponse({ error: 'Signature does not verify for this text and key' }, 400);
        }

        // Check for pro tier (via API key header)
        const apiKey = request.headers.get('X-Vouch-API-Key');
        const isPro = apiKey && await validateProKey(env, apiKey);

        // Calculate expiration
        const expiryDays = isPro ? null : parseInt(env.FREE_TIER_EXPIRY_DAYS || '365');
        const expiresAt = expiryDays
            ? Date.now() + (expiryDays * 24 * 60 * 60 * 1000)
            : null;

        // Generate unique short ID
        const shortId = await generateUniqueId(env);

        // Prepare data to store
        const signatureData = {
            text,
            email,
            key,
            sig,
            keyFingerprint: check.fingerprint,
            signatureChecked: true,
            created: new Date().toISOString(),
            expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
            tier: isPro ? 'pro' : 'free',
        };

        // Store in KV with optional expiration (in seconds)
        const kvOptions = expiryDays
            ? { expirationTtl: expiryDays * 24 * 60 * 60 }
            : {};

        await env.SIGNATURES.put(shortId, JSON.stringify(signatureData), kvOptions);

        // Return success with short ID
        // Use shortlink for sharing, canonical verify URL for SEO
        return jsonResponse({
            success: true,
            id: shortId,
            shortlink: getShortlink(shortId),
            url: getVerifyUrl(shortId),
            keyFingerprint: check.fingerprint,
            expiresAt: signatureData.expiresAt,
        }, 201);

    } catch (error) {
        console.error('Sign endpoint error:', error);
        return jsonResponse({ error: 'Failed to store signature' }, 500);
    }
}

// GET /api/verify/:id - Retrieve a signature
async function handleVerify(id, env) {
    try {
        const data = await env.SIGNATURES.get(id);

        if (!data) {
            return jsonResponse({ error: 'Signature not found or expired' }, 404);
        }

        const signatureData = JSON.parse(data);
        const check = await checkTextSignature(
            signatureData.text, signatureData.email, signatureData.key, signatureData.sig,
        );

        return jsonResponse({
            success: true,
            ...signatureData,
            keyFingerprint: check.fingerprint,
            signatureChecked: check.valid,
        }, 200);

    } catch (error) {
        console.error('Verify endpoint error:', error);
        return jsonResponse({ error: 'Failed to retrieve signature' }, 500);
    }
}

// Text signature verification HTML page (for shortlinks)
async function handleSignaturePage(id, env, request) {
    try {
        const data = await env.SIGNATURES.get(id);

        if (!data) {
            return htmlResponse('Vouch Verification - Not Found', `
        <h1 class="not-found">✗ Signature Not Found</h1>
        <p>No signature found with ID: <strong>${escapeHtml(id)}</strong></p>
        <p>The signature may have expired or the link may be incorrect.</p>
${footerHtml()}`, 404);
        }

        const signatureData = JSON.parse(data);
        const check = await checkTextSignature(
            signatureData.text, signatureData.email, signatureData.key, signatureData.sig,
        );
        const tier = signatureData.tier === 'pro' ? 'pro' : 'free';
        const store = storeLinkFor(request);

        const header = check.valid
            ? `<h1 class="verified">✓ Valid Signature</h1>`
            : `<h1 class="not-found inline">✗ Signature Does Not Match</h1>`;
        let summary = check.valid
            ? 'This text was signed with the key below.'
            : 'The stored signature does not match this text and key. Do not rely on it.';
        if (check.valid && signatureData.email) {
            summary += ' The name shown was given by the signer and has not been checked.';
        }

        const signerField = check.fingerprint
            ? `Key <span class="hash">${escapeHtml(check.fingerprint)}</span>`
            : 'Unknown key';

        const body = `
        <div class="header">
            <img class="logo" src="https://vouch-protocol.org/vouch-logo-icon.jpg" alt="Vouch Protocol">
            ${header}
        </div>
        <p class="note">${escapeHtml(summary)}</p>
        <div class="field">
            <div class="label">Signed Text</div>
            <div class="text-content${check.valid ? '' : ' bad'}">${escapeHtml(signatureData.text)}</div>
        </div>
        <div class="field">
            <div class="label">Signed By</div>
            <div class="value">${signerField} <span class="tier-badge tier-${tier}">${tier}</span></div>
        </div>
        ${signatureData.email ? `
        <div class="field">
            <div class="label">Name given by the signer (not checked)</div>
            <div class="value">${escapeHtml(signatureData.email)}</div>
        </div>` : ''}
        <div class="field">
            <div class="label">Signed On</div>
            <div class="value">${escapeHtml(formatDate(signatureData.created))}</div>
        </div>
        <div class="field">
            <div class="label">Public Key</div>
            <div class="value hash">${escapeHtml(signatureData.key)}</div>
        </div>
        <div class="field">
            <div class="label">Signature</div>
            <div class="value hash">${escapeHtml(signatureData.sig)}</div>
        </div>
        ${signatureData.expiresAt ? `
        <div class="field">
            <div class="label">Expires</div>
            <div class="value">${escapeHtml(formatDate(signatureData.expiresAt))}</div>
        </div>` : ''}
${footerHtml()}
        <div class="cta-banner">
            <a href="${escapeHtml(store.href)}">${store.edge ? '✍️ Sign your own text → Get Edge Extension' : '✍️ Sign your own text with Vouch Protocol → Get the Extension'}</a>
        </div>`;

        return htmlResponse(`Vouch Signature Verification - ${id}`, body, 200);

    } catch (error) {
        console.error('Signature page error:', error);
        return htmlResponse('Vouch Verification - Error', `
        <h1 class="not-found">Error</h1>
        <p>This signature could not be loaded.</p>
${footerHtml()}`, 500);
    }
}

// Pro access for paper registration comes only from a configured API key.
async function hasProAccess(request, env) {
    const apiKey = request.headers.get('X-Vouch-API-Key');
    return Boolean(apiKey) && await validateProKey(env, apiKey);
}

// Legacy: Validate Pro API key
async function validateProKey(env, apiKey) {
    const validKeys = (env.PRO_API_KEYS || '').split(',').filter(k => k);
    return validKeys.includes(apiKey);
}

// =============================================================================
// C2PA Certificate Authority Endpoints
// =============================================================================

// GET /.well-known/c2pa-trust-list
function handleC2PATrustList() {
    const trustList = {
        version: '2.0',
        name: 'Vouch Protocol C2PA Trust List',
        description: 'Trust list for the Vouch Protocol C2PA Certificate Authority. Vouch Protocol operates a three-tier PKI with ECDSA P-384 CA certificates and Ed25519 leaf signing certificates.',
        website: 'https://vouch-protocol.com',
        cps: 'https://vouch-protocol.com/cps.html',
        updated: new Date().toISOString(),
        certificatePolicy: {
            oid: '1.3.6.1.4.1.62558.1.1',
            name: 'C2PA Certificate Policy',
        },
        trustAnchors: [{
            name: 'Vouch Protocol Root CA',
            organization: 'Vouch Protocol',
            subject: 'CN=Vouch Protocol Root CA,O=Vouch Protocol,C=IN',
            algorithm: 'ECDSA P-384',
            keyStorage: 'Google Cloud KMS HSM (FIPS 140-2 Level 3)',
            validity: '20 years',
            usage: ['c2pa.signing'],
            crl: 'https://vouch-protocol.com/api/v1/c2pa/crl',
            ocsp: 'https://vouch-protocol.com/api/v1/c2pa/ocsp',
        }],
        issuingCAs: [{
            name: 'Vouch Protocol Intermediate CA',
            organization: 'Vouch Protocol',
            subject: 'CN=Vouch Protocol Intermediate CA,O=Vouch Protocol,C=IN',
            algorithm: 'ECDSA P-384',
            keyStorage: 'Google Cloud KMS HSM (FIPS 140-2 Level 3)',
            validity: '5 years (1,827 days)',
            issuer: 'CN=Vouch Protocol Root CA,O=Vouch Protocol,C=IN',
            extendedKeyUsage: [
                'c2pa-kp-claimSigning (1.3.6.1.4.1.62558.2.1)',
                'emailProtection',
            ],
        }],
        signingCertificates: [{
            name: 'Vouch Protocol C2PA Signer',
            organization: 'Vouch Protocol',
            subject: 'CN=Vouch Protocol C2PA Signer,O=Vouch Protocol,C=IN',
            issuer: 'CN=Vouch Protocol Intermediate CA,O=Vouch Protocol,C=IN',
            algorithm: 'Ed25519',
            assuranceLevel: 'AL1 (1.3.6.1.4.1.62558.3.1)',
            validity: '366 days (AL1) / 90 days (AL2)',
            usage: ['c2pa.signing', 'c2pa.timestamping'],
            status: 'active',
        }],
        policies: {
            signatureAlgorithm: 'ECDSA P-384 (CA) + Ed25519 (leaf)',
            timestampServer: 'http://timestamp.digicert.com',
            revocationCheck: 'crl+ocsp',
            certificateLifetime: {
                rootCA: '20 years',
                intermediateCA: '1,827 days',
                leafAL1: '366 days',
                leafAL2: '90 days',
            },
            keyStorage: 'Google Cloud KMS HSM (FIPS 140-2 Level 3)',
        },
        conformance: {
            c2paCertificatePolicy: '1.3.6.1.4.1.62558.1.1',
            fips: ['FIPS 140-2 Level 3 (KMS HSM)', 'FIPS 186-4 (ECDSA)'],
            rfc: ['RFC 5280', 'RFC 6960', 'RFC 3161'],
        },
    };

    return new Response(JSON.stringify(trustList, null, 2), {
        status: 200,
        headers: {
            ...corsHeaders,
            'Content-Type': 'application/json',
            'Cache-Control': 'public, max-age=86400',
        },
    });
}

// GET /api/v1/c2pa/crl
async function handleC2PACRL(env) {
    const c2paCrlHeaders = {
        ...corsHeaders,
        'Content-Type': 'application/json',
        'X-CRL-Version': '1',
        'Cache-Control': 'public, max-age=3600',
        'Access-Control-Expose-Headers': 'X-CRL-Version',
    };

    try {
        const now = new Date();
        const nextUpdate = new Date(now.getTime() + 86400000);

        // Fetch revoked certs from KV (stored as JSON array)
        const revokedData = await env.SIGNATURES.get('c2pa:revoked-certs');
        const revokedCertificates = [];

        if (revokedData) {
            try {
                const entries = JSON.parse(revokedData);
                for (const entry of entries) {
                    if (entry.serialNumber) {
                        revokedCertificates.push({
                            serialNumber: entry.serialNumber,
                            revocationDate: entry.revokedAt || new Date(0).toISOString(),
                            reason: entry.reason || 'unspecified',
                        });
                    }
                }
            } catch (e) {
                console.error('CRL: Failed to parse revoked certs:', e);
            }
        }

        const crl = {
            version: 1,
            issuer: 'CN=Vouch Protocol Intermediate CA,O=Vouch Protocol,C=IN',
            thisUpdate: now.toISOString(),
            nextUpdate: nextUpdate.toISOString(),
            revokedCertificates,
        };

        return new Response(JSON.stringify(crl, null, 2), {
            status: 200,
            headers: c2paCrlHeaders,
        });
    } catch (e) {
        console.error('CRL endpoint error:', e);
        return new Response(JSON.stringify({ error: 'Failed to generate CRL' }), {
            status: 500,
            headers: c2paCrlHeaders,
        });
    }
}

// Helper: validate hex serial number
function isValidSerial(serial) {
    return /^[0-9a-fA-F]+$/.test(serial) && serial.length > 0 && serial.length <= 128;
}

// Helper: lookup cert revocation status
async function lookupCertStatus(env, serialNumber) {
    const now = new Date();
    const nextUpdate = new Date(now.getTime() + 86400000);
    const base = {
        serialNumber,
        thisUpdate: now.toISOString(),
        nextUpdate: nextUpdate.toISOString(),
    };

    const revokedData = await env.SIGNATURES.get('c2pa:revoked-certs');
    if (!revokedData) {
        return { ...base, status: 'good' };
    }

    try {
        const entries = JSON.parse(revokedData);
        const normalizedSerial = serialNumber.toLowerCase();
        for (const entry of entries) {
            if (entry.serialNumber && entry.serialNumber.toLowerCase() === normalizedSerial) {
                return {
                    ...base,
                    status: 'revoked',
                    revocationReason: entry.reason || 'unspecified',
                };
            }
        }
    } catch (e) {
        console.error('OCSP: Failed to parse revoked certs:', e);
    }

    return { ...base, status: 'good' };
}

// POST /api/v1/c2pa/ocsp
async function handleC2PAOCSPPost(request, env) {
    const ocspHeaders = {
        ...corsHeaders,
        'Content-Type': 'application/json',
        'Cache-Control': 'public, max-age=60',
    };

    try {
        let body;
        try {
            body = await request.json();
        } catch {
            return new Response(JSON.stringify({ error: 'Invalid JSON body' }), {
                status: 400,
                headers: ocspHeaders,
            });
        }

        const serial = body.serialNumber;
        if (!serial || typeof serial !== 'string') {
            return new Response(JSON.stringify({
                error: 'serialNumber (hex string) is required in request body',
            }), { status: 400, headers: ocspHeaders });
        }

        if (!isValidSerial(serial)) {
            return new Response(JSON.stringify({
                error: 'serialNumber must be a valid hex string (1-128 characters)',
            }), { status: 400, headers: ocspHeaders });
        }

        const response = await lookupCertStatus(env, serial);
        return new Response(JSON.stringify(response, null, 2), {
            status: 200,
            headers: ocspHeaders,
        });
    } catch (e) {
        console.error('OCSP POST error:', e);
        return new Response(JSON.stringify({ error: 'OCSP lookup failed' }), {
            status: 500,
            headers: ocspHeaders,
        });
    }
}

// GET /api/v1/c2pa/ocsp?serial=...
async function handleC2PAOCSPGet(request, env) {
    const ocspHeaders = {
        ...corsHeaders,
        'Content-Type': 'application/json',
        'Cache-Control': 'public, max-age=60',
    };

    try {
        const url = new URL(request.url);
        const serial = url.searchParams.get('serial');

        if (!serial) {
            return new Response(JSON.stringify({
                error: 'serial query parameter (hex string) is required',
            }), { status: 400, headers: ocspHeaders });
        }

        if (!isValidSerial(serial)) {
            return new Response(JSON.stringify({
                error: 'serial must be a valid hex string (1-128 characters)',
            }), { status: 400, headers: ocspHeaders });
        }

        const response = await lookupCertStatus(env, serial);
        return new Response(JSON.stringify(response, null, 2), {
            status: 200,
            headers: ocspHeaders,
        });
    } catch (e) {
        console.error('OCSP GET error:', e);
        return new Response(JSON.stringify({ error: 'OCSP lookup failed' }), {
            status: 500,
            headers: ocspHeaders,
        });
    }
}

// Health check endpoint
function handleHealth() {
    return jsonResponse({
        status: 'healthy',
        service: 'vouch-verify-api',
        timestamp: new Date().toISOString(),
    }, 200);
}

const WRITE_ROUTES = ['/api/sign', '/api/paper/register'];

async function route(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // Route requests
    const hostname = url.hostname;

    // =================================================================
    // Handle vch.sh shortlink domain (301 redirect to main domain for SEO)
    // =================================================================
    if (hostname === SHORTLINK_DOMAIN) {
        const id = path.replace('/', '');
        if (id && id.match(/^[a-zA-Z0-9_-]+$/)) {
            // 301 Permanent Redirect to canonical URL (SEO benefit)
            return Response.redirect(getVerifyUrl(id), 301);
        }
        // Root redirects to main site
        return Response.redirect(`https://${VERIFY_DOMAIN}`, 302);
    }

    // =================================================================
    // Handle legacy shortlink domains (301 redirect to vch.sh for migration)
    // =================================================================
    if (LEGACY_SHORTLINK_DOMAINS.includes(hostname)) {
        const id = path.replace(/^\/p\//, '').replace('/', '');
        if (id && id.match(/^[a-zA-Z0-9_-]+$/)) {
            // 301 Permanent Redirect to new shortlink
            return Response.redirect(getShortlink(id), 301);
        }
        // Root redirects to main site
        return Response.redirect(`https://${VERIFY_DOMAIN}`, 302);
    }

    // =================================================================
    // Handle main domain (vouch-protocol.com) - serve verification pages
    // =================================================================
    if (hostname === VERIFY_DOMAIN || hostname === `api.${VERIFY_DOMAIN}`) {
        // Handle verification pages at /v/{id}
        if (path.startsWith(VERIFY_PATH + '/')) {
            const id = path.replace(VERIFY_PATH + '/', '').split('/')[0];
            if (id && id.match(/^[a-zA-Z0-9_-]+$/)) {
                // Check if it's a paper or regular signature
                const paperData = await env.SIGNATURES.get(`paper:${id}`);
                if (paperData) {
                    return handlePaperPage(id, env, request);
                }
                return handleSignaturePage(id, env, request);
            }
        }
    }

    // =============================================================
    // C2PA CA endpoints (served on vouch-protocol.com)
    // =============================================================
    if (path === '/.well-known/c2pa-trust-list' && method === 'GET') {
        return handleC2PATrustList();
    }

    if (path === '/.well-known/c2pa-crl' && method === 'GET') {
        return Response.redirect('https://vouch-protocol.com/api/v1/c2pa/crl', 302);
    }

    if (path === '/api/v1/c2pa/crl' && method === 'GET') {
        return handleC2PACRL(env);
    }

    if (path === '/api/v1/c2pa/ocsp') {
        if (method === 'POST') return handleC2PAOCSPPost(request, env);
        if (method === 'GET') return handleC2PAOCSPGet(request, env);
    }

    // Support both /api/* (old) and /* (new api subdomain)
    const apiPath = path.startsWith('/api') ? path : '/api' + path;

    if (apiPath === '/api/health' && method === 'GET') {
        return handleHealth();
    }

    if (WRITE_ROUTES.includes(apiPath) && method === 'POST') {
        if (isForeignWebOrigin(request.headers.get('Origin'), env)) {
            return jsonResponse({ error: 'Origin not allowed' }, 403);
        }
        if (await isRateLimited(request, env)) {
            return jsonResponse({ error: 'Too many requests, try again later' }, 429, { 'Retry-After': '3600' });
        }
        if (apiPath === '/api/sign') {
            return handleSignature(request, env);
        }
        // Paper registration endpoint - POST /api/paper/register
        return handlePaperRegister(request, env);
    }

    // Match /api/verify/:id or /verify/:id
    const verifyMatch = apiPath.match(/^\/api\/verify\/([a-zA-Z0-9]+)$/);
    if (verifyMatch && method === 'GET') {
        return handleVerify(verifyMatch[1], env);
    }

    // Paper verification endpoint - GET /api/paper/verify/:id
    const paperVerifyMatch = apiPath.match(/^\/api\/paper\/verify\/([a-zA-Z0-9_-]+)$/);
    if (paperVerifyMatch && method === 'GET') {
        return handlePaperVerify(paperVerifyMatch[1], env);
    }

    // 404 for unmatched routes
    return jsonResponse({
        error: 'Not found',
        endpoints: {
            'POST /api/sign': 'Store a new signature',
            'GET /api/verify/:id': 'Retrieve a signature',
            'POST /api/paper/register': 'Register a paper signature',
            'GET /api/paper/verify/:id': 'Verify a paper signature',
            'GET /api/health': 'Health check',
            'GET /.well-known/c2pa-trust-list': 'C2PA CA trust list',
            'GET /api/v1/c2pa/crl': 'Certificate Revocation List',
            'GET /api/v1/c2pa/ocsp?serial=...': 'OCSP status check (GET)',
            'POST /api/v1/c2pa/ocsp': 'OCSP status check (POST)',
        },
    }, 404);
}

// Main request handler
export default {
    async fetch(request, env, ctx) {
        // Handle CORS preflight
        if (request.method === 'OPTIONS') {
            return handleOptions(request, env);
        }
        const response = await route(request, env);
        return applyCors(response, request, env);
    },
};

// =============================================================================
// Papers
// =============================================================================

const PAPER_ID_PATTERN = /^[a-zA-Z0-9_-]{1,64}$/;
const SHA256_PATTERN = /^[0-9a-fA-F]{64}$/;
const PAPER_SIGNATURE_PATTERN = /^[A-Za-z0-9+/=_.:-]{1,2048}$/;

// Check and normalise a paper registration body.
// Returns { value } with only the accepted fields, or { error }.
function validatePaperFields(body) {
    const { sha256, author, signer, signature, title, id } = body;

    if (!sha256 || !author || !signer) {
        return { error: 'Missing required fields: sha256, author, signer' };
    }
    if (typeof sha256 !== 'string' || !SHA256_PATTERN.test(sha256)) {
        return { error: 'sha256 must be 64 hexadecimal characters' };
    }
    if (!isCleanString(author, 200)) {
        return { error: 'author must be a single-line string of 1-200 characters' };
    }
    if (!isCleanString(signer, 200)) {
        return { error: 'signer must be a single-line string of 1-200 characters' };
    }
    if (title !== undefined && title !== null && title !== '' && !isCleanString(title, 500, { multiline: true })) {
        return { error: 'title must be a string of at most 500 characters' };
    }
    if (signature !== undefined && signature !== null && signature !== ''
        && (typeof signature !== 'string' || !PAPER_SIGNATURE_PATTERN.test(signature))) {
        return { error: 'signature must be a base64, base64url or hex string of at most 2048 characters' };
    }
    if (id !== undefined && id !== null && id !== ''
        && (typeof id !== 'string' || !PAPER_ID_PATTERN.test(id))) {
        return { error: 'Invalid ID format. Use 1-64 alphanumeric characters, dashes, and underscores.' };
    }

    return {
        value: {
            sha256: sha256.toLowerCase(),
            author,
            signer,
            signature: signature || null,
            title: title || null,
            id: id || null,
        },
    };
}

// POST /api/paper/register - Register a paper signature
// Free tier: generates random short ID
// Pro tier (with API key): allows custom ID
async function handlePaperRegister(request, env) {
    try {
        const parsed = await readJsonBody(request);
        if (parsed.error) return jsonResponse({ error: parsed.error }, parsed.status);

        const checked = validatePaperFields(parsed.body);
        if (checked.error) return jsonResponse({ error: checked.error }, 400);
        const fields = checked.value;
        let id = fields.id; // Optional for free tier, required for pro tier custom IDs

        // Check for pro tier via API key
        const isPro = await hasProAccess(request, env);

        // Handle ID assignment
        if (id) {
            // Custom ID requested - Pro tier only
            if (!isPro) {
                return jsonResponse({
                    error: 'Custom paper IDs are a Pro feature.',
                    hint: 'Pass a valid X-Vouch-API-Key header',
                }, 402);
            }
        } else {
            // Free tier: generate random ID
            id = await generateUniqueId(env);
        }

        // Check if ID already exists
        const existing = await env.SIGNATURES.get(`paper:${id}`);
        if (existing) {
            return jsonResponse({ error: 'Paper ID already registered. Choose a different ID.' }, 409);
        }

        // Prepare paper data (validated fields only)
        const paperData = {
            id,
            sha256: fields.sha256,
            author: fields.author,
            signer: fields.signer, // e.g., "github:rampyg"
            signature: fields.signature,
            title: fields.title,
            registered: new Date().toISOString(),
            type: 'paper',
            tier: isPro ? 'pro' : 'free',
        };

        // Store with paper: prefix
        await env.SIGNATURES.put(`paper:${id}`, JSON.stringify(paperData));

        // Return success with both shortlink and canonical URL
        return jsonResponse({
            success: true,
            id,
            shortlink: getShortlink(id),
            verifyUrl: getVerifyUrl(id),
            message: 'Paper signature registered successfully',
        }, 201);

    } catch (error) {
        console.error('Paper register error:', error);
        return jsonResponse({ error: 'Failed to register paper' }, 500);
    }
}

// Load a stored paper record.
async function loadPaper(id, env) {
    const data = await env.SIGNATURES.get(`paper:${id}`);
    return data ? JSON.parse(data) : null;
}

// Only records the project has marked with source: 'project' (set directly in
// KV by the owner) are shown as verified. Every other record carries details
// from whoever registered it.
function paperIsVouched(paperData) {
    return Boolean(paperData) && paperData.source === 'project';
}

// GET /api/paper/verify/:id - Get paper signature data
async function handlePaperVerify(id, env) {
    try {
        const paperData = await loadPaper(id, env);

        if (!paperData) {
            return jsonResponse({ error: 'Paper not found', id }, 404);
        }

        return jsonResponse({
            success: true,
            ...paperData,
            verified: paperIsVouched(paperData),
        }, 200);

    } catch (error) {
        console.error('Paper verify error:', error);
        return jsonResponse({ error: 'Failed to verify paper' }, 500);
    }
}

// Sanitize title - remove LaTeX commands like \title{...}
function sanitizeTitle(title) {
    if (!title || typeof title !== 'string') return null;
    let clean = title;
    // Handle: \title{ (literal backslash stored in JSON)
    if (clean.startsWith('\\title{')) {
        clean = clean.slice(7); // \title{ = 7 chars
    }
    // Handle: TAB + itle{ (when \t was interpreted as tab)
    // Tab is 1 char, so total = 1 + 5 = 6 chars: \t + i + t + l + e + {
    else if (clean.startsWith('\title{')) {
        clean = clean.slice(6);
    }
    // Remove trailing }
    if (clean.endsWith('}')) {
        clean = clean.slice(0, -1);
    }
    return clean.trim() || null;
}

// Paper verification HTML page
async function handlePaperPage(id, env, request) {
    let data = null;
    try {
        data = await loadPaper(id, env);
    } catch (error) {
        console.error('Paper page error:', error);
    }
    const store = storeLinkFor(request);
    const cta = `
        <div class="cta-banner">
            <a href="${escapeHtml(store.href)}">✍️ Sign your paper using Vouch Protocol for free → Get Started</a>
        </div>`;

    if (!data) {
        return htmlResponse(`Vouch Paper Verification - ${id}`, `
        <h1 class="not-found">✗ Paper Not Found</h1>
        <p>No paper registered with ID: <strong>${escapeHtml(id)}</strong></p>
${footerHtml()}${cta}`, 404);
    }

    const displayTitle = sanitizeTitle(data.title);
    const vouched = paperIsVouched(data);
    const header = vouched
        ? `<h1 class="verified">✓ Verified Paper</h1>`
        : `<h1 class="unchecked">Registered Paper</h1>`;
    const notice = vouched
        ? ''
        : `
        <p class="note">The title, author and signer below were given by whoever registered this paper and have not been checked. Use the hash to check the file itself.</p>`;

    const body = `
        <div class="header">
            <img class="logo" src="https://vouch-protocol.org/vouch-logo-icon.jpg" alt="Vouch Protocol">
            ${header}
        </div>${notice}
        <div class="field">
            <div class="label">Paper ID</div>
            <div class="value">${escapeHtml(data.id || id)}</div>
        </div>
        ${displayTitle ? `
        <div class="field">
            <div class="label">Title</div>
            <div class="value">${escapeHtml(displayTitle)}</div>
        </div>` : ''}
        <div class="field">
            <div class="label">Author</div>
            <div class="value">${escapeHtml(data.author)}</div>
        </div>
        <div class="field">
            <div class="label">Signer</div>
            <div class="value">${escapeHtml(data.signer)}</div>
        </div>
        <div class="field">
            <div class="label">SHA-256 Hash</div>
            <div class="value hash">${escapeHtml(data.sha256)}</div>
        </div>
        <div class="field">
            <div class="label">Registered</div>
            <div class="value">${escapeHtml(formatDate(data.registered))}</div>
        </div>
        <div class="verify-note">
            To verify yourself: compute SHA-256 of the PDF and compare with the hash above.
        </div>
${footerHtml()}${cta}`;

    return htmlResponse(`Vouch Paper Verification - ${id}`, body, 200);
}
