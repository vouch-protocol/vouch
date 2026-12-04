// Tests for the short-link Worker. Run with: npm test (node --test test/)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/worker.js';

// --- helpers ---------------------------------------------------------------

function makeKv() {
    const map = new Map();
    return {
        map,
        async get(key) {
            return map.has(key) ? map.get(key) : null;
        },
        async put(key, value) {
            map.set(key, String(value));
        },
    };
}

function makeEnv(extra = {}) {
    return { SIGNATURES: makeKv(), FREE_TIER_EXPIRY_DAYS: '365', ...extra };
}

async function call(env, url, init = {}) {
    return worker.fetch(new Request(url, init), env, {});
}

function postJson(env, url, body, headers = {}) {
    return call(env, url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify(body),
    });
}

function b64url(bytes) {
    return Buffer.from(bytes).toString('base64url');
}

async function newSigner() {
    const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    const fp = Buffer.from(await crypto.subtle.digest('SHA-256', raw)).toString('hex').slice(0, 16);
    return {
        key: b64url(raw),
        keyHex: Buffer.from(raw).toString('hex'),
        fingerprint: fp,
        async sign(text, email) {
            const msg = email ? `${text}\n---\nBy: ${email}` : text;
            const sig = await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, new TextEncoder().encode(msg));
            return new Uint8Array(sig);
        },
    };
}

const XSS = [
    '<script>alert(document.cookie)</script>',
    '"><img src=x onerror=alert(1)>',
    "'><svg onload=alert(1)>",
    '</div><iframe src=javascript:alert(1)>',
];

function assertNoRawMarkup(html) {
    assert.ok(!/<script/i.test(html), 'page has a script tag');
    assert.ok(!/<img src=x/i.test(html), 'page has an injected img tag');
    assert.ok(!/<svg/i.test(html), 'page has an injected svg tag');
    assert.ok(!/<iframe/i.test(html), 'page has an injected iframe tag');
    assert.ok(!/<[^>]*\son(error|load)=/i.test(html), 'page has an injected event handler');
}

function idFromResponse(json) {
    assert.match(json.id, /^[A-Za-z0-9]+$/);
    return json.id;
}

// --- /api/sign ---------------------------------------------------------------

test('valid signature is stored and the page shows the key fingerprint', async () => {
    const env = makeEnv();
    const s = await newSigner();
    const text = 'Hello from the extension';
    const email = 'someone@example.com';
    const sig = b64url(await s.sign(text, email));

    const res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text, email, key: s.key, sig });
    assert.equal(res.status, 201);
    const json = await res.json();
    const id = idFromResponse(json);
    assert.equal(json.keyFingerprint, s.fingerprint);
    assert.equal(json.shortlink, `https://vch.sh/${id}`);

    const page = await call(env, `https://vouch-protocol.com/v/${id}`);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.ok(html.includes(`Key <span class="hash">${s.fingerprint}</span>`));
    assert.ok(html.includes('Name given by the signer (not checked)'));
    assert.ok(html.includes('someone@example.com'));
    assert.ok(!html.includes('Verified Signature'));

    const api = await (await call(env, `https://api.vouch-protocol.com/verify/${id}`)).json();
    assert.equal(api.signatureChecked, true);
    assert.equal(api.text, text);
    assert.equal(api.keyFingerprint, s.fingerprint);
});

test('hex key and signature are accepted, email is optional', async () => {
    const env = makeEnv();
    const s = await newSigner();
    const text = 'no email here';
    const sigHex = Buffer.from(await s.sign(text, null)).toString('hex');
    const res = await postJson(env, 'https://vouch-protocol.com/api/sign', { text, key: s.keyHex, sig: sigHex });
    assert.equal(res.status, 201);
    const id = idFromResponse(await res.json());
    const html = await (await call(env, `https://vouch-protocol.com/v/${id}`)).text();
    assert.ok(html.includes(s.fingerprint));
    assert.ok(!html.includes('Name given by the signer'));
});

test('forged signatures are refused and nothing is stored', async () => {
    const env = makeEnv();
    const s = await newSigner();
    const other = await newSigner();
    const text = 'I approve wire transfer #991';
    const email = 'ceo@bank.example';
    const good = await s.sign(text, email);

    const cases = [
        { text, email, key: s.key, sig: 'y' }, // junk signature
        { text, email, key: 'x', sig: b64url(good) }, // junk key
        { text, email, key: other.key, sig: b64url(good) }, // wrong key
        { text: text + '!', email, key: s.key, sig: b64url(good) }, // changed text
        { text, email: 'other@bank.example', key: s.key, sig: b64url(good) }, // changed email
        { text, email, key: s.key, sig: b64url(new Uint8Array(64)) }, // zero signature
        { text, email, key: s.key, sig: b64url(Uint8Array.from(good, (b, i) => (i === 5 ? b ^ 1 : b))) }, // flipped bit
        { text: 123, email, key: s.key, sig: b64url(good) }, // wrong type
        { email, key: s.key, sig: b64url(good) }, // missing text
    ];
    for (const body of cases) {
        const res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', body);
        assert.equal(res.status, 400, JSON.stringify(body).slice(0, 80));
    }
    assert.equal(env.SIGNATURES.map.size, 0);
});

test('invalid JSON and oversized bodies are refused', async () => {
    const env = makeEnv();
    let res = await call(env, 'https://api.vouch-protocol.com/api/sign', { method: 'POST', body: '{not json' });
    assert.equal(res.status, 400);
    res = await call(env, 'https://api.vouch-protocol.com/api/sign', { method: 'POST', body: 'x'.repeat(300 * 1024) });
    assert.equal(res.status, 413);
});

// --- HTML escaping and CSP ---------------------------------------------------

test('XSS payloads in every signed field render escaped', async () => {
    const env = makeEnv();
    const s = await newSigner();
    for (const payload of XSS) {
        const text = `before ${payload} after`;
        const email = `x${payload}@example.com`.replace(/\s/g, '');
        const sig = b64url(await s.sign(text, email));
        const res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text, email, key: s.key, sig });
        assert.equal(res.status, 201);
        const id = (await res.json()).id;
        const html = await (await call(env, `https://vouch-protocol.com/v/${id}`)).text();
        assertNoRawMarkup(html);
        assert.ok(html.includes('&lt;'));
    }
});

test('legacy stored records with markup in every field render escaped and unchecked', async () => {
    const env = makeEnv();
    const p = XSS[0] + XSS[1];
    await env.SIGNATURES.put('abc123', JSON.stringify({
        text: p, email: p, key: p, sig: p, created: p, expiresAt: p, tier: p,
    }));
    const res = await call(env, 'https://vouch-protocol.com/v/abc123');
    assert.equal(res.status, 200);
    const html = await res.text();
    assertNoRawMarkup(html);
    assert.ok(html.includes('Signature Does Not Match'));
    assert.ok(html.includes('tier-free'));
    const api = await (await call(env, 'https://vouch-protocol.com/api/verify/abc123')).json();
    assert.equal(api.signatureChecked, false);
});

test('paper fields with markup render escaped (records written directly to KV)', async () => {
    const env = makeEnv();
    const p = XSS.join('');
    await env.SIGNATURES.put('paper:legacy1', JSON.stringify({
        id: p, sha256: p, author: p, signer: p, title: `\\title{${p}}`, registered: p,
    }));
    const res = await call(env, 'https://vouch-protocol.com/v/legacy1');
    assert.equal(res.status, 200);
    assertNoRawMarkup(await res.text());
});

test('not-found pages escape the id and HTML pages carry a strict CSP', async () => {
    const env = makeEnv();
    for (const url of ['https://vouch-protocol.com/v/doesnotexist', 'https://vouch-protocol.com/v/abc123']) {
        if (url.endsWith('abc123')) {
            const s = await newSigner();
            const sig = b64url(await s.sign('t', 'a@b.co'));
            await env.SIGNATURES.put('abc123', JSON.stringify({ text: 't', email: 'a@b.co', key: s.key, sig, created: new Date().toISOString(), tier: 'free' }));
        }
        const res = await call(env, url);
        const csp = res.headers.get('Content-Security-Policy');
        assert.ok(csp, 'CSP header missing');
        assert.match(csp, /default-src 'none'/);
        assert.match(csp, /script-src 'none'/);
        assert.match(csp, /frame-ancestors 'none'/);
        assert.ok(!/unsafe-inline/.test(csp));
        assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
        const html = await res.text();
        assert.ok(!/<script/i.test(html));
        // The style hash in the CSP matches the inline style block.
        const style = html.match(/<style>([\s\S]*?)<\/style>/)[1];
        const hash = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(style))).toString('base64');
        assert.ok(csp.includes(`'sha256-${hash}'`));
    }
});

test('Edge users get the Edge store link without inline script', async () => {
    const env = makeEnv();
    const s = await newSigner();
    const sig = b64url(await s.sign('t', null));
    const r = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text: 't', key: s.key, sig });
    const id = (await r.json()).id;
    const edge = await (await call(env, `https://vouch-protocol.com/v/${id}`, { headers: { 'User-Agent': 'Edg/120.0' } })).text();
    assert.ok(edge.includes('microsoftedge.microsoft.com'));
    const chrome = await (await call(env, `https://vouch-protocol.com/v/${id}`, { headers: { 'User-Agent': 'Chrome/120' } })).text();
    assert.ok(chrome.includes('chrome.google.com/webstore'));
});

// --- Paper registration -------------------------------------------------------

const HASH = 'a'.repeat(64);

test('paper registration validates types and lengths', async () => {
    const env = makeEnv();
    const url = 'https://api.vouch-protocol.com/api/paper/register';
    const bad = [
        { sha256: '<img src=x onerror=alert(1)>', author: 'A', signer: 'S' },
        { sha256: 'a'.repeat(63), author: 'A', signer: 'S' },
        { sha256: 'g'.repeat(64), author: 'A', signer: 'S' },
        { sha256: HASH, author: 42, signer: 'S' },
        { sha256: HASH, author: 'A', signer: ['S'] },
        { sha256: HASH, author: 'A'.repeat(201), signer: 'S' },
        { sha256: HASH, author: 'A\nB', signer: 'S' },
        { sha256: HASH, author: 'A', signer: 'S', title: 'T'.repeat(501) },
        { sha256: HASH, author: 'A', signer: 'S', title: { x: 1 } },
        { sha256: HASH, author: 'A', signer: 'S', signature: '<b>' },
        { sha256: HASH, author: 'A', signer: 'S', id: '../x' },
        { author: 'A', signer: 'S' },
    ];
    for (const body of bad) {
        const res = await postJson(env, url, body);
        assert.equal(res.status, 400, JSON.stringify(body).slice(0, 80));
    }
    assert.equal(env.SIGNATURES.map.size, 0);
});

test('paper registration stores only validated fields and the page escapes them', async () => {
    const env = makeEnv();
    const res = await postJson(env, 'https://api.vouch-protocol.com/api/paper/register', {
        sha256: HASH.toUpperCase(),
        author: XSS[0],
        signer: XSS[1],
        title: XSS[2],
        signature: 'abc_DEF-123=',
        extra: '<script>x</script>',
        tier: 'pro',
        verified: true,
    });
    assert.equal(res.status, 201);
    const id = idFromResponse(await res.json());
    const stored = JSON.parse(env.SIGNATURES.map.get(`paper:${id}`));
    assert.equal(stored.sha256, HASH);
    assert.equal(stored.tier, 'free');
    assert.equal(stored.extra, undefined);
    assert.ok(!env.SIGNATURES.map.has(`paper:${id} `));

    const page = await call(env, `https://vouch-protocol.com/v/${id}`);
    assert.equal(page.status, 200);
    const html = await page.text();
    assertNoRawMarkup(html);
    assert.ok(html.includes('Registered Paper'));
    assert.ok(!html.includes('Verified Paper'));
    assert.ok(html.includes('have not been checked'));

    const api = await (await call(env, `https://api.vouch-protocol.com/paper/verify/${id}`)).json();
    assert.equal(api.verified, false);
});

test('custom paper IDs need the API key; an unchecked Vouch-Token does not grant them', async () => {
    const env = makeEnv({ PRO_API_KEYS: 'k1,k2' });
    const url = 'https://api.vouch-protocol.com/api/paper/register';
    const body = { sha256: HASH, author: 'A', signer: 'github:rampyg', id: 'arxiv-9' };
    const forgedToken = ['e30', Buffer.from(JSON.stringify({ iss: 'github:rampyg' })).toString('base64url'), 'sig'].join('.');

    let res = await postJson(env, url, body);
    assert.equal(res.status, 402);
    res = await postJson(env, url, body, { 'Vouch-Token': forgedToken });
    assert.equal(res.status, 402);
    res = await postJson(env, url, body, { 'X-Vouch-API-Key': 'wrong' });
    assert.equal(res.status, 402);
    res = await postJson(env, url, body, { 'X-Vouch-API-Key': 'k2' });
    assert.equal(res.status, 201);
    assert.ok(env.SIGNATURES.map.has('paper:arxiv-9'));
    res = await postJson(env, url, body, { 'X-Vouch-API-Key': 'k2' });
    assert.equal(res.status, 409);
    // A Vouch-Token next to a wrong API key still does not help.
    res = await postJson(env, url, { ...body, id: 'arxiv-10' }, { 'Vouch-Token': forgedToken, 'X-Vouch-API-Key': 'wrong' });
    assert.equal(res.status, 402);
    // API-key registrations are pro tier but not project-marked: shown as registered only.
    const stored = JSON.parse(env.SIGNATURES.map.get('paper:arxiv-9'));
    assert.equal(stored.tier, 'pro');
    assert.equal(stored.source, undefined);
    const html = await (await call(env, 'https://vouch-protocol.com/v/arxiv-9')).text();
    assert.ok(html.includes('Registered Paper'));
    assert.ok(!html.includes('Verified Paper'));
});

test('a registrant cannot set source on a paper', async () => {
    const env = makeEnv({ PRO_API_KEYS: 'k1' });
    const res = await postJson(env, 'https://api.vouch-protocol.com/api/paper/register',
        { sha256: HASH, author: 'A', signer: 'S', source: 'project', verified: true }, { 'X-Vouch-API-Key': 'k1' });
    assert.equal(res.status, 201);
    const id = (await res.json()).id;
    assert.equal(JSON.parse(env.SIGNATURES.map.get(`paper:${id}`)).source, undefined);
    const api = await (await call(env, `https://api.vouch-protocol.com/paper/verify/${id}`)).json();
    assert.equal(api.verified, false);
});

test('only papers marked source project show as verified', async () => {
    const env = makeEnv();
    const base = { sha256: HASH, author: 'Ramprasad Gaddam', signer: 'github:rampyg', title: 'Vouch Protocol', registered: '2026-01-20T00:00:00Z' };
    await env.SIGNATURES.put('paper:legacy-plain', JSON.stringify({ ...base, id: 'legacy-plain' }));
    await env.SIGNATURES.put('paper:legacy-pro', JSON.stringify({ ...base, id: 'legacy-pro', tier: 'pro', type: 'article' }));
    await env.SIGNATURES.put('paper:legacy-free', JSON.stringify({ ...base, id: 'legacy-free', tier: 'free' }));
    await env.SIGNATURES.put('paper:legacy-other', JSON.stringify({ ...base, id: 'legacy-other', source: 'registrant' }));
    await env.SIGNATURES.put('paper:arxiv-1', JSON.stringify({ ...base, id: 'arxiv-1', tier: 'pro', source: 'project' }));

    for (const id of ['legacy-plain', 'legacy-pro', 'legacy-free', 'legacy-other']) {
        const res = await call(env, `https://vouch-protocol.com/v/${id}`);
        assert.equal(res.status, 200, id);
        const html = await res.text();
        assert.ok(html.includes('Registered Paper'), id);
        assert.ok(!html.includes('Verified Paper'), id);
        assert.ok(html.includes('have not been checked'), id);
        const api = await (await call(env, `https://api.vouch-protocol.com/paper/verify/${id}`)).json();
        assert.equal(api.verified, false, id);
    }

    const html = await (await call(env, 'https://vouch-protocol.com/v/arxiv-1')).text();
    assert.ok(html.includes('Verified Paper'));
    assert.ok(!html.includes('have not been checked'));
    const api = await (await call(env, 'https://api.vouch-protocol.com/paper/verify/arxiv-1')).json();
    assert.equal(api.verified, true);
    const redirect = await call(env, 'https://vch.sh/arxiv-1', { redirect: 'manual' });
    assert.equal(redirect.status, 301);
    assert.equal(redirect.headers.get('Location'), 'https://vouch-protocol.com/v/arxiv-1');
});

// --- CORS ----------------------------------------------------------------------

test('CORS answers only project origins', async () => {
    const env = makeEnv();
    const allowed = [
        'https://vouch-protocol.com',
        'https://www.vouch-protocol.org',
        'https://vouch-protocol.org',
        'https://vch.sh',
        'https://api.vouch-protocol.com',
        'chrome-extension://geeolhekompbmeheekaaaefiecafhhfb',
        'chrome-extension://pmplohfpimnakaokhonojcgbdppbnjak',
    ];
    const refused = [
        'https://evil.example',
        'https://vouch-protocol.com.evil.example',
        'https://evilvouch-protocol.com',
        'http://vouch-protocol.com',
        'https://vouch-protocol.com:8443',
        'null',
        'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    ];
    for (const origin of allowed) {
        const pre = await call(env, 'https://api.vouch-protocol.com/api/sign', {
            method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': 'POST' },
        });
        assert.equal(pre.status, 204, origin);
        assert.equal(pre.headers.get('Access-Control-Allow-Origin'), origin);
        const get = await call(env, 'https://api.vouch-protocol.com/health', { headers: { Origin: origin } });
        assert.equal(get.headers.get('Access-Control-Allow-Origin'), origin);
    }
    for (const origin of refused) {
        const pre = await call(env, 'https://api.vouch-protocol.com/api/sign', {
            method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': 'POST' },
        });
        assert.equal(pre.status, 403, origin);
        assert.equal(pre.headers.get('Access-Control-Allow-Origin'), null);
        const get = await call(env, 'https://api.vouch-protocol.com/health', { headers: { Origin: origin } });
        assert.equal(get.headers.get('Access-Control-Allow-Origin'), null, origin);
    }
    // No wildcard anywhere, including the C2PA routes.
    for (const url of ['https://vouch-protocol.com/.well-known/c2pa-trust-list', 'https://vouch-protocol.com/api/v1/c2pa/crl', 'https://api.vouch-protocol.com/nope']) {
        const res = await call(env, url, { headers: { Origin: 'https://evil.example' } });
        assert.notEqual(res.headers.get('Access-Control-Allow-Origin'), '*');
    }
});

test('writes from a foreign web origin are refused; CLI calls without Origin work', async () => {
    const env = makeEnv();
    const s = await newSigner();
    const sig = b64url(await s.sign('hi', null));
    let res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text: 'hi', key: s.key, sig }, { Origin: 'https://evil.example' });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), null);
    res = await postJson(env, 'https://api.vouch-protocol.com/api/paper/register', { sha256: HASH, author: 'A', signer: 'S' }, { Origin: 'https://evil.example' });
    assert.equal(res.status, 403);
    assert.equal(env.SIGNATURES.map.size, 0);

    res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text: 'hi', key: s.key, sig });
    assert.equal(res.status, 201);
    res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text: 'hi', key: s.key, sig }, { Origin: 'chrome-extension://geeolhekompbmeheekaaaefiecafhhfb' });
    assert.equal(res.status, 201);
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), 'chrome-extension://geeolhekompbmeheekaaaefiecafhhfb');
});

// --- Short IDs ------------------------------------------------------------------

test('short IDs come from crypto.getRandomValues, not Math.random', async () => {
    const env = makeEnv();
    const s = await newSigner();
    const sig = b64url(await s.sign('x', null));
    const realRandom = Math.random;
    const realGrv = crypto.getRandomValues.bind(crypto);
    let grvCalls = 0;
    Math.random = () => { throw new Error('Math.random used'); };
    crypto.getRandomValues = (arr) => { grvCalls++; return realGrv(arr); };
    const ids = new Set();
    try {
        for (let i = 0; i < 50; i++) {
            const res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text: 'x', key: s.key, sig });
            assert.equal(res.status, 201);
            const id = (await res.json()).id;
            assert.match(id, /^[A-Za-z0-9]{10}$/);
            ids.add(id);
        }
    } finally {
        Math.random = realRandom;
        delete crypto.getRandomValues;
        if (typeof crypto.getRandomValues !== 'function') crypto.getRandomValues = realGrv;
    }
    assert.ok(grvCalls >= 50);
    assert.equal(ids.size, 50);
});

test('existing short IDs stay readable', async () => {
    const env = makeEnv();
    await env.SIGNATURES.put('Ab3xY9', JSON.stringify({ text: 't', email: 'e@x.co', key: 'k', sig: 's', created: '2026-01-15T00:00:00Z', tier: 'free' }));
    assert.equal((await call(env, 'https://vouch-protocol.com/v/Ab3xY9')).status, 200);
    assert.equal((await call(env, 'https://api.vouch-protocol.com/verify/Ab3xY9')).status, 200);
    assert.equal((await call(env, 'https://vouch-protocol.com/api/verify/Ab3xY9')).status, 200);
    const r = await call(env, 'https://vch.sh/Ab3xY9', { redirect: 'manual' });
    assert.equal(r.headers.get('Location'), 'https://vouch-protocol.com/v/Ab3xY9');
    const legacy = await call(env, 'https://v.vouch-protocol.com/p/Ab3xY9', { redirect: 'manual' });
    assert.equal(legacy.headers.get('Location'), 'https://vch.sh/Ab3xY9');
});

// --- Rate limit -----------------------------------------------------------------

test('write routes are rate limited per IP', async () => {
    const env = makeEnv({ WRITE_RATE_LIMIT_PER_HOUR: '3' });
    const s = await newSigner();
    const sig = b64url(await s.sign('x', null));
    const statuses = [];
    for (let i = 0; i < 5; i++) {
        const res = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text: 'x', key: s.key, sig }, { 'CF-Connecting-IP': '203.0.113.7' });
        statuses.push(res.status);
    }
    assert.deepEqual(statuses, [201, 201, 201, 429, 429]);
    const other = await postJson(env, 'https://api.vouch-protocol.com/api/sign', { text: 'x', key: s.key, sig }, { 'CF-Connecting-IP': '203.0.113.8' });
    assert.equal(other.status, 201);
    assert.ok(![...env.SIGNATURES.map.keys()].some((k) => k.includes('203.0.113')));
    // Rate-limit keys cannot be read through the public routes.
    const rlKey = [...env.SIGNATURES.map.keys()].find((k) => k.startsWith('rl:'));
    const res = await call(env, `https://vouch-protocol.com/v/${encodeURIComponent(rlKey)}`);
    assert.notEqual(res.status, 200);
});
