// The short-link service treats every record the same: a random short ID for
// every signature and every paper, the same expiry for every signature, and
// no request header or body field that changes either.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import worker from '../src/worker.js';

class MemoryKV {
  constructor() {
    this.items = new Map();
  }
  async get(key) {
    return this.items.has(key) ? this.items.get(key).value : null;
  }
  async put(key, value, options = {}) {
    this.items.set(key, { value, options });
  }
}

const env = () => ({ SIGNATURES: new MemoryKV(), FREE_TIER_EXPIRY_DAYS: '365' });

function post(path, body, headers = {}) {
  return new Request(`https://vouch-protocol.com${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

// A signature the Worker accepts: Ed25519 over the text and the name, the
// way the browser extension signs.
async function signedRecord(text = 'hello', email = 'a@example.com') {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const msg = new TextEncoder().encode(`${text}\n---\nBy: ${email}`);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, msg));
  return { text, email, key: Buffer.from(raw).toString('base64url'), sig: Buffer.from(sig).toString('base64url') };
}
const paper = { sha256: 'a'.repeat(64), author: 'A. Author', signer: 'did:web:example.com' };

test('every signature gets a random short ID and the same expiry', async () => {
  const e = env();
  for (const headers of [{}, { 'X-Vouch-API-Key': 'anything' }, { 'Vouch-Credential': 'x' }]) {
    const res = await worker.fetch(post('/api/sign', await signedRecord(), headers), e);
    assert.equal(res.status, 201);
    const out = await res.json();
    assert.match(out.id, /^[a-zA-Z0-9]{6,12}$/);
    assert.ok(out.expiresAt, 'every signature expires');
    const stored = e.SIGNATURES.items.get(out.id);
    assert.equal(stored.options.expirationTtl, 365 * 24 * 60 * 60);
    assert.equal('tier' in JSON.parse(stored.value), false);
  }
});

test('every paper gets a random short ID, a requested ID is not used', async () => {
  const e = env();
  for (const headers of [{}, { 'X-Vouch-API-Key': 'anything' }, { 'Vouch-Credential': 'x' }]) {
    const res = await worker.fetch(post('/api/paper/register', { ...paper, id: 'my-custom-id' }, headers), e);
    assert.equal(res.status, 201);
    const out = await res.json();
    assert.notEqual(out.id, 'my-custom-id');
    assert.match(out.id, /^[a-zA-Z0-9]{6,12}$/);
    const stored = JSON.parse(await e.SIGNATURES.get(`paper:${out.id}`));
    assert.equal('tier' in stored, false);
    assert.equal('verifiedSigner' in stored, false);
  }
  assert.equal(await e.SIGNATURES.get('paper:my-custom-id'), null);
});

test('a registered paper can be read back by its ID', async () => {
  const e = env();
  const { id } = await (await worker.fetch(post('/api/paper/register', paper), e)).json();
  const res = await worker.fetch(new Request(`https://vouch-protocol.com/api/paper/verify/${id}`), e);
  assert.equal(res.status, 200);
});

test('a signature page has no tier badge', async () => {
  const e = env();
  const { id } = await (await worker.fetch(post('/api/sign', await signedRecord()), e)).json();
  const res = await worker.fetch(new Request(`https://vouch-protocol.com/v/${id}`), e);
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.equal(html.includes('tier-badge'), false);
  assert.equal(/\bpro\b/i.test(html.replace(/protocol/gi, '')), false);
});

test('missing fields are refused', async () => {
  const res = await worker.fetch(post('/api/paper/register', { sha256: 'x' }), env());
  assert.equal(res.status, 400);
});
