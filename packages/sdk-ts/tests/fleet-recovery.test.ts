/**
 * Tests for cross-device identity (fleet) and root recovery (Shamir) in the
 * TypeScript SDK. Mirrors the Python tests/test_fleet.py and test_recovery.py.
 */

import * as crypto from 'crypto';
import * as dns from 'dns';

import {
  AgentIdentity,
  DeviceRegistry,
  Signer,
  Verifier,
  combineShares,
  enrollDevice,
  generateIdentity,
  recoverIdentity,
  splitIdentity,
  splitSecret,
  verifyDelegatedChain,
} from '../src';

// The roots here are did:web names nobody publishes: their documents are
// looked for (a pinned key does not stop that) and are not found, at once.
beforeEach(() => {
  vi.spyOn(dns.promises, 'lookup').mockRejectedValue(Object.assign(new Error('offline'), { code: 'ENOTFOUND' }));
});
afterEach(() => {
  vi.restoreAllMocks();
});

async function rootAndDevice() {
  const root = await AgentIdentity.create('root.example', { persist: false });
  const device = await AgentIdentity.create(undefined, { persist: false }); // did:key
  return { root, device };
}

async function signedChain(root: AgentIdentity, device: AgentIdentity) {
  const grant = await enrollDevice(root, {
    deviceDid: device.did,
    action: 'charge',
    target: 'api.bank',
    resource: 'https://api.bank/invoices',
  });
  const action = await device.sign({
    action: 'charge',
    target: 'api.bank',
    resource: 'https://api.bank/invoices/42',
    parentCredential: grant,
  });
  return { grant, action };
}

describe('fleet: per-device delegation', () => {
  test('enroll and verify chain', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    const result = await verifyDelegatedChain([grant, action], {
      trustedRoot: { [root.did]: root.publicKeyJwk },
    });
    expect(result.ok).toBe(true);
    expect(result.rootDid).toBe(root.did);
    expect(result.leaf?.issuer).toBe(device.did);
  });

  test('untrusted root rejected', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    const result = await verifyDelegatedChain([grant, action], { trustedRoot: {} });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain('trustedRoot');
  });

  test('wrong device issuer rejected', async () => {
    const { root, device } = await rootAndDevice();
    const grant = await enrollDevice(root, {
      deviceDid: device.did,
      action: 'charge',
      target: 'api.bank',
      resource: 'https://api.bank/invoices',
    });
    const impostor = await AgentIdentity.create(undefined, { persist: false });
    // The signer refuses to chain under a grant naming someone else ...
    await expect(
      impostor.sign({
        action: 'charge',
        target: 'api.bank',
        resource: 'https://api.bank/invoices/42',
        parentCredential: grant,
      })
    ).rejects.toThrow(/delegatee/);
    // ... and the verifier rejects the impostor's credential presented after it.
    const action = await impostor.sign({
      action: 'charge',
      target: 'api.bank',
      resource: 'https://api.bank/invoices/42',
    });
    const result = await verifyDelegatedChain([grant, action], {
      trustedRoot: { [root.did]: root.publicKeyJwk },
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain('delegatee');
  });

  test('tampered action rejected', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    (action.credentialSubject.intent as Record<string, unknown>).resource =
      'https://api.bank/invoices/evil';
    const result = await verifyDelegatedChain([grant, action], {
      trustedRoot: { [root.did]: root.publicKeyJwk },
    });
    expect(result.ok).toBe(false);
  });

  test('leaf intent policy', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    const roots = { [root.did]: root.publicKeyJwk };
    expect((await verifyDelegatedChain([grant, action], { trustedRoot: roots, requireAction: 'charge' })).ok).toBe(true);
    expect((await verifyDelegatedChain([grant, action], { trustedRoot: roots, requireAction: 'refund' })).ok).toBe(false);
  });

  test('the leaf is accepted once', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    const roots = { [root.did]: root.publicKeyJwk };
    expect((await verifyDelegatedChain([grant, action], { trustedRoot: roots })).ok).toBe(true);
    const again = await verifyDelegatedChain([grant, action], { trustedRoot: roots });
    expect(again.ok).toBe(false);
    expect(again.reason).toBe('this credential was already used');
  });

  test('a refused chain does not use up its leaf', async () => {
    const { root, device } = await rootAndDevice();
    const someoneElse = await AgentIdentity.create(undefined, { persist: false });
    const scope = { action: 'charge', target: 'api.bank', resource: 'https://api.bank/invoices' };
    const grant = await enrollDevice(root, { deviceDid: device.did, ...scope });
    const wrongGrant = await enrollDevice(root, { deviceDid: someoneElse.did, ...scope });
    const action = await device.sign({ action: 'charge', target: 'api.bank', resource: 'https://api.bank/invoices/42' });
    const roots = { [root.did]: root.publicKeyJwk };
    // Refused on the link check, and on a leaf policy check: neither marks the leaf.
    const wrong = await verifyDelegatedChain([wrongGrant, action], { trustedRoot: roots });
    expect(wrong.ok).toBe(false);
    expect(wrong.reason).toContain('delegatee');
    expect((await verifyDelegatedChain([grant, action], { trustedRoot: roots, requireAction: 'refund' })).ok).toBe(false);
    expect((await verifyDelegatedChain([grant, action], { trustedRoot: roots })).ok).toBe(true);
  });

  test('an unusable replayStore value is an error', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    const opts = { trustedRoot: { [root.did]: root.publicKeyJwk }, replayStore: 0 as unknown as false };
    await expect(verifyDelegatedChain([grant, action], opts)).rejects.toThrow(TypeError);
  });
});

describe('fleet: device revocation', () => {
  test('revoked device DID rejected', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    const roots = { [root.did]: root.publicKeyJwk };
    // The same action is checked twice here, so the replay store is off.
    expect((await verifyDelegatedChain([grant, action], { trustedRoot: roots, replayStore: false })).ok).toBe(true);
    const result = await verifyDelegatedChain([grant, action], {
      trustedRoot: roots,
      revoked: new Set([device.did]),
      replayStore: false,
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain('revoked');
  });

  test('DeviceRegistry enroll and revoke', async () => {
    const { root, device } = await rootAndDevice();
    const { grant, action } = await signedChain(root, device);
    const roots = { [root.did]: root.publicKeyJwk };
    const registry = new DeviceRegistry();
    registry.enroll(device.did, grant);
    expect(registry.activeDevices()).toEqual([device.did]);
    const opts = { trustedRoot: roots, revoked: registry.isRevoked, replayStore: false as const };
    expect((await verifyDelegatedChain([grant, action], opts)).ok).toBe(true);
    registry.revoke(device.did);
    expect(registry.activeDevices()).toEqual([]);
    const after = await verifyDelegatedChain([grant, action], opts);
    expect(after.ok).toBe(false);
    expect(after.reason).toContain('revoked');
  });
});

describe('recovery: Shamir', () => {
  test('split and combine round-trip', () => {
    const secret = crypto.randomBytes(32);
    const shares = splitSecret(new Uint8Array(secret), { threshold: 3, shares: 5 });
    expect(shares.length).toBe(5);
    expect(Buffer.from(combineShares(shares.slice(0, 3))).equals(secret)).toBe(true);
    expect(Buffer.from(combineShares([shares[0], shares[2], shares[4]])).equals(secret)).toBe(true);
  });

  test('below threshold does not reveal', () => {
    const secret = crypto.randomBytes(32);
    const shares = splitSecret(new Uint8Array(secret), { threshold: 3, shares: 5 });
    expect(Buffer.from(combineShares(shares.slice(0, 2))).equals(secret)).toBe(false);
  });

  test('split and recover identity signs identically', async () => {
    const keys = await generateIdentity('root.example');
    const shares = splitIdentity(keys, { threshold: 2, shares: 3 });
    expect(shares.length).toBe(3);
    const recovered = recoverIdentity(shares.slice(0, 2), { did: keys.did! });
    expect(recovered.did).toBe(keys.did);
    expect(recovered.publicKeyJwk).toBe(keys.publicKeyJwk);
    // The recovered key is the original: a credential it signs verifies against
    // the ORIGINAL public key.
    const signer = new Signer({ privateKey: recovered.privateKeyJwk, did: keys.did! });
    const cred = await signer.sign({ action: 'read', target: 't', resource: 'https://x/y' });
    const { valid } = await Verifier.verify(cred, keys.publicKeyJwk);
    expect(valid).toBe(true);
  });

  test('invalid parameters throw', () => {
    expect(() => splitSecret(new Uint8Array(), { threshold: 2, shares: 3 })).toThrow();
    expect(() => splitSecret(new Uint8Array([1]), { threshold: 1, shares: 3 })).toThrow();
    expect(() => splitSecret(new Uint8Array([1]), { threshold: 4, shares: 3 })).toThrow();
  });
});
