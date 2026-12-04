/**
 * Robot-to-robot handshake tests (TypeScript). Mirrors the Python
 * tests/test_robot_handshake_blackbox_passport.py handshake cases: a full
 * HELLO/ACCEPT/CONFIRM exchange with scope intersection, plus trust-policy and
 * nonce-mismatch rejection.
 */

import * as crypto from 'crypto';

import {
  Signer,
  generateIdentity,
  TrustPolicy,
  buildHello,
  buildAccept,
  verifyAccept,
  buildConfirm,
  verifyConfirm,
} from '../src';

async function robot(domain: string) {
  const keys = await generateIdentity(domain);
  const signer = new Signer({ privateKey: keys.privateKeyJwk, did: `did:web:${domain}` });
  const pub = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
  return { signer, pub, did: `did:web:${domain}` };
}

describe('robot-to-robot handshake', () => {
  it('completes a bounded-trust handshake with scope intersection', async () => {
    const a = await robot('a.example.com');
    const b = await robot('b.example.com');
    const policyB = new TrustPolicy({ trustedDomains: ['a.example.com'] });

    const hello = await buildHello(a.signer, {
      proposedScope: ['lift', 'move', 'weld'],
      peerDid: b.did,
    });
    const accept = await buildAccept(b.signer, {
      hello,
      helloKeys: { [a.did]: a.pub },
      policy: policyB,
      offeredScope: ['move', 'weld', 'paint'],
    });

    const { ok, session } = verifyAccept(accept, { [b.did]: b.pub }, { hello, expectedNonce: hello.nonce as string });
    expect(ok).toBe(true);
    expect(session!.scope).toEqual(['move', 'weld']); // intersection, sorted

    const confirm = await buildConfirm(a.signer, { session: session! });
    expect(
      verifyConfirm(confirm, { [a.did]: a.pub }, { accept })
    ).toBe(true);
  });

  it('rejects an initiator outside the trust policy', async () => {
    const a = await robot('evil.example.com');
    const b = await robot('b.example.com');
    const policyB = new TrustPolicy({ trustedDomains: ['good.example.com'] });
    const hello = await buildHello(a.signer, { proposedScope: ['move'] });
    await expect(
      buildAccept(b.signer, { hello, helloKeys: { [a.did]: a.pub }, policy: policyB, offeredScope: ['move'] })
    ).rejects.toThrow();
  });

  it('rejects a nonce mismatch on accept', async () => {
    const a = await robot('a.example.com');
    const b = await robot('b.example.com');
    const policyB = new TrustPolicy({ acceptUnknown: true });
    const hello = await buildHello(a.signer, { proposedScope: ['move'] });
    const accept = await buildAccept(b.signer, {
      hello,
      helloKeys: { [a.did]: a.pub },
      policy: policyB,
      offeredScope: ['move'],
    });
    expect(
      verifyAccept(accept, { [b.did]: b.pub }, { hello, expectedNonce: 'wrong-nonce', policy: policyB }).ok
    ).toBe(false);
  });

  it('binds every message to the DID in its from field', async () => {
    const a = await robot('a.example.com');
    const b = await robot('b.example.com');
    const open = new TrustPolicy({ acceptUnknown: true });
    const hello = await buildHello(a.signer, { proposedScope: ['move'], peerDid: b.did });
    // A HELLO claiming another sender is refused even when the key verifies the signature.
    const forged = { ...hello, from: 'did:web:someone-else.example.com' };
    await expect(
      buildAccept(b.signer, { hello: forged, helloKeys: () => a.pub, policy: open, offeredScope: ['move'] })
    ).rejects.toThrow();
    // A bare key never verifies a did:web sender.
    await expect(
      buildAccept(b.signer, { hello, helloKeys: a.pub, policy: open, offeredScope: ['move'] })
    ).rejects.toThrow();
    // A HELLO addressed to another node, or a stale one, is refused.
    const other = await buildHello(a.signer, { proposedScope: ['move'], peerDid: 'did:web:c.example.com' });
    await expect(
      buildAccept(b.signer, { hello: other, helloKeys: { [a.did]: a.pub }, policy: open, offeredScope: ['move'] })
    ).rejects.toThrow();
    await expect(
      buildAccept(b.signer, {
        hello,
        helloKeys: { [a.did]: a.pub },
        policy: open,
        offeredScope: ['move'],
        now: new Date(Date.now() + 3600_000),
      })
    ).rejects.toThrow();
    // The ACCEPT is checked against the HELLO A sent.
    const accept = await buildAccept(b.signer, { hello, helloKeys: { [a.did]: a.pub }, policy: open, offeredScope: ['move'] });
    expect(verifyAccept(accept, { [b.did]: b.pub }, { hello: other }).ok).toBe(false);
    const { session } = verifyAccept(accept, { [b.did]: b.pub }, { hello });
    expect(session).toBeDefined();
    // A CONFIRM that names another session, or an expired session, is refused.
    const wrong = await buildConfirm(a.signer, { session: { ...session!, sessionId: 'urn:uuid:other' } });
    expect(verifyConfirm(wrong, { [a.did]: a.pub }, { accept })).toBe(false);
    await expect(
      buildConfirm(a.signer, { session: { ...session!, validUntil: '2020-01-01T00:00:00Z' } })
    ).rejects.toThrow();
  });
});
