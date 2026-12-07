/**
 * Settings given to a Verifier when it is built: an explicitly empty map of
 * trusted roots trusts no starting point, the same as passing one per call.
 */

import * as crypto from 'crypto';

import { Signer, Verifier, encodeEd25519Public } from '../src';

function party(): { did: string; signer: Signer } {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return { did, signer: new Signer({ privateKey: jwk as never, did }) };
}

const INTENT = { action: 'read', target: 'api.example', resource: 'db/x' };

describe('a Verifier built with an empty trusted root map', () => {
  it('trusts no starting point', async () => {
    const p = party();
    const cred = await p.signer.sign({ intent: INTENT });
    const opts = { replayStore: false as const, requirePinnedDidKey: false };
    expect((await new Verifier().checkVouchCredential(cred, opts)).isValid).toBe(true);
    const perCall = await new Verifier().checkVouchCredential(cred, {
      ...opts,
      trustedRoots: {},
    });
    expect(perCall.isValid).toBe(false);
    const built = await new Verifier({ trustedRoots: {} }).checkVouchCredential(cred, opts);
    expect(built.isValid).toBe(false);
    expect(built.error).toBe(perCall.error);
  });
});
