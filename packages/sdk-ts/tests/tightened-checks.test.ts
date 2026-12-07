/**
 * Checks tightened in this release, through the public TypeScript API.
 */

import * as crypto from 'crypto';

import { Signer, Verifier, encodeEd25519Public } from '../src';

type Obj = Record<string, unknown>;

const INTENT = { action: 'read', target: 't', resource: 'https://api.example/x' };

function signer(): Signer {
  const jwk = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return new Signer({ privateKey: jwk as never, did });
}

describe('credential text', () => {
  it('a structure check refuses text that names a member twice', async () => {
    const cred = (await signer().sign({ intent: INTENT })) as unknown as Obj;
    const text = JSON.stringify(cred);
    expect(Verifier.checkStructureOnly(text).isValid).toBe(true);
    const doubled = text.replace('"action":"read"', '"action":"delete","action":"read"');
    expect(doubled).not.toBe(text);
    expect(Verifier.checkStructureOnly(doubled).isValid).toBe(false);
  });
});
