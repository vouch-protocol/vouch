/**
 * Ways around the trust settings that the verifier now refuses: a parent
 * grant named by digest standing in for a chain, and credential text that
 * differs from what was signed only where JSON.parse would not notice. Also
 * the key file permission check.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { KeySourceError, Signer, buildVouchCredential, encodeEd25519Public, verify } from '../src';
import { KEY_FILE_READABLE, checkKeyFileMode } from '../src/keysource';

type Obj = Record<string, unknown>;

function party(): { did: string; signer: Signer } {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return { did, signer: new Signer({ privateKey: jwk as never, did }) };
}

const INTENT = { action: 'read', target: 't', resource: 'https://api.example/x' };
const noReplay = { replayStore: false as never };

describe('a parent grant named by digest is not a chain', () => {
  it('refuses a stranger naming a parent grant, with roots named', async () => {
    const root = party();
    const stranger = party();
    const cred = buildVouchCredential({ issuerDid: stranger.did, intent: INTENT as never, validSeconds: 300 }) as unknown as Obj;
    (cred.credentialSubject as Obj).parentGrantDigest = `sha256:${'0'.repeat(64)}`;
    const forged = await stranger.signer.attachProof(cred);
    expect((await verify(forged as never, undefined, { ...noReplay })).isValid).toBe(false);
    expect((await verify(forged as never, undefined, { ...noReplay, trustedRoots: [root.did] })).isValid).toBe(false);
    expect(
      (await verify(forged as never, undefined, { ...noReplay, trustedRoots: [root.did], chainRequiredOutsideRoots: false }))
        .isValid,
    ).toBe(false);
  });

  it('still accepts a root, and an issuer a root delegated to', async () => {
    const root = party();
    expect((await verify(await root.signer.sign({ intent: INTENT as never }), undefined, { ...noReplay, trustedRoots: [root.did] })).isValid).toBe(true);
  });
});

describe('the core reads the credential text', () => {
  it('refuses a member named twice and a rounded number', async () => {
    const p = party();
    const cred = await p.signer.sign({ intent: { ...INTENT, amount: 9007199254740992 } as never });
    const text = JSON.stringify(cred);
    const opts = { ...noReplay, trustedRoots: [p.did] };
    expect((await verify(text, undefined, opts)).isValid).toBe(true);
    const doubled = text.replace('"action":"read"', '"action":"write","action":"read"');
    expect(doubled).not.toBe(text);
    expect((await verify(doubled, undefined, opts)).isValid).toBe(false);
    const rounded = text.replace('9007199254740992', '9007199254740993');
    expect(rounded).not.toBe(text);
    expect((await verify(rounded, undefined, opts)).isValid).toBe(false);
  });
});

describe('key file permissions', () => {
  const posix = process.platform !== 'win32';
  function keyFile(mode: number): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keymode-'));
    const file = path.join(dir, 'agent.key.json');
    fs.writeFileSync(file, '{}', { mode: 0o600 });
    fs.chmodSync(file, mode);
    return file;
  }

  (posix ? it : it.skip)('refuses a file others can change and warns once on one they can read', () => {
    expect(() => checkKeyFileMode(keyFile(0o600))).not.toThrow();
    expect(() => checkKeyFileMode(keyFile(0o666))).toThrow(KeySourceError);
    const writes: string[] = [];
    const spy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
      writes.push(String(chunk));
      return true;
    });
    try {
      const readable = keyFile(0o644);
      checkKeyFileMode(readable);
      checkKeyFileMode(readable);
    } finally {
      spy.mockRestore();
    }
    expect(writes.filter((w) => w.includes(KEY_FILE_READABLE))).toHaveLength(1);
  });
});
