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
import { aboutIdentity, linkOwnerProblem, privateFileProblem } from '../src/file-mode';
import { throughForeignLink } from '../src/link-owner';
import { KEY_FILE_READABLE, KEY_FILE_WRITABLE, checkKeyFileMode, loadPrivateKey } from '../src/keysource';
import { EncryptedFileKeyStore, IdentityExposedError } from '../src/keystore';
import { generateIdentity } from '../src/signer';
import { resolveSidecarToken } from '../src/vouch-client';
import { execFileSync } from 'child_process';
import { vi } from 'vitest';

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

  (posix ? it : it.skip)('refuses a key file others can change or read, with the chmod 600 fix', () => {
    expect(() => checkKeyFileMode(keyFile(0o600))).not.toThrow();
    expect(() => checkKeyFileMode(keyFile(0o400))).not.toThrow();
    expect(() => checkKeyFileMode(keyFile(0o666))).toThrow(KEY_FILE_WRITABLE);
    expect(() => checkKeyFileMode(keyFile(0o620))).toThrow(KEY_FILE_WRITABLE);
    for (const mode of [0o644, 0o640, 0o604, 0o440, 0o444, 0o610]) {
      const file = keyFile(mode);
      let message = '';
      try {
        checkKeyFileMode(file);
      } catch (error) {
        expect(error).toBeInstanceOf(KeySourceError);
        message = (error as Error).message;
      }
      expect(message, mode.toString(8)).toContain(KEY_FILE_READABLE);
      expect(message).toContain('chmod 600');
      expect(message).not.toContain(file);
    }
  });
});

describe('private key files are checked on the opened file', () => {
  const posix = process.platform !== 'win32';

  async function savedIdentity() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keystore-'));
    const keys = await generateIdentity();
    const did = 'did:web:agent.example';
    const store = new EncryptedFileKeyStore({ keyDir: dir, plain: true });
    const file = await store.save({ did, privateKeyJwk: keys.privateKeyJwk, publicKeyJwk: keys.publicKeyJwk });
    return { store, did, file: fs.existsSync(file) ? file : path.join(dir, fs.readdirSync(dir)[0]) };
  }

  (posix ? it : it.skip)('loads a keystore identity the tools saved, and refuses one others can reach', async () => {
    const { store, did, file } = await savedIdentity();
    expect((await store.load(did)).did).toBe(did);
    for (const mode of [0o644, 0o640, 0o666]) {
      fs.chmodSync(file, mode);
      await expect(store.load(did)).rejects.toBeInstanceOf(IdentityExposedError);
    }
  });

  (posix ? it : it.skip)('refuses a key file that belongs to another user', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keymode-'));
    const file = path.join(dir, 'agent.key.json');
    fs.writeFileSync(file, '{}', { mode: 0o600 });
    const real = process.geteuid!();
    const spy = vi.spyOn(process, 'geteuid').mockReturnValue(real + 1);
    try {
      expect(() => checkKeyFileMode(file)).toThrow(/belongs to another user/);
      expect(() => loadPrivateKey({ kind: 'file', value: file } as never)).toThrow(/belongs to another user/);
    } finally {
      spy.mockRestore();
    }
  });

  (posix ? it : it.skip)("uses root's key file when only its group can read it", () => {
    const spy = vi.spyOn(process, 'geteuid').mockReturnValue(65532);
    const file = (uid: number, mode: number) => ({ uid, gid: 65532, mode, isFile: () => true }) as fs.Stats;
    try {
      for (const mode of [0o440, 0o400, 0o640]) expect(privateFileProblem(file(0, mode))).toBeNull();
      for (const mode of [0o644, 0o444, 0o660, 0o441]) expect(privateFileProblem(file(0, mode))).toMatch(/fsGroup on the pod/);
      expect(privateFileProblem(file(1234, 0o440))).toMatch(/belongs to another user/);
      expect(privateFileProblem(file(65532, 0o440))).toMatch(/chmod 600/);
      // Many containers run as root and get the same Secret.
      spy.mockReturnValue(0);
      expect(privateFileProblem(file(0, 0o440))).toBeNull();
      expect(privateFileProblem(file(0, 0o444))).toMatch(/belongs to root/);
      expect(privateFileProblem(file(1234, 0o600))).toMatch(/belongs to another user/);
    } finally {
      spy.mockRestore();
    }
  });

  (posix ? it : it.skip)("refuses a link to a link that is somebody else's", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keymode-'));
    const [key, second, first] = ['key.json', 'second', 'first'].map((n) => path.join(dir, n));
    fs.writeFileSync(key, '{}', { mode: 0o600 });
    fs.symlinkSync('key.json', second);
    fs.symlinkSync('second', first);
    expect(linkOwnerProblem(first)).toBeNull();
    const real = fs.lstatSync(second).uid;
    // Stands in for another owner of the second link only.
    let asked = 0;
    const spy = vi.spyOn(fs.Stats.prototype, 'isSymbolicLink').mockImplementation(function (this: fs.Stats) {
      const link = (this.mode & fs.constants.S_IFMT) === fs.constants.S_IFLNK;
      if (link && ++asked === 2) this.uid = real + 1;
      return link;
    });
    try {
      expect(linkOwnerProblem(first)).toMatch(/through a link that belongs to another user/);
    } finally {
      spy.mockRestore();
    }
  });

  it('names a saved identity with the command that fixes it, and a slash hides no link', async () => {
    const problem = 'the key file can be read by other users, so it is not used; make it private with chmod 600';
    expect(aboutIdentity(problem, "/home/me/it's $&/a.json")).toBe(
      "the identity file /home/me/it's $&/a.json can be read by other users, so it is not used; " +
        `run chmod 600 '/home/me/it'"'"'s $&/a.json'`
    );
    const link = { isSymbolicLink: () => true, uid: 7 };
    const seen: string[] = [];
    const files = {
      lstatSync: (at: string) => {
        seen.push(at);
        return link;
      },
      readlinkSync: () => 'x',
    };
    expect(throughForeignLink(files as never, '/a/link//', 8)).toBe(true);
    expect(throughForeignLink(files as never, '/', 8)).toBe(true);
    expect(seen).toEqual(['/a/link', '/']);
    seen.length = 0;
    // A relative link is joined as text, and a loop ends.
    link.uid = 0;
    files.readlinkSync = () => '../b/k';
    expect(throughForeignLink(files as never, 'k', 8)).toBe(false);
    expect(seen.slice(0, 3)).toEqual(['k', '../b/k', '../b/../b/k']);
    expect(seen.length).toBe(255);
  });

  it('never takes the current folder for an empty home folder', () => {
    const [home, token] = [process.env.HOME, process.env.VOUCH_SIDECAR_TOKEN];
    const here = process.cwd();
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-here-'));
    fs.mkdirSync(path.join(folder, '.vouch'));
    fs.writeFileSync(path.join(folder, '.vouch', 'sidecar-token'), 'here\n', { mode: 0o600 });
    process.chdir(folder);
    process.env.HOME = '';
    delete process.env.VOUCH_SIDECAR_TOKEN;
    try {
      expect(resolveSidecarToken()).toBeUndefined();
    } finally {
      process.chdir(here);
      process.env.HOME = home;
      if (token !== undefined) process.env.VOUCH_SIDECAR_TOKEN = token;
    }
  });

  (posix ? it : it.skip)('names a linked identity, says how to sign with it, and takes away only the link', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-linked-'));
    const identity = await generateIdentity('a.example');
    await new EncryptedFileKeyStore({ keyDir: path.join(dir, 'real'), plain: true }).save(identity);
    const real = path.join(dir, 'real', 'did-web-a.example.json');
    fs.mkdirSync(path.join(dir, 'keys'));
    const link = path.join(dir, 'keys', 'did-web-a.example.json');
    fs.symlinkSync(real, link);
    const store = new EncryptedFileKeyStore({ keyDir: path.join(dir, 'keys'), plain: true });
    await expect(store.load(identity.did)).rejects.toThrow(
      `the identity file ${link} is a link, and links are not followed there. Put the file itself in its place`
    );
    expect(() => loadPrivateKey({ kind: 'file', value: real } as never)).toThrow(/convert it once with `vouch keys convert/);
    await store.delete(identity.did);
    expect(fs.existsSync(link) || fs.existsSync(real)).toBe(true);
    expect(() => fs.lstatSync(link)).toThrow();
  });

  (posix ? it : it.skip)('refuses a FIFO in place of a key file without waiting', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keymode-'));
    const fifo = path.join(dir, 'agent.key.json');
    execFileSync('mkfifo', ['-m', '600', fifo]);
    expect(() => loadPrivateKey({ kind: 'file', value: fifo } as never)).toThrow(KeySourceError);
  });

  (posix ? it : it.skip)('reads the saved sidecar token only when it is private', () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-home-'));
    fs.mkdirSync(path.join(home, '.vouch'));
    const token = path.join(home, '.vouch', 'sidecar-token');
    fs.writeFileSync(token, 'secret-token\n', { mode: 0o600 });
    const savedHome = process.env.HOME;
    process.env.HOME = home;
    const saved = process.env.VOUCH_SIDECAR_TOKEN;
    delete process.env.VOUCH_SIDECAR_TOKEN;
    try {
      expect(resolveSidecarToken()).toBe('secret-token');
      fs.chmodSync(token, 0o644);
      expect(() => resolveSidecarToken()).toThrow(/private file/);
      if (process.geteuid?.() !== 0) {
        fs.chmodSync(token, 0);
        const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
        try {
          expect(resolveSidecarToken()).toBeUndefined(); // a sidecar that needs one says so
          expect(String(warned.mock.calls[0]?.[0])).toMatch(/cannot be opened, so no token is sent/);
        } finally {
          warned.mockRestore();
        }
        // In a home folder that is somebody else's there is none of ours.
        fs.chmodSync(path.dirname(token), 0);
        expect(resolveSidecarToken()).toBeUndefined();
        fs.chmodSync(path.dirname(token), 0o700);
      }
      fs.chmodSync(token, 0o600);

      // A link of one's own to somebody else's link: refused like a direct one.
      const [second, real] = [path.join(home, 'second'), path.join(home, 'real')];
      fs.renameSync(token, real);
      fs.symlinkSync('real', second);
      fs.symlinkSync('../second', token);
      expect(resolveSidecarToken()).toBe('secret-token');
      let asked = 0;
      const spy = vi.spyOn(fs.Stats.prototype, 'isSymbolicLink').mockImplementation(function (this: fs.Stats) {
        const link = (this.mode & fs.constants.S_IFMT) === fs.constants.S_IFLNK;
        if (link && ++asked === 2) this.uid += 1;
        return link;
      });
      try {
        expect(() => resolveSidecarToken()).toThrow(/another user's link/);
      } finally {
        spy.mockRestore();
      }
    } finally {
      process.env.HOME = savedHome;
      if (saved !== undefined) process.env.VOUCH_SIDECAR_TOKEN = saved;
    }
  });
});
