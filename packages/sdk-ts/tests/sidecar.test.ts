/**
 * The TypeScript sidecar's startup rules and its HTTP transport: which
 * identity it signs as, what it refuses to start with, the body limit, the
 * Host-header guard on a real socket, the token, logs, and a clean stop.
 *
 * The per-request contract is checked against the Python sidecar in
 * sidecar-parity.test.ts.
 */

import { spawn, spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { PassThrough } from 'stream';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { EncryptedFileKeyStore } from '../src/keystore';
import { encodeEd25519Public } from '../src/multikey';
import { generateIdentity } from '../src/signer';
import { resolveIdentity } from '../src/sidecar/identity';
import { askPassphraseOnTerminal, buildSidecar, main, parseArgs, type SidecarArgs } from '../src/sidecar/run';
import {
  checkExposure,
  createSidecarServer,
  isLoopbackHost,
  loadAllowlist,
  MAX_BODY_BYTES,
  parseDuration,
  Sidecar,
  SidecarError,
  validityWindow,
} from '../src/sidecar/server';

const FIXTURES = path.join(__dirname, 'fixtures', 'keystore');
const PY = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-identity.json'), 'utf8')) as {
  passphrase: string;
  main: { did: string; ed25519_seed_hex: string; mldsa44_public_key: string; private_key_jwk: string };
};
const PY_DID = PY.main.did;
const SEED_HEX = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const INTENT = { action: 'read.file', target: 'report', resource: 'https://api.example.com/r/1' };

let home: string;
let keyDir: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-sidecar-'));
  keyDir = path.join(home, '.vouch', 'keys');
  fs.mkdirSync(keyDir, { recursive: true });
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

function place(name: string, did: string): string {
  const file = new EncryptedFileKeyStore({ keyDir }).filename(did);
  fs.copyFileSync(path.join(FIXTURES, name), file);
  return file;
}

function args(argv: string[] = [], env: NodeJS.ProcessEnv = {}): SidecarArgs {
  return parseArgs(argv, env);
}

async function build(argv: string[] = [], env: NodeJS.ProcessEnv = {}, ask?: (did: string) => Promise<string>) {
  return buildSidecar(args(argv, env), {
    env,
    keystoreDir: keyDir,
    askPassphrase: ask ?? (async () => ''),
  });
}

async function startupError(argv: string[] = [], env: NodeJS.ProcessEnv = {}, ask?: (did: string) => Promise<string>): Promise<string> {
  try {
    await build(argv, env, ask);
  } catch (e) {
    return (e as Error).message;
  }
  throw new Error('the sidecar started');
}

// The Go sidecar's advice, word for word (go-sidecar/cmd/vouch-sidecar/server.go).
const GO_ADVICE_TS =
  'this identity has no saved post-quantum key. Upgrade the Python package ' +
  '(pip install -U vouch-protocol), then run `vouch init --did did:web:typescript.example ' +
  '--add-post-quantum-key`: it keeps your key and adds the post-quantum one';

const NO_KEY =
  'no signing key found: create an identity with `vouch init`, ' +
  'or pass --key <file>. For local testing, --did did:web:localhost --dev uses a throwaway key';

// ---------------------------------------------------------------------------
// Which identity
// ---------------------------------------------------------------------------

describe('finding the identity', () => {
  it('uses the only identity in the keystore with no flags', async () => {
    place('python-unlocked.json', PY_DID);
    const sidecar = await build();
    expect(sidecar.did).toBe(PY_DID);
    expect(sidecar.keySource).toBe('keystore');
    expect(sidecar.postQuantum).toBe('saved');
    expect(sidecar.postQuantumPublicKeyMultibase).toBe(PY.main.mldsa44_public_key);
  });

  it('asks which one when there are several', async () => {
    place('python-unlocked.json', PY_DID);
    place('ts-unlocked.json', 'did:web:typescript.example');
    expect(await startupError()).toBe(
      `several identities found (did:web:python.example, did:web:typescript.example): choose one with --did`
    );
    expect((await build(['--did', 'did:web:typescript.example'])).did).toBe('did:web:typescript.example');
  });

  it('takes the identity from VOUCH_DID when --did is not given, as the Python sidecar does', async () => {
    place('python-unlocked.json', PY_DID);
    place('ts-unlocked.json', 'did:web:typescript.example');
    const sidecar = await build([], { VOUCH_DID: 'did:web:typescript.example' });
    expect(sidecar.did).toBe('did:web:typescript.example');
    expect(sidecar.keySource).toBe('keystore');
    // --did wins over VOUCH_DID.
    expect((await build(['--did', PY_DID], { VOUCH_DID: 'did:web:typescript.example' })).did).toBe(PY_DID);
    // A VOUCH_DID with no saved identity is refused, never swapped for another.
    expect(await startupError([], { VOUCH_DID: 'did:web:nobody.example' })).toBe(
      'no signing key for did:web:nobody.example: create it with `vouch init`, or pass --key <file>. ' +
      'For local testing, --dev uses a throwaway key'
    );
    // It also names the DID of VOUCH_ED25519_SEED.
    const seeded = await build([], { VOUCH_DID: 'did:web:seed.example', VOUCH_ED25519_SEED: SEED_HEX });
    expect(seeded.did).toBe('did:web:seed.example');
    expect(seeded.keySource).toBe('environment');
  });

  it('does not start without a key, with the message the Go sidecar gives', async () => {
    expect(await startupError()).toBe(NO_KEY);
    expect(await startupError(['--did', 'did:web:nobody.example'])).toBe(
      'no signing key for did:web:nobody.example: create it with `vouch init`, or pass --key <file>. ' +
      'For local testing, --dev uses a throwaway key'
    );
  });

  it('never falls back to a random key', async () => {
    fs.writeFileSync(path.join(keyDir, 'did-web-agent.example.json'), '{"broken"');
    // A damaged file is reported as damaged, never as a missing key.
    expect(await startupError(['--did', 'did:web:agent.example'])).toBe(
      'the identity for did:web:agent.example is damaged: identity file is damaged: it is not valid JSON'
    );
  });

  it('does not use a file that names another DID', async () => {
    // "did-web-python.example" maps to the same file name as did:web:python.example.
    place('python-unlocked.json', PY_DID);
    expect(await startupError(['--did', 'did-web-python.example'])).toBe(
      'the keystore file for did-web-python.example names a different identity'
    );
  });

  it('opens a locked identity with the passphrase from the environment', async () => {
    place('python-locked.json', PY_DID);
    const env: NodeJS.ProcessEnv = { VOUCH_KEY_PASSPHRASE: PY.passphrase };
    const sidecar = await build([], env);
    expect(sidecar.did).toBe(PY_DID);
    expect(sidecar.postQuantum).toBe('saved');
    expect(env.VOUCH_KEY_PASSPHRASE).toBeUndefined();
  });

  it('opens a locked identity with VOUCH_KEY_PASSWORD, the same setting', async () => {
    place('python-locked.json', PY_DID);
    const env: NodeJS.ProcessEnv = { VOUCH_KEY_PASSWORD: PY.passphrase };
    const sidecar = await build([], env);
    expect(sidecar.did).toBe(PY_DID);
    expect(env.VOUCH_KEY_PASSWORD).toBeUndefined();
    // VOUCH_KEY_PASSPHRASE wins when both are set.
    expect(
      await startupError([], { VOUCH_KEY_PASSPHRASE: 'wrong', VOUCH_KEY_PASSWORD: PY.passphrase })
    ).toBe(`wrong passphrase for ${PY_DID}`);
  });

  it('asks for the passphrase on a terminal, and says how when it cannot', async () => {
    place('python-locked.json', PY_DID);
    const asked: string[] = [];
    const sidecar = await build([], {}, async (did) => {
      asked.push(did);
      return PY.passphrase;
    });
    expect(asked).toEqual([PY_DID]);
    expect(sidecar.did).toBe(PY_DID);
    expect(await startupError()).toBe(
      `the identity for ${PY_DID} is locked with a passphrase. Run the sidecar in a terminal ` +
      'to be asked for it, or set VOUCH_KEY_PASSPHRASE'
    );
  });

  it('refuses a wrong passphrase', async () => {
    place('python-locked.json', PY_DID);
    expect(await startupError([], { VOUCH_KEY_PASSPHRASE: 'wrong' })).toBe(`wrong passphrase for ${PY_DID}`);
    expect(await startupError([], {}, async () => 'wrong')).toBe(`wrong passphrase for ${PY_DID}`);
  });

  it('refuses a passphrase for an identity that is not locked', async () => {
    place('python-unlocked.json', PY_DID);
    expect(await startupError([], { VOUCH_KEY_PASSPHRASE: 'pw' })).toMatch(
      `the identity file for ${PY_DID} is not locked, but a passphrase was given`
    );
  });

  it('refuses a damaged identity and leaves it as it is', async () => {
    const file = place('python-unlocked.json', PY_DID);
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    data.keys[0].private_key_sha256 = '00'.repeat(32);
    fs.writeFileSync(file, JSON.stringify(data));
    const before = fs.readFileSync(file);
    expect(await startupError()).toBe(
      `the identity for ${PY_DID} is damaged: identity file is damaged: its ML-DSA-44 key cannot be read`
    );
    expect(fs.readFileSync(file)).toEqual(before);
  });

  it('leaves identities in the earlier TypeScript layout out, and says how to convert them', async () => {
    const legacy = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'legacy-ts-identity.json'), 'utf8'));
    place('legacy-ts-locked.json', legacy.did);
    const advice =
      `the identity for ${legacy.did} is saved in the earlier layout of the TypeScript keystore, which ` +
      `the sidecars do not read. Convert it once with new EncryptedFileKeyStore({ password }).migrate('${legacy.did}') ` +
      'from @vouch-protocol-official/sdk, which keeps the key, then start the sidecar again';
    expect(await startupError([], { VOUCH_KEY_PASSPHRASE: legacy.passphrase })).toBe(advice);
    expect(await startupError(['--did', legacy.did], { VOUCH_KEY_PASSPHRASE: legacy.passphrase })).toBe(advice);
    // It does not change which identity is picked when one is saved in the
    // current layout, as the Python and Go sidecars see it.
    place('python-unlocked.json', PY_DID);
    expect((await build()).did).toBe(PY_DID);
    // After the conversion it is used.
    await new EncryptedFileKeyStore({ keyDir, password: legacy.passphrase }).migrate(legacy.did);
    const sidecar = await build(['--did', legacy.did], { VOUCH_KEY_PASSPHRASE: legacy.passphrase });
    expect(sidecar.did).toBe(legacy.did);
  });
});

describe('a key file', () => {
  function writeKey(content: unknown): string {
    const file = path.join(home, 'key.json');
    fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content));
    return file;
  }
  const jwk = JSON.parse(PY.main.private_key_jwk);

  it('may be an identity file, which names its DID and carries its post-quantum key', async () => {
    const file = path.join(FIXTURES, 'python-unlocked.json');
    const sidecar = await build(['--key', file]);
    expect(sidecar.did).toBe(PY_DID);
    expect(sidecar.keySource).toBe('key file');
    expect(sidecar.postQuantum).toBe('saved');
    expect(await startupError(['--key', file, '--did', 'did:web:other.example'])).toBe(
      `the key file is for ${PY_DID}, but --did is did:web:other.example`
    );
  });

  it('may be a bare JWK, which needs --did', async () => {
    const file = writeKey(jwk);
    expect(await startupError(['--key', file])).toBe('--did is required: this key file does not name an identity');
    const sidecar = await build(['--key', file, '--did', 'did:web:bare.example']);
    expect(sidecar.did).toBe('did:web:bare.example');
    expect(sidecar.postQuantum).toBe('none');
  });

  it('is refused when it is locked, broken, or not an Ed25519 key', async () => {
    expect(await startupError(['--key', path.join(FIXTURES, 'python-locked.json')])).toBe(
      'the key file is locked with a passphrase. Keep it in the keystore and start the sidecar ' +
      'with --did, which asks for the passphrase'
    );
    expect(await startupError(['--key', writeKey('{')])).toBe(
      'the key file is damaged: identity file is damaged: it is not valid JSON'
    );
    expect(await startupError(['--key', writeKey('[1]')])).toBe(
      'the key file is damaged: identity file is damaged: it is not a JSON object'
    );
    expect(await startupError(['--key', path.join(home, 'missing.json')])).toBe(
      'cannot read the key file: No such file or directory'
    );
    expect(await startupError(['--key', writeKey({ kty: 'EC', crv: 'P-256', d: 'x' }), '--did', 'did:web:x'])).toBe(
      'the key must be an Ed25519 JWK (kty OKP, crv Ed25519)'
    );
    expect(await startupError(['--key', writeKey({ kty: 'OKP', crv: 'Ed25519' }), '--did', 'did:web:x'])).toBe(
      'the key has no private part (the JWK "d" member is missing)'
    );
    expect(await startupError(['--key', writeKey({ ...jwk, d: 'AAAA' }), '--did', 'did:web:x'])).toBe(
      'the private key must be 32 bytes, base64url-encoded'
    );
    expect(
      await startupError(['--key', writeKey({ ...jwk, x: 'A'.repeat(43) }), '--did', 'did:web:x'])
    ).toBe('the public key in the key file does not match its private key');
  });

  it('is refused when its post-quantum row is damaged', async () => {
    const data = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8'));
    data.keys.push(structuredClone(data.keys[0]));
    expect(await startupError(['--key', writeKey(data)])).toBe(
      'the key file is damaged: identity file is damaged: it holds two ML-DSA-44 keys'
    );
  });

  it('cannot be given together with an environment key', async () => {
    expect(await startupError(['--key', writeKey(jwk)], { VOUCH_ED25519_SEED: SEED_HEX })).toBe(
      'set only one of --key and VOUCH_ED25519_SEED'
    );
  });
});

describe('an environment key and --dev', () => {
  it('reads a 64-hex-character seed, needs --did, and never echoes a bad one', async () => {
    const env: NodeJS.ProcessEnv = { VOUCH_ED25519_SEED: SEED_HEX };
    expect(await startupError([], { ...env })).toBe('--did is required with VOUCH_ED25519_SEED');
    const sidecar = await build(['--did', 'did:web:env.example'], env);
    expect(sidecar.keySource).toBe('environment');
    expect(env.VOUCH_ED25519_SEED).toBeUndefined();
    for (const bad of ['abc', SEED_HEX + '00', 'zz'.repeat(32), Buffer.alloc(32).toString('base64')]) {
      const message = await startupError(['--did', 'did:web:env.example'], { VOUCH_ED25519_SEED: bad });
      expect(message).toBe('VOUCH_ED25519_SEED must be 64 hex characters');
      expect(message).not.toContain(bad);
    }
  });

  it('uses a fresh random key with --dev, and needs --did', async () => {
    expect(await startupError(['--dev'])).toBe('--did is required with --dev, for example --did did:web:localhost');
    const a = await build(['--dev', '--did', 'did:web:localhost']);
    const b = await build(['--dev', '--did', 'did:web:localhost']);
    expect(a.keySource).toBe('ephemeral');
    expect(a.postQuantum).toBe('per-run');
    expect(a.publicKeyMultibase).not.toBe(b.publicKeyMultibase);
  });

  it('prefers a configured key over --dev', async () => {
    const identity = await resolveIdentity({
      did: 'did:web:env.example',
      seedHex: SEED_HEX,
      dev: true,
      keystoreDir: keyDir,
    });
    expect(identity.source).toBe('environment');
  });
});

// ---------------------------------------------------------------------------
// Startup settings
// ---------------------------------------------------------------------------

describe('startup settings', () => {
  it('drops the secrets from the environment once read', async () => {
    const env: NodeJS.ProcessEnv = {
      VOUCH_ED25519_SEED: SEED_HEX,
      VOUCH_SIDECAR_TOKEN: 'tok',
      VOUCH_KEY_PASSPHRASE: 'pw',
      OTHER: 'kept',
    };
    await build(['--did', 'did:web:env.example'], env);
    expect(env).toEqual({ OTHER: 'kept' });
    // Even when startup then fails.
    const failing: NodeJS.ProcessEnv = { VOUCH_ED25519_SEED: 'bad', VOUCH_SIDECAR_TOKEN: 'tok' };
    await startupError(['--did', 'did:web:env.example'], failing);
    expect(failing).toEqual({});
  });

  it('listens on 127.0.0.1 unless told otherwise, and needs a token beyond loopback', async () => {
    expect(args().host).toBe('127.0.0.1');
    expect(args([], { VOUCH_SIDECAR_HOST: '0.0.0.0' }).host).toBe('0.0.0.0');
    expect(args([], { VOUCH_SIDECAR_HOST: '' }).host).toBe('127.0.0.1');
    expect(await startupError(['--host', '0.0.0.0', '--did', 'did:web:localhost', '--dev'])).toBe(
      "refusing to listen on '0.0.0.0' without VOUCH_SIDECAR_TOKEN: other machines could ask this " +
      'sidecar to sign. Set VOUCH_SIDECAR_TOKEN, or keep the default --host 127.0.0.1'
    );
    const shared = await build(['--host', '0.0.0.0', '--did', 'did:web:localhost', '--dev'], {
      VOUCH_SIDECAR_TOKEN: 'tok',
    });
    expect(shared.loopbackOnly).toBe(false);
    expect((await build(['--host', 'localhost', '--did', 'did:web:localhost', '--dev'])).loopbackOnly).toBe(true);
  });

  it('knows which addresses are loopback', () => {
    for (const host of ['localhost', 'LocalHost', '127.0.0.1', '127.255.0.9', '::1', '[::1]', '0:0:0:0:0:0:0:1', '::ffff:127.0.0.1']) {
      expect([host, isLoopbackHost(host)]).toEqual([host, true]);
    }
    for (const host of ['', '0.0.0.0', '::', '10.0.0.1', '128.0.0.1', '127.0.0.1.evil.example', 'localhost.', '::1%lo', '0127.0.0.1', 'evil.example']) {
      expect([host, isLoopbackHost(host)]).toEqual([host, false]);
    }
    expect(() => checkExposure('::1', '')).not.toThrow();
  });

  it('reads validity settings and refuses unusable ones', async () => {
    expect(parseDuration('90')).toBe(90);
    expect(parseDuration('90s')).toBe(90);
    expect(parseDuration('5m')).toBe(300);
    expect(parseDuration('1h30m')).toBe(5400);
    expect(() => parseDuration('5x')).toThrow("'5x' is not a duration. Use a form such as 30s, 5m or 1h");
    expect(() => parseDuration('-5m')).toThrow('is not a duration');
    expect(validityWindow('5m', '1h')).toEqual([300, 3600]);
    expect(() => validityWindow('0s', '1h')).toThrow('--default-validity must be at least one second, for example 5m');
    expect(() => validityWindow('2h', '1h')).toThrow(
      '--default-validity (2h) is longer than --max-validity (1h): raise the maximum or lower the default'
    );
    const env = { VOUCH_SIDECAR_DEFAULT_VALIDITY: '10m', VOUCH_SIDECAR_MAX_VALIDITY: '2h' };
    const sidecar = await build(['--did', 'did:web:localhost', '--dev'], env);
    expect([sidecar.defaultValidSeconds, sidecar.maxValidSeconds]).toEqual([600, 7200]);
    const flags = await build(['--did', 'did:web:localhost', '--dev', '--default-validity=2m', '--max-validity', '3m'], env);
    expect([flags.defaultValidSeconds, flags.maxValidSeconds]).toEqual([120, 180]);
  });

  it('reads the allow-list `vouch onboard` writes', async () => {
    const file = path.join(home, 'vouch-allowlist.json');
    const write = (doc: unknown) => fs.writeFileSync(file, typeof doc === 'string' ? doc : JSON.stringify(doc));
    write({ issuer: 'did:web:localhost', actions: [{ name: 'read.file' }, { name: '' }, { other: 1 }, 'x'] });
    expect([...loadAllowlist(file, 'did:web:localhost')]).toEqual(['read.file']);
    expect(() => loadAllowlist(file, 'did:web:other.example')).toThrow(
      `${file} is for did:web:localhost, but this sidecar signs as did:web:other.example`
    );
    write({ actions: [] });
    expect(() => loadAllowlist(file, 'did:web:localhost')).toThrow(`${file} names no actions`);
    write('{');
    expect(() => loadAllowlist(file, 'did:web:localhost')).toThrow(`${file} is not valid JSON`);
    write('[]');
    expect(() => loadAllowlist(file, 'did:web:localhost')).toThrow(`${file} is not an allow-list`);
    expect(() => loadAllowlist(path.join(home, 'none.json'), 'x')).toThrow(
      'cannot read the allow-list: No such file or directory'
    );
    write({ actions: [{ name: 'read.file' }] });
    const message = (text: string): string => {
      write(text);
      try {
        loadAllowlist(file, 'did:web:localhost');
        return 'read';
      } catch (e) {
        return (e as Error).message;
      }
    };
    // The same strict reading as identity files: depth first, whatever else is wrong.
    expect(message('{"actions": [{"name": "a"}], "x": ' + '['.repeat(64) + ']'.repeat(64) + '}')).toBe(
      `${file} cannot be used: it is nested too deeply (more than 64 levels)`
    );
    expect(message('{"actions": [{"name": "a"}], "x": ' + '['.repeat(63) + ']'.repeat(63) + '}')).toBe('read');
    expect(message('[' + '['.repeat(70) + ' NaN')).toBe(`${file} cannot be used: it is nested too deeply (more than 64 levels)`);
    // Before the text is decoded, too.
    fs.writeFileSync(file, Buffer.concat([Buffer.from('['.repeat(70)), Buffer.from([0xff])]));
    expect(() => loadAllowlist(file, 'did:web:localhost')).toThrow(
      `${file} cannot be used: it is nested too deeply (more than 64 levels)`
    );
    expect(message('{"actions": [{"name": "a"}], "n": ' + '9'.repeat(4301) + '}')).toBe(
      `${file} cannot be used: it holds a number that is too long`
    );
    expect(message('{"actions": [{"name": "a"}], "n": ' + '9'.repeat(4300) + '}')).toBe('read');
    for (const constant of ['NaN', 'Infinity', '-Infinity']) {
      expect(message(`{"actions": [{"name": "a"}], "n": ${constant}}`)).toBe(`${file} is not valid JSON`);
    }
    expect(message('﻿{"actions": [{"name": "a"}]}')).toBe(`${file} is not valid JSON`);
    fs.writeFileSync(file, Buffer.from([0x7b, 0xff, 0x7d]));
    expect(() => loadAllowlist(file, 'did:web:localhost')).toThrow(`${file} is not valid JSON`);
    // Exact member names only; entries that are not objects, and names that
    // are not text, are passed over.
    write('{"actions": [{"Name": "a"}, {"name": 5}, ["name", "b"], {"name": "c"}, null], "Issuer": "did:web:other"}');
    expect([...loadAllowlist(file, 'did:web:localhost')]).toEqual(['c']);
    write('{"actions": {"name": "a"}}');
    expect(() => loadAllowlist(file, 'did:web:localhost')).toThrow(`${file} names no actions`);
    // An issuer that is not text (null included) names no DID; an empty one is none.
    for (const issuer of [5, 1.5, true, false, 0, null, [], {}, ['did:web:localhost'], { id: 'did:web:localhost' }]) {
      write({ issuer, actions: [{ name: 'a' }] });
      expect(() => loadAllowlist(file, 'did:web:localhost')).toThrow(`${file} cannot be used: its issuer is not a DID`);
    }
    write({ issuer: '', actions: [{ name: 'a' }] });
    expect([...loadAllowlist(file, 'did:web:localhost')]).toEqual(['a']);
    write({ actions: [{ name: 'read.file' }] });
    const sidecar = await build(['--did', 'did:web:localhost', '--dev', '--allowlist', file]);
    const refused = sidecar.handle('POST', '/sign', { host: 'localhost', 'content-type': 'application/json' },
      Buffer.from(JSON.stringify({ intent: { ...INTENT, action: 'write.file' } })));
    expect(refused.status).toBe(403);
  });

  it('refuses --hybrid without a saved post-quantum key, with the advice the Go sidecar gives', async () => {
    place('ts-unlocked.json', 'did:web:typescript.example');
    const file = new EncryptedFileKeyStore({ keyDir }).filename('did:web:typescript.example');
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    delete data.keys;
    data.v = 1;
    fs.writeFileSync(file, JSON.stringify(data));
    expect(await startupError(['--hybrid'])).toBe(GO_ADVICE_TS);
    expect(await startupError(['--hybrid', '--did', 'did:web:env.example'], { VOUCH_ED25519_SEED: SEED_HEX })).toBe(
      '--hybrid needs a post-quantum key, and VOUCH_ED25519_SEED carries none. Use the identity ' +
      '`vouch init` saved instead, or pass its file with --key'
    );
    const bare = path.join(home, 'bare.json');
    fs.writeFileSync(bare, PY.main.private_key_jwk);
    expect(await startupError(['--hybrid', '--key', bare, '--did', 'did:web:bare.example'])).toBe(
      '--hybrid needs a post-quantum key, and this key file carries none. Pass an identity file ' +
      'from ~/.vouch/keys made by `vouch init` instead'
    );
    const identityFile = path.join(home, 'identity.json');
    fs.writeFileSync(identityFile, JSON.stringify(data));
    expect(await startupError(['--hybrid', '--key', identityFile])).toBe(GO_ADVICE_TS);
  });

  it('starts --hybrid with a saved key, or with --dev', async () => {
    place('python-unlocked.json', PY_DID);
    const saved = await build(['--hybrid']);
    expect(saved.hybrid).toBe(true);
    const dev = await build(['--hybrid', '--dev', '--did', 'did:web:localhost']);
    expect(dev.postQuantum).toBe('per-run');
    expect(dev.postQuantumPublicKeyMultibase).toMatch(/^z/);
  });

  it('refuses a command line it does not understand', () => {
    expect(() => parseArgs(['--nope'])).toThrow('unknown flag: --nope');
    expect(() => parseArgs(['extra'])).toThrow('unexpected argument: extra');
    expect(() => parseArgs(['--did'])).toThrow('--did needs a value');
    expect(() => parseArgs(['--port', 'x'])).toThrow('invalid --port value: x');
    expect(() => parseArgs(['--port', '70000'])).toThrow('invalid --port value: 70000');
    expect(() => parseArgs(['--dev=yes'])).toThrow('--dev takes no value');
    expect(parseArgs(['--port=0', '--verbose', '-h'])).toMatchObject({ port: 0, verbose: true, help: true });
  });

  it('asks for no passphrase when standard input is not a terminal', async () => {
    if (process.stdin.isTTY) return;
    expect(await askPassphraseOnTerminal('did:web:x')).toBe('');
  });
});

// ---------------------------------------------------------------------------
// HTTP transport
// ---------------------------------------------------------------------------

function devSidecar(extra: Partial<ConstructorParameters<typeof Sidecar>[0]> = {}, log?: string[]): Sidecar {
  return new Sidecar({
    did: 'did:web:localhost',
    seed: new Uint8Array(Buffer.from(SEED_HEX, 'hex')),
    keySource: 'ephemeral',
    log: log ? (line) => log.push(line) : undefined,
    ...extra,
  });
}

async function serve(sidecar: Sidecar): Promise<{ port: number; close: () => Promise<void> }> {
  const server = createSidecarServer(sidecar);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as net.AddressInfo;
  return { port, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

function request(
  port: number,
  opts: { method?: string; path?: string; headers?: Record<string, string>; body?: string }
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  // A body goes with its Content-Length: the sidecars refuse chunked bodies.
  const headers =
    opts.body === undefined ? opts.headers : { 'Content-Length': String(Buffer.byteLength(opts.body)), ...opts.headers };
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, method: opts.method ?? 'GET', path: opts.path ?? '/', headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      }
    );
    req.on('error', reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

/** Send raw bytes and read until the server closes or answers. */
function raw(port: number, text: string, waitMs = 2000): Promise<string> {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    let received = '';
    const done = () => {
      socket.destroy();
      resolve(received);
    };
    socket.on('data', (d) => {
      received += d.toString('utf8');
      if (received.includes('\r\n\r\n') && /Content-Length: (\d+)/i.test(received)) {
        const length = Number(/Content-Length: (\d+)/i.exec(received)![1]);
        if (received.length >= received.indexOf('\r\n\r\n') + 4 + length) done();
      }
    });
    socket.on('error', done);
    socket.on('close', done);
    socket.write(text);
    setTimeout(done, waitMs);
  });
}

describe('the HTTP server', () => {
  it('refuses a declared body over the limit without reading it', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      const answer = await raw(
        port,
        `POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${MAX_BODY_BYTES + 1}\r\n\r\n{`
      );
      expect(answer).toMatch(/^HTTP\/1\.1 413 /);
      expect(answer).toContain('\r\n\r\nthe request is too large\n');
    } finally {
      await close();
    }
  });

  it('refuses a chunked body, asking for a Content-Length', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      const chunk = 'x'.repeat(256 * 1024);
      let text = 'POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n';
      for (let i = 0; i < 5; i++) text += `${chunk.length.toString(16)}\r\n${chunk}\r\n`;
      const answer = await raw(port, text + '0\r\n\r\n');
      expect(answer).toMatch(/^HTTP\/1\.1 400 /);
      expect(answer).toContain('\r\n\r\ninvalid request: send the body with a Content-Length header\n');
    } finally {
      await close();
    }
  });

  it('answers only requests that name a loopback host', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      for (const host of ['evil.example', 'evil.example:8877', '127.0.0.1.evil.example']) {
        const res = await request(port, { path: '/pubkey', headers: { Host: host } });
        expect([host, res.status, res.body]).toEqual([host, 403, 'this sidecar only answers local requests\n']);
      }
      const ok = await request(port, { path: '/pubkey', headers: { Host: `localhost:${port}` } });
      expect(ok.status).toBe(200);
    } finally {
      await close();
    }
  });

  it('asks for the bearer token on the signing endpoints', async () => {
    const log: string[] = [];
    const { port, close } = await serve(devSidecar({ token: 's3cret-token-value', postQuantum: 'per-run' }, log));
    const body = JSON.stringify({ intent: { ...INTENT, resource: 'https://api.example.com/private/customer-8842' } });
    try {
      const denied = await request(port, {
        method: 'POST',
        path: '/sign',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wrong-guess' },
        body,
      });
      expect(denied.status).toBe(401);
      expect(denied.headers['www-authenticate']).toBe('Bearer');
      expect(denied.headers['x-content-type-options']).toBe('nosniff');
      expect(denied.headers['content-type']).toBe('text/plain; charset=utf-8');
      const signed = await request(port, {
        method: 'POST',
        path: '/sign/hybrid',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer s3cret-token-value' },
        body,
      });
      expect(signed.status).toBe(200);
      expect(signed.headers['content-type']).toBe('application/json');
      expect(JSON.parse(signed.body).proof).toHaveLength(2);
    } finally {
      await close();
    }
    // Logs are JSON lines that name the action and never carry secrets.
    const lines = log.map((l) => JSON.parse(l));
    expect(lines.map((l) => l.msg)).toEqual(['refused', 'signed']);
    expect(lines[0]).toMatchObject({ level: 'WARN', status: 401, reason: 'a valid bearer token is required' });
    expect(lines[1]).toMatchObject({ level: 'INFO', action: 'read.file', proof: 'eddsa-jcs-2022+mldsa44-jcs-2024' });
    for (const secret of ['s3cret-token-value', 'wrong-guess', 'customer-8842', '"d"', 'proofValue', SEED_HEX]) {
      expect(log.join('\n')).not.toContain(secret);
    }
  });

  it('clips a long action in the logs', () => {
    const log: string[] = [];
    devSidecar({}, log).handle('POST', '/sign', { host: 'localhost', 'content-type': 'application/json' },
      Buffer.from(JSON.stringify({ intent: { ...INTENT, action: 'a'.repeat(5000) } })));
    const line = JSON.parse(log[0]);
    expect(line.action).toHaveLength(128);
  });

  it('logs every request only when verbose', () => {
    const quiet: string[] = [];
    const loud: string[] = [];
    for (const [log, verbose] of [[quiet, false], [loud, true]] as const) {
      const s = devSidecar({ verbose }, log);
      s.handle('GET', '/health', { host: 'localhost' }, Buffer.alloc(0));
      s.handle('GET', '/pubkey', { host: 'localhost' }, Buffer.alloc(0));
    }
    expect(quiet).toEqual([]);
    expect(loud.map((l) => JSON.parse(l).msg)).toEqual(['request', 'request']);
  });

  it('reports the last signature on /health, and not a refused one', () => {
    const s = devSidecar();
    const health = () => JSON.parse(s.handle('GET', '/health', { host: 'localhost' }, Buffer.alloc(0)).body.toString());
    expect(health().lastSignedAt).toBeNull();
    s.handle('POST', '/sign', { host: 'localhost', 'content-type': 'application/json' }, Buffer.from('{}'));
    expect(health().lastSignedAt).toBeNull();
    s.handle('POST', '/sign', { host: 'localhost', 'content-type': 'application/json' }, Buffer.from(JSON.stringify({ intent: INTENT })));
    expect(health().lastSignedAt).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  });

  it('never returns private key material', () => {
    const s = devSidecar({ postQuantum: 'per-run', hybrid: true });
    for (const p of ['/health', '/did', '/pubkey', '/.well-known/did.json']) {
      const body = s.handle('GET', p, { host: 'localhost' }, Buffer.alloc(0)).body.toString();
      expect(body).not.toContain('"d"');
      expect(body.toLowerCase()).not.toContain('seed');
    }
  });
});

// ---------------------------------------------------------------------------
// The whole command
// ---------------------------------------------------------------------------

describe('running the command', () => {
  it('serves, logs its startup line, and stops cleanly', async () => {
    let stop!: () => void;
    const stopSignal = new Promise<void>((resolve) => (stop = resolve));
    const log: string[] = [];
    let port = 0;
    const running = main(['--did', 'did:web:localhost', '--dev', '--port', '0'], {
      env: {},
      keystoreDir: keyDir,
      log: (line) => log.push(line),
      stderr: () => undefined,
      stopSignal,
      onListening: (_server, p) => (port = p),
    });
    while (port === 0) await new Promise((r) => setTimeout(r, 10));
    const health = await request(port, { path: '/health', headers: { Host: '127.0.0.1' } });
    expect(JSON.parse(health.body)).toMatchObject({ status: 'operational', key: 'ephemeral', postQuantumKey: 'per-run' });
    stop();
    expect(await running).toBe(0);
    const lines = log.map((l) => JSON.parse(l));
    expect(lines[0]).toMatchObject({ msg: 'vouch-sidecar listening', address: `127.0.0.1:${port}`, did: 'did:web:localhost' });
    expect(lines[1]).toMatchObject({ level: 'WARN', msg: 'dev mode: using a random key for this run only' });
  });

  it('exits 1 with the message when it cannot start, and 2 for a bad command line', async () => {
    let err = '';
    expect(await main([], { env: {}, keystoreDir: keyDir, stderr: (t) => (err += t) })).toBe(1);
    expect(err).toBe(`vouch-sidecar-ts: ${NO_KEY}\n`);
    err = '';
    expect(await main(['--bogus'], { env: {}, stderr: (t) => (err += t) })).toBe(2);
    expect(err).toMatch(/^vouch-sidecar-ts: unknown flag: --bogus\nusage:/);
  });

  it('exits 1 when the port is taken', async () => {
    const blocker = net.createServer();
    await new Promise<void>((resolve) => blocker.listen(0, '127.0.0.1', resolve));
    const { port } = blocker.address() as net.AddressInfo;
    let err = '';
    try {
      const code = await main(['--did', 'did:web:localhost', '--dev', '--port', String(port)], {
        env: {},
        log: () => undefined,
        stderr: (t) => (err += t),
      });
      expect(code).toBe(1);
      expect(err).toContain(`cannot listen on 127.0.0.1:${port}`);
    } finally {
      blocker.close();
    }
  });

  it('stops on SIGTERM as a separate process', async () => {
    const cli = path.join(__dirname, '..', 'src', 'sidecar', 'cli.ts');
    const viteNode = path.join(__dirname, '..', 'node_modules', '.bin', 'vite-node');
    const child = spawn(viteNode, [cli, '--did', 'did:web:localhost', '--dev', '--port', '0'], {
      env: { ...process.env, HOME: home, VOUCH_SIDECAR_TOKEN: '' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no startup line: ${out}`)), 20_000);
      child.stdout.on('data', (d: Buffer) => {
        out += d.toString();
        if (out.includes('vouch-sidecar listening')) {
          clearTimeout(timer);
          resolve();
        }
      });
    });
    const port = Number(/"address": "127\.0\.0\.1:(\d+)"/.exec(out)![1]);
    expect((await request(port, { path: '/did', headers: { Host: '127.0.0.1' } })).status).toBe(200);
    const exited = new Promise<number | null>((resolve) => child.on('exit', (code) => resolve(code)));
    child.kill('SIGTERM');
    expect(await exited).toBe(0);
  }, 30_000);
});

// ---------------------------------------------------------------------------
// Settings other sidecars read, the --key reader, the passphrase prompt
// ---------------------------------------------------------------------------

describe('settings that belong to the other sidecars', () => {
  it('refuses the Python sidecar key setting instead of ignoring it', async () => {
    const message =
      'VOUCH_PRIVATE_KEY is read by the Python sidecar only; use --key, or ' +
      'VOUCH_ED25519_SEED with --did, here';
    const env: NodeJS.ProcessEnv = { VOUCH_PRIVATE_KEY: PY.main.private_key_jwk };
    expect(await startupError(['--did', 'did:web:localhost', '--dev'], env)).toBe(message);
    // The key is dropped from the environment either way.
    expect(env.VOUCH_PRIVATE_KEY).toBeUndefined();
    // With VOUCH_DID beside it, the same refusal.
    place('python-unlocked.json', PY_DID);
    expect(
      await startupError([], { VOUCH_PRIVATE_KEY: PY.main.private_key_jwk, VOUCH_DID: PY_DID })
    ).toBe(message);
  });

  it('refuses the key-service settings of the Python and Go sidecars', async () => {
    const message = '--kms and VOUCH_SIDECAR_KMS are available in the Python and Go sidecars only';
    expect(await startupError(['--did', 'did:web:localhost', '--dev'], { VOUCH_SIDECAR_KMS: 'gcp://x' })).toBe(message);
    expect(() => parseArgs(['--kms', 'aws://x'])).toThrow(message);
    expect(() => parseArgs(['--kms=aws://x'])).toThrow(message);
  });
});

describe('reading a --key file', () => {
  it('refuses text that is not UTF-8 rather than patching it', async () => {
    const file = path.join(home, 'key.json');
    const jwk = JSON.parse(PY.main.private_key_jwk);
    // A stray byte inside a member the sidecar does not use.
    fs.writeFileSync(file, Buffer.concat([Buffer.from(JSON.stringify({ ...jwk, note: 'X' }).replace('"X"', '"')), Buffer.from([0xff]), Buffer.from('"}')]));
    expect(await startupError(['--key', file, '--did', 'did:web:x'])).toBe(
      'the key file is damaged: identity file is damaged: it is not UTF-8 text'
    );
  });

  it("refuses an 'encrypted' member that is not true or false", async () => {
    const file = path.join(home, 'identity.json');
    const data = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8'));
    for (const value of [0, '', 'false', null]) {
      fs.writeFileSync(file, JSON.stringify({ ...data, encrypted: value }));
      expect([value, await startupError(['--key', file])]).toEqual([
        value,
        "the key file is damaged: its 'encrypted' member is not true or false",
      ]);
    }
  });
});

describe('the passphrase prompt', () => {
  function fakeTerminal() {
    const stream = new PassThrough() as unknown as NodeJS.ReadStream & PassThrough;
    Object.assign(stream, { isTTY: true, isRaw: false, setRawMode: () => stream });
    return stream;
  }

  it('reads what is typed, without echoing it, until Enter', async () => {
    const terminal = fakeTerminal();
    let shown = '';
    const answer = askPassphraseOnTerminal('did:web:x', terminal, (t) => (shown += t));
    terminal.write('pass\u007fs phrase\r');
    expect(await answer).toBe('pass phrase');
    expect(shown).toBe('Passphrase for did:web:x: \n');
  });

  it('says no passphrase was entered after Ctrl-C', async () => {
    const terminal = fakeTerminal();
    const answer = askPassphraseOnTerminal('did:web:x', terminal, () => undefined);
    terminal.write('abc\u0003');
    await expect(answer).rejects.toThrow('no passphrase was entered');
    place('python-locked.json', PY_DID);
    expect(
      await startupError([], {}, async () => {
        throw new SidecarError('no passphrase was entered');
      })
    ).toBe('no passphrase was entered');
  });
});

// ---------------------------------------------------------------------------
// Transport rules the Python sidecar applies before a request is answered
// ---------------------------------------------------------------------------

describe('requests the server refuses before answering them', () => {
  /** The status line and body of the answer to one raw request. */
  async function answerTo(port: number, text: string): Promise<[string, string]> {
    const answer = await raw(port, text);
    return [answer.split('\r\n')[0], answer.slice(answer.indexOf('\r\n\r\n') + 4)];
  }
  const BAD = 'HTTP/1.1 400 Bad Request';
  const SIGN_HEAD = 'POST /sign HTTP/1.1\r\nContent-Type: application/json\r\n';

  it('refuses a request with no Host header, in HTTP/1.1 and HTTP/1.0', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      for (const version of ['1.1', '1.0']) {
        expect(await answerTo(port, `GET /health HTTP/${version}\r\n\r\n`)).toEqual([
          BAD,
          'invalid request: the request has no Host header\n',
        ]);
      }
    } finally {
      await close();
    }
  });

  it('refuses a repeated Host, Content-Type, Content-Length or Authorization header', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      const cases: Array<[string, string]> = [
        ['GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.example\r\n\r\n', 'Host'],
        ['GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nhost: 127.0.0.1\r\n\r\n', 'Host'],
        [`${SIGN_HEAD}Host: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}`, 'Content-Type'],
        [`${SIGN_HEAD}Host: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}`, 'Content-Length'],
        [`${SIGN_HEAD}Host: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{} `, 'Content-Length'],
        [`${SIGN_HEAD}Host: 127.0.0.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\nContent-Length: 2\r\n\r\n{}`, 'Authorization'],
      ];
      for (const [text, name] of cases) {
        expect([name, ...(await answerTo(port, text))]).toEqual([
          name,
          BAD,
          `invalid request: the request repeats the ${name} header\n`,
        ]);
      }
    } finally {
      await close();
    }
  });

  it('refuses any Transfer-Encoding, with or without a Content-Length', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      for (const extra of [
        'Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n',
        'Transfer-Encoding: identity\r\nContent-Length: 2\r\n\r\n{}',
        'Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}',
        'Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n',
      ]) {
        expect([extra.split('\r\n')[0], ...(await answerTo(port, `${SIGN_HEAD}Host: 127.0.0.1\r\n${extra}`))]).toEqual([
          extra.split('\r\n')[0],
          BAD,
          'invalid request: send the body with a Content-Length header\n',
        ]);
      }
    } finally {
      await close();
    }
  });

  it('refuses a Content-Length that is not a number, and one too large at once', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      for (const value of ['abc', '-1', '+2', '2.0', '0x2', '2 2']) {
        expect([value, ...(await answerTo(port, `${SIGN_HEAD}Host: 127.0.0.1\r\nContent-Length: ${value}\r\n\r\n{}`))]).toEqual([
          value,
          BAD,
          'invalid request: the Content-Length header is not a number\n',
        ]);
      }
      // More than 16 digits is too large even when the value is small. Nothing
      // of the body is sent, so only an answer given before reading it arrives.
      for (const value of [String(MAX_BODY_BYTES + 1), '00000000000000002', '99999999999999999999999']) {
        expect([value, ...(await answerTo(port, `${SIGN_HEAD}Host: 127.0.0.1\r\nContent-Length: ${value}\r\n\r\n`))]).toEqual([
          value,
          'HTTP/1.1 413 Payload Too Large',
          'the request is too large\n',
        ]);
      }
      // Sixteen digits within the limit is a length like any other.
      const body = JSON.stringify({ intent: INTENT });
      const [status] = await answerTo(
        port,
        `${SIGN_HEAD}Host: 127.0.0.1\r\nContent-Length: ${String(body.length).padStart(16, '0')}\r\n\r\n${body}`
      );
      expect(status).toBe('HTTP/1.1 200 OK');
    } finally {
      await close();
    }
  });

  it('checks Host, repeats, Transfer-Encoding, the target and Content-Length in that order', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      const cases: Array<[string, string]> = [
        ['POST http://x/sign HTTP/1.1\r\nContent-Type: a\r\nContent-Type: b\r\nTransfer-Encoding: chunked\r\n\r\n', 'invalid request: the request has no Host header'],
        ['POST http://x/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: a\r\nContent-Type: b\r\nTransfer-Encoding: chunked\r\n\r\n', 'invalid request: the request repeats the Content-Type header'],
        ['POST http://x/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\nTransfer-Encoding: chunked\r\n\r\n', 'invalid request: send the body with a Content-Length header'],
        ['POST http://x/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\n\r\n', 'the request target must be a path'],
        ['POST http://x/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n', 'the request target must be a path'],
      ];
      for (const [text, reason] of cases) {
        expect([text, (await answerTo(port, text))[1]]).toEqual([text, reason + '\n']);
      }
    } finally {
      await close();
    }
  });

  it('serves only the exact paths, compared as sent', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      const body = JSON.stringify({ intent: INTENT });
      for (const target of ['//sign', '/./sign', '/%73ign', '/sign/', '/sign#x', '/SIGN', '/sign/../sign']) {
        const [status, text] = await answerTo(
          port,
          `POST ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n${body}`
        );
        expect([target, status, text]).toEqual([target, 'HTTP/1.1 404 Not Found', 'not found\n']);
      }
      for (const target of ['/health?x=1', '/health?', '//health', '/%68ealth']) {
        const [status] = await answerTo(port, `GET ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`);
        expect([target, status]).toEqual([target, target.startsWith('/health') ? 'HTTP/1.1 200 OK' : 'HTTP/1.1 404 Not Found']);
      }
    } finally {
      await close();
    }
  });

  it('takes a Host only in its exact forms', async () => {
    const { port, close } = await serve(devSidecar());
    const denied = 'this sidecar only answers local requests\n';
    try {
      for (const host of ['[::1]', '[::1]:8877', '::1', 'localhost:65535', '127.0.0.1:1', 'localhost:00080']) {
        expect([host, (await answerTo(port, `GET /health HTTP/1.1\r\nHost: ${host}\r\n\r\n`))[0]]).toEqual([host, 'HTTP/1.1 200 OK']);
      }
      for (const host of [
        '[::1%25lo]', '[::1%lo]:8877', '[::1]]', '[[::1]]', '[::1]:', '[::1]:123456', '[::1]:+80', '[::1]:65536',
        '[::1', 'localhost:', 'localhost:65536', 'localhost:+80', 'localhost:0x50', '127.0.0.1:123456', '[::1]evil',
        'localhost:80:80',
      ]) {
        expect([host, ...(await answerTo(port, `GET /health HTTP/1.1\r\nHost: ${host}\r\n\r\n`))]).toEqual([
          host,
          'HTTP/1.1 403 Forbidden',
          denied,
        ]);
      }
    } finally {
      await close();
    }
  });

  it('refuses a target that is not a path', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      for (const target of ['http://127.0.0.1/sign', 'http://evil.example/health', '*']) {
        const answer = await raw(port, `GET ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`);
        expect([target, answer.split('\r\n')[0]]).toEqual([target, 'HTTP/1.1 400 Bad Request']);
        expect(answer).toContain('\r\n\r\nthe request target must be a path\n');
      }
    } finally {
      await close();
    }
  });

  it('reads a target that starts with two slashes as a path, never as a host', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      const answer = await raw(port, 'GET //127.0.0.1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n');
      expect(answer).toMatch(/^HTTP\/1\.1 404 /);
    } finally {
      await close();
    }
  });

  it('answers a chunked request before reading any of its body', async () => {
    const { port, close } = await serve(devSidecar());
    try {
      // The body never comes: only a server that refuses at once answers.
      expect(await answerTo(port, `${SIGN_HEAD}Host: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n`)).toEqual([
        BAD,
        'invalid request: send the body with a Content-Length header\n',
      ]);
    } finally {
      await close();
    }
  });
});

/**
 * Send `text`, then stop sending (`end`) or keep the connection open
 * (`stall`), and read whatever comes back until the server closes.
 */
function sendThen(port: number, text: string, then: 'end' | 'stall', waitMs = 6000): Promise<string> {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    let received = '';
    const done = () => {
      socket.destroy();
      resolve(received);
    };
    socket.on('data', (d) => (received += d.toString('latin1')));
    socket.on('error', done);
    socket.on('close', done);
    socket.write(text, () => {
      if (then === 'end') socket.end();
    });
    setTimeout(done, waitMs);
  });
}

async function serveWith(
  sidecar: Sidecar,
  timeouts: { headers?: number; request?: number } = {}
): Promise<{ port: number; close: () => Promise<void> }> {
  const server = createSidecarServer(sidecar);
  if (timeouts.headers !== undefined) server.headersTimeout = timeouts.headers;
  if (timeouts.request !== undefined) server.requestTimeout = timeouts.request;
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as net.AddressInfo;
  return {
    port,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

const statusAndText = (answer: string): [string, string] => [
  answer.split('\r\n')[0],
  answer.includes('\r\n\r\n') ? answer.slice(answer.indexOf('\r\n\r\n') + 4) : '',
];

describe('requests that end early or that Node cannot read', () => {
  const NOT_HTTP = 'invalid request: the request is not HTTP\n';
  const SHORT = 'invalid request: the body is shorter than its Content-Length header\n';
  const head = (length: number) =>
    `POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${length}\r\n\r\n`;

  it('never signs a body shorter than its Content-Length, whether the client stops or goes quiet', async () => {
    const log: string[] = [];
    const { port, close } = await serveWith(devSidecar({}, log), { headers: 500, request: 1_000 });
    try {
      const body = JSON.stringify({ intent: INTENT });
      // The client sends part of the body, then stops sending.
      expect(statusAndText(await sendThen(port, head(body.length + 5) + body, 'end'))).toEqual([
        'HTTP/1.1 400 Bad Request',
        SHORT,
      ]);
      // In two pieces, then nothing more.
      expect(statusAndText(await sendThen(port, head(10), 'end'))).toEqual(['HTTP/1.1 400 Bad Request', SHORT]);
      // The client keeps the connection open and sends nothing more.
      const started = Date.now();
      expect(statusAndText(await sendThen(port, head(body.length + 5) + body, 'stall'))).toEqual([
        'HTTP/1.1 400 Bad Request',
        SHORT,
      ]);
      expect(Date.now() - started).toBeLessThan(5_000);
    } finally {
      await close();
    }
    const refused = log.map((l) => JSON.parse(l)).filter((l) => l.msg === 'refused');
    expect(refused.map(({ time: _t, ...rest }) => rest)).toEqual([
      { level: 'WARN', msg: 'refused', status: 400, reason: SHORT.trim(), path: '/sign' },
      { level: 'WARN', msg: 'refused', status: 400, reason: SHORT.trim(), path: '/sign' },
      { level: 'WARN', msg: 'refused', status: 400, reason: SHORT.trim(), path: '/sign' },
    ]);
  }, 20_000);

  it('answers a head that never ends with nothing, as the other sidecars do', async () => {
    const { port, close } = await serveWith(devSidecar(), { headers: 500, request: 1_000 });
    try {
      expect(await sendThen(port, 'POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\n', 'stall')).toBe('');
    } finally {
      await close();
    }
  }, 20_000);

  it('says "not HTTP", never a header problem, for what Node refuses before the whole head arrives', async () => {
    const log: string[] = [];
    const { port, close } = await serveWith(devSidecar({}, log));
    try {
      for (const text of [
        'POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Le',
        'GET /health HTTP/1.1\nHost: 127.0.0.1\n\n',
        'GET /health\r\n',
        'GET /health HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n',
        'GET /health HTTP/1.2\r\nHost: 127.0.0.1\r\n\r\n',
        'get /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n',
        'FOO /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n',
        'GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: one\r\n two\r\n\r\n',
      ]) {
        expect([text, ...statusAndText(await sendThen(port, text, 'end'))]).toEqual([text, 'HTTP/1.1 400 Bad Request', NOT_HTTP]);
      }
      // A whole head Node refuses still gets the handler's own words.
      expect(
        statusAndText(await sendThen(port, 'POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}', 'end'))
      ).toEqual(['HTTP/1.1 400 Bad Request', 'invalid request: the request repeats the Content-Length header\n']);
    } finally {
      await close();
    }
    expect(log.map((l) => JSON.parse(l).reason)).not.toContain('invalid request: the request has no Host header');
  }, 30_000);

  it('answers every method: read-only paths for any, 405 on the signing paths, and HEAD with no body', async () => {
    const { port, close } = await serveWith(devSidecar());
    try {
      for (const method of ['OPTIONS', 'TRACE', 'PROPFIND', 'PURGE', 'M-SEARCH', 'DELETE', 'PATCH', 'PUT', 'POST']) {
        const [status, text] = statusAndText(
          await sendThen(port, `${method} /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`, 'end')
        );
        expect([method, status, JSON.parse(text).status]).toEqual([method, 'HTTP/1.1 200 OK', 'operational']);
        for (const target of ['/sign', '/sign/hybrid']) {
          expect([
            method,
            target,
            ...statusAndText(
              await sendThen(port, `${method} ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`, 'end')
            ),
          ]).toEqual([method, target, method === 'POST' ? 'HTTP/1.1 415 Unsupported Media Type' : 'HTTP/1.1 405 Method Not Allowed',
            method === 'POST' ? 'Content-Type must be application/json\n' : 'method not allowed\n']);
        }
      }
      // CONNECT, which Node hands to its own listener, is answered the same way.
      for (const [target, status, text] of [
        ['127.0.0.1:443', 'HTTP/1.1 400 Bad Request', 'the request target must be a path\n'],
        ['/sign', 'HTTP/1.1 405 Method Not Allowed', 'method not allowed\n'],
        ['/sign/hybrid', 'HTTP/1.1 405 Method Not Allowed', 'method not allowed\n'],
        ['/nowhere', 'HTTP/1.1 404 Not Found', 'not found\n'],
      ]) {
        const answer = await sendThen(port, `CONNECT ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`, 'end');
        expect([target, ...statusAndText(answer)]).toEqual([target, status, text]);
      }
      const health = statusAndText(await sendThen(port, 'CONNECT /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n', 'end'));
      expect([health[0], JSON.parse(health[1]).status]).toEqual(['HTTP/1.1 200 OK', 'operational']);
      expect(statusAndText(await sendThen(port, 'CONNECT x:1 HTTP/1.1\r\n\r\n', 'end'))).toEqual([
        'HTTP/1.1 400 Bad Request',
        'invalid request: the request has no Host header\n',
      ]);
      for (const [target, status] of [['/health', 'HTTP/1.1 200 OK'], ['/sign', 'HTTP/1.1 405 Method Not Allowed'], ['/nowhere', 'HTTP/1.1 404 Not Found']]) {
        const answer = await sendThen(port, `HEAD ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`, 'end');
        expect([target, ...statusAndText(answer)]).toEqual([target, status, '']);
      }
    } finally {
      await close();
    }
  }, 30_000);

  it('takes only spaces and tabs off a Content-Type', () => {
    const sidecar = devSidecar();
    const body = Buffer.from(JSON.stringify({ intent: INTENT }));
    for (const [contentType, status] of [
      [' \tapplication/json\t ', 200],
      ['application/json \t; charset=utf-8', 200],
      [' application/json', 415],
      ['application/json ', 415],
      ['\x0bapplication/json', 415],
      ['application/json\x0c', 415],
      ['　application/json', 415],
      ['application/json\r', 415],
    ] as const) {
      const answer = sidecar.handle('POST', '/sign', { host: '127.0.0.1', 'content-type': contentType }, body);
      expect([contentType, answer.status]).toEqual([contentType, status]);
    }
  });
});

describe('a running sidecar', () => {
  async function start(argv: string[], env: NodeJS.ProcessEnv, log: string[]) {
    let stop!: () => void;
    const stopSignal = new Promise<void>((resolve) => (stop = resolve));
    let port = 0;
    const done = main(argv, {
      env,
      keystoreDir: keyDir,
      log: (line) => log.push(line),
      stderr: (t) => log.push(`stderr: ${t}`),
      stopSignal,
      onListening: (_s, p) => (port = p),
    });
    for (let i = 0; i < 500 && port === 0; i++) await new Promise((r) => setTimeout(r, 10));
    expect(port, log.join('\n')).not.toBe(0);
    return { port, stop, done };
  }

  it('never writes the token or the key to its logs, from startup on', async () => {
    const log: string[] = [];
    const token = 's3cret-token-value';
    const running = await start(
      ['--host', '0.0.0.0', '--did', 'did:web:env.example', '--port', '0', '--verbose'],
      { VOUCH_SIDECAR_TOKEN: token, VOUCH_ED25519_SEED: SEED_HEX },
      log
    );
    await request(running.port, {
      method: 'POST',
      path: '/sign',
      headers: { Host: 'sidecar.internal', 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ intent: INTENT }),
    });
    running.stop();
    expect(await running.done).toBe(0);
    const text = log.join('\n');
    expect(log[0]).toContain('vouch-sidecar listening');
    expect(log.some((l) => l.includes('"msg": "signed"'))).toBe(true);
    for (const secret of [token, SEED_HEX, Buffer.from(SEED_HEX, 'hex').toString('base64url')]) {
      expect(text).not.toContain(secret);
    }
  });

  it('finishes a request in flight when it is told to stop', async () => {
    const log: string[] = [];
    const running = await start(['--did', 'did:web:localhost', '--dev', '--port', '0'], {}, log);
    const body = JSON.stringify({ intent: INTENT });
    const socket = net.connect(running.port, '127.0.0.1');
    let answer = '';
    socket.on('data', (d) => (answer += d.toString('utf8')));
    await new Promise<void>((resolve) => socket.on('connect', () => resolve()));
    // Half of the request arrives, then the stop, then the rest.
    socket.write(
      `POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n` +
      body.slice(0, 10)
    );
    await new Promise((r) => setTimeout(r, 50));
    running.stop();
    await new Promise((r) => setTimeout(r, 100));
    socket.write(body.slice(10));
    for (let i = 0; i < 200 && !answer.includes('"proof"'); i++) await new Promise((r) => setTimeout(r, 10));
    socket.destroy();
    expect(answer).toMatch(/^HTTP\/1\.1 200 /);
    expect(answer).toContain('"proofValue"');
    expect(await running.done).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Round two of the shared rules
// ---------------------------------------------------------------------------

describe('a keystore folder that cannot be used', () => {
  const refused = () =>
    `cannot use the keystore ${keyDir}: it is not a folder, or it is a link that loops or leads nowhere`;

  it('stops startup with its name, as the Python sidecar does', async () => {
    if (process.platform === 'win32') return;
    fs.rmSync(keyDir, { recursive: true });
    // A file in its place.
    fs.writeFileSync(keyDir, 'not a folder');
    expect(await startupError()).toBe(refused());
    fs.rmSync(keyDir);
    // A link that leads nowhere, and one that loops.
    fs.symlinkSync(path.join(home, 'nowhere'), keyDir);
    expect(await startupError()).toBe(refused());
    expect(fs.existsSync(path.join(home, 'nowhere'))).toBe(false);
    fs.rmSync(keyDir);
    fs.symlinkSync(keyDir, keyDir);
    expect(await startupError()).toBe(refused());
    fs.rmSync(keyDir);
    // A link to a folder is a folder.
    fs.mkdirSync(path.join(home, 'elsewhere'));
    fs.symlinkSync(path.join(home, 'elsewhere'), keyDir);
    expect(await startupError()).toMatch(/^no signing key found: /);
  });

  it('that its owner cannot look into holds no key, as in Python', async () => {
    if (process.platform === 'win32' || process.getuid?.() === 0) return;
    place('python-unlocked.json', 'did:web:python.example');
    for (const mode of [0o000, 0o600]) {
      fs.chmodSync(keyDir, mode);
      try {
        expect([mode, await startupError(['--did', 'did:web:python.example'])]).toEqual([
          mode,
          expect.stringMatching(/^no signing key for did:web:python\.example: /),
        ]);
        expect(await startupError()).toMatch(/^no signing key found: /);
      } finally {
        fs.chmodSync(keyDir, 0o700);
      }
    }
  });

  it('is made when it is missing, readable by its owner only', async () => {
    fs.rmSync(keyDir, { recursive: true });
    expect(await startupError()).toMatch(/^no signing key found: /);
    expect(fs.statSync(keyDir).isDirectory()).toBe(true);
    if (process.platform !== 'win32') expect(fs.statSync(keyDir).mode & 0o777).toBe(0o700);
    // A parent that is a file stops it, with the system's words.
    fs.rmSync(path.join(home, '.vouch'), { recursive: true });
    fs.writeFileSync(path.join(home, '.vouch'), 'a file');
    expect(await startupError()).toBe(`cannot use the keystore ${keyDir}: Not a directory`);
  });
});

describe('a did:key that names a different key', () => {
  const seed = new Uint8Array(Buffer.from(SEED_HEX, 'hex'));
  const ownDidKey = (s: Uint8Array): string => {
    const priv = crypto.createPrivateKey({
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(s)]),
      format: 'der',
      type: 'pkcs8',
    });
    const x = crypto.createPublicKey(priv).export({ format: 'jwk' }).x as string;
    return 'did:key:' + encodeEd25519Public(new Uint8Array(Buffer.from(x, 'base64url')));
  };
  const other = 'did:key:' + encodeEd25519Public(new Uint8Array(32).fill(9));
  const refusal = (own: string) => `--did ${other} is the did:key of a different key; this key's did:key is ${own}`;

  it('is refused for a key from the environment, and its own did:key is accepted', async () => {
    expect(await startupError(['--did', other], { VOUCH_ED25519_SEED: SEED_HEX })).toBe(refusal(ownDidKey(seed)));
    expect((await build(['--did', ownDidKey(seed)], { VOUCH_ED25519_SEED: SEED_HEX })).did).toBe(ownDidKey(seed));
  });

  it('is refused with --dev', async () => {
    expect(await startupError(['--did', other, '--dev'])).toMatch(
      new RegExp(`^--did ${other} is the did:key of a different key; this key's did:key is did:key:z6Mk`)
    );
  });

  it('is refused for a key file', async () => {
    const file = path.join(home, 'key.json');
    fs.writeFileSync(file, PY.main.private_key_jwk);
    const jwk = JSON.parse(PY.main.private_key_jwk);
    const own = ownDidKey(new Uint8Array(Buffer.from(jwk.d, 'base64url')));
    expect(await startupError(['--key', file, '--did', other])).toBe(refusal(own));
    expect((await build(['--key', file, '--did', own])).did).toBe(own);
  });

  it('is refused for a saved identity', async () => {
    const keys = await generateIdentity();
    await new EncryptedFileKeyStore({ keyDir }).save({ did: other, privateKeyJwk: keys.privateKeyJwk, publicKeyJwk: keys.publicKeyJwk });
    const own = ownDidKey(new Uint8Array(Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url')));
    expect(await startupError()).toBe(refusal(own));
  });

  it('does not apply to other DID methods', async () => {
    expect((await build(['--did', 'did:web:localhost', '--dev'])).did).toBe('did:web:localhost');
  });
});

describe('base64url in a key file', () => {
  const jwk = JSON.parse(PY.main.private_key_jwk) as { d: string; x: string };
  const file = path.join(os.tmpdir(), `vouch-jwk-${process.pid}.json`);
  const startWith = async (changed: Record<string, unknown>) => {
    fs.writeFileSync(file, JSON.stringify({ ...jwk, ...changed }));
    try {
      return await build(['--key', file, '--did', 'did:web:x']).then(() => 'started', (e: Error) => e.message);
    } finally {
      fs.rmSync(file, { force: true });
    }
  };
  const nudge = (text: string): string => {
    const url = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    return text.slice(0, -1) + url[url.indexOf(text[text.length - 1]) + 1];
  };

  it('takes d with no padding or the one padding its length needs, and x only as exact unpadded text', async () => {
    // A 32-byte seed is 43 characters, so its padding is one "=".
    expect(jwk.d).toHaveLength(43);
    expect(await startWith({ d: jwk.d + '=' })).toBe('started');
    expect(await startWith({ d: jwk.d, x: jwk.x })).toBe('started');
    expect(await startWith({ d: jwk.d + '==' })).toBe('the private key must be 32 bytes, base64url-encoded');
    for (const x of [jwk.x + '=', jwk.x + '==']) {
      expect([x, await startWith({ x })]).toEqual([x, 'the public key in the key file does not match its private key']);
    }
  });

  it('refuses d that is not strict base64url', async () => {
    for (const d of [jwk.d + '===', nudge(jwk.d), jwk.d.replace(/[-_]/g, '+') + (/[-_]/.test(jwk.d) ? '' : '+'), ` ${jwk.d}`]) {
      expect([d, await startWith({ d })]).toEqual([d, 'the private key must be 32 bytes, base64url-encoded']);
    }
  });

  it('refuses x that is not strict base64url', async () => {
    for (const x of [jwk.x + '===', nudge(jwk.x)]) {
      expect([x, await startWith({ x })]).toEqual([x, 'the public key in the key file does not match its private key']);
    }
  });
});

describe('refusals before a request is answered', () => {
  it('are logged like the others, with the target', async () => {
    const log: string[] = [];
    const { port, close } = await serve(devSidecar({}, log));
    try {
      await raw(port, 'GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.example\r\n\r\n');
      await raw(port, 'GET http://127.0.0.1/sign HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n');
      await raw(port, `POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: ${MAX_BODY_BYTES + 1}\r\n\r\n{`);
      // Refusals made by Node's own parser are logged the same way.
      await raw(port, 'POST /sign?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}');
      await raw(port, 'POST //sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\n\r\n');
      await raw(port, 'GET /health HTTP/1.1\r\n\r\n');
    } finally {
      await close();
    }
    expect(log.map((l) => {
      const { time, ...rest } = JSON.parse(l);
      expect(time).toMatch(/Z$/);
      return rest;
    })).toEqual([
      { level: 'WARN', msg: 'refused', status: 400, reason: 'invalid request: the request repeats the Host header', path: '/health' },
      { level: 'WARN', msg: 'refused', status: 400, reason: 'the request target must be a path', path: 'http://127.0.0.1/sign' },
      { level: 'WARN', msg: 'refused', status: 413, reason: 'the request is too large', path: '/sign' },
      { level: 'WARN', msg: 'refused', status: 400, reason: 'invalid request: the request repeats the Content-Length header', path: '/sign?x=1' },
      { level: 'WARN', msg: 'refused', status: 400, reason: 'invalid request: the Content-Length header is not a number', path: '//sign' },
      { level: 'WARN', msg: 'refused', status: 400, reason: 'invalid request: the request has no Host header', path: '/health' },
    ]);
  });
});

describe('a --key file, read as an identity file is read', () => {
  const data = () => JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8'));
  const jwk = JSON.parse(PY.main.private_key_jwk) as Record<string, unknown>;
  const write = (content: string | object): string => {
    const file = path.join(home, 'key.json');
    fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content));
    return file;
  };

  it('must state the public key of its private key when it names its identity', async () => {
    const other = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'ts-unlocked.json'), 'utf8')).public_key;
    expect(await startupError(['--key', write({ ...data(), public_key: other })])).toBe(
      'the key file is damaged: identity file is damaged: its public key does not match its private key'
    );
    const { public_key: _dropped, ...withoutPublic } = data();
    expect(await startupError(['--key', write(withoutPublic)])).toBe(
      'the key file is damaged: identity file is damaged: it has no public key'
    );
    for (const publicKey of ['', 7, null, { kty: 'OKP' }]) {
      expect([publicKey, await startupError(['--key', write({ ...data(), public_key: publicKey })])]).toEqual([
        publicKey,
        'the key file is damaged: identity file is damaged: it has no public key',
      ]);
    }
    // Only a file that names its identity (a text "id") must state one.
    const { public_key: _also, keys: _rows, v: _v, ...plain } = data();
    expect((await build(['--key', write({ ...plain, id: 5 }), '--did', 'did:web:x'])).did).toBe('did:web:x');
    // A bare JWK names no identity and states no separate public key.
    expect((await build(['--key', write(jwk), '--did', 'did:web:x'])).did).toBe('did:web:x');
  });

  it('refuses a stated x that is not text, or empty', async () => {
    for (const x of [7, '', null]) {
      expect([x, await startupError(['--key', write({ ...jwk, x }), '--did', 'did:web:x'])]).toEqual([
        x,
        'the public key in the key file does not match its private key',
      ]);
    }
  });

  it('refuses a repeated member name', async () => {
    const text = JSON.stringify(jwk).replace('"kty":"OKP"', '"kty":"OKP","kty":"OKP"');
    expect(await startupError(['--key', write(text), '--did', 'did:web:x'])).toBe(
      'the key file is damaged: identity file is damaged: it repeats a member name'
    );
  });

  it('follows a link it is given, as a Kubernetes Secret volume holds, and checks the file it leads to', async () => {
    if (process.platform === 'win32') return;
    const target = write(jwk);
    // A Secret volume: key.json -> ..data/key.json -> ..2026_11_28/key.json.
    const versioned = path.join(home, '..2026_11_28');
    fs.mkdirSync(versioned, { recursive: true });
    fs.renameSync(target, path.join(versioned, 'key.json'));
    fs.symlinkSync('..2026_11_28', path.join(home, '..data'));
    const link = path.join(home, 'secret-key.json');
    fs.symlinkSync(path.join('..data', 'key.json'), link);
    expect((await build(['--key', link, '--did', 'did:web:x'])).did).toBe('did:web:x');

    // A link that leads nowhere, to a folder, or round in a loop.
    const dangling = path.join(home, 'dangling.json');
    fs.symlinkSync(path.join(home, 'missing.json'), dangling);
    expect(await startupError(['--key', dangling, '--did', 'did:web:x'])).toBe(
      'cannot read the key file: No such file or directory'
    );
    const toFolder = path.join(home, 'folder.json');
    fs.symlinkSync(versioned, toFolder);
    const loop = path.join(home, 'loop.json');
    fs.symlinkSync(loop, loop);
    for (const file of [toFolder, loop, versioned, `${toFolder}/`, path.join(home, 'loop-a.json')]) {
      if (file.endsWith('loop-a.json')) {
        fs.symlinkSync(path.join(home, 'loop-b.json'), file);
        fs.symlinkSync(file, path.join(home, 'loop-b.json'));
      }
      expect([file, await startupError(['--key', file, '--did', 'did:web:x'])]).toEqual([
        file,
        'the key file is damaged: identity file is damaged: it is not a regular file',
      ]);
    }
  });

  it('follows each link before the ".." after it, as the operating system does', async () => {
    if (process.platform === 'win32') return;
    // home/key.json and home/real/key.json are two different keys;
    // home/sublink leads to home/real/sub.
    const near = { ...jwk };
    fs.writeFileSync(path.join(home, 'key.json'), JSON.stringify(near));
    const otherSeed = crypto.randomBytes(32);
    const far = { kty: 'OKP', crv: 'Ed25519', d: otherSeed.toString('base64url') };
    fs.mkdirSync(path.join(home, 'real', 'sub'), { recursive: true });
    fs.writeFileSync(path.join(home, 'real', 'key.json'), JSON.stringify(far));
    fs.symlinkSync(path.join(home, 'real', 'sub'), path.join(home, 'sublink'));
    const seedOf = async (file: string) =>
      Buffer.from((await resolveIdentity({ keyPath: file, did: 'did:web:x' })).seed).toString('base64url');
    // sublink/.. is home/real, never home.
    expect(await seedOf(path.join(home, 'sublink') + '/../key.json')).toBe(far.d);
    expect(await seedOf(path.join(home, 'real', 'sub') + '/../../key.json')).toBe(near.d);
    // A slash at the end is dropped, as Python's realpath drops it.
    expect(await seedOf(path.join(home, 'key.json') + '/')).toBe(near.d);
    expect(await seedOf(path.join(home, 'key.json') + '//')).toBe(near.d);
    fs.symlinkSync(path.join(home, 'real', 'key.json'), path.join(home, 'far-link.json'));
    expect(await seedOf(path.join(home, 'far-link.json') + '/')).toBe(far.d);
  });

  it('refuses a FIFO, directly or through a link, without opening it', async () => {
    if (process.platform === 'win32') return;
    const fifo = path.join(home, 'fifo.json');
    if (spawnSync('mkfifo', [fifo]).status !== 0) return;
    const link = path.join(home, 'fifo-link.json');
    fs.symlinkSync(fifo, link);
    // A writer waits on the FIFO: it gets through only if someone opens it.
    const opened = path.join(home, 'opened');
    const writer = spawn('sh', ['-c', `exec 3>"${fifo}"; echo yes > "${opened}"`], { stdio: 'ignore' });
    try {
      await new Promise((r) => setTimeout(r, 100));
      for (const file of [fifo, link]) {
        expect([file, await startupError(['--key', file, '--did', 'did:web:x'])]).toEqual([
          file,
          'the key file is damaged: identity file is damaged: it is not a regular file',
        ]);
      }
      await new Promise((r) => setTimeout(r, 300));
      expect(fs.existsSync(opened)).toBe(false);
    } finally {
      writer.kill('SIGKILL');
    }
    // A file found in the keystore is never read through a link, nor a FIFO.
    fs.renameSync(fifo, path.join(keyDir, 'did-web-fifo.example.json'));
    expect(await startupError(['--did', 'did:web:fifo.example'])).toBe(
      'the identity for did:web:fifo.example is damaged: identity file is damaged: it is not a regular file'
    );
    const pyDid = data().id as string;
    const name = new EncryptedFileKeyStore({ keyDir }).filename(pyDid);
    const inside = path.join(keyDir, 'saved.data');
    fs.copyFileSync(path.join(FIXTURES, 'python-unlocked.json'), inside);
    fs.symlinkSync(inside, name);
    expect(await startupError(['--did', pyDid])).toBe(
      `the identity for ${pyDid} is damaged: identity file is damaged: it is not a regular file`
    );
    // A link that leads out of the keystore names no file of it, as in Python.
    fs.rmSync(name);
    const outside = path.join(home, 'saved.json');
    fs.copyFileSync(path.join(FIXTURES, 'python-unlocked.json'), outside);
    fs.symlinkSync(outside, name);
    expect(await startupError(['--did', pyDid])).toMatch(new RegExp(`^no signing key for ${pyDid}: `));
    fs.rmSync(name);
  });

  it('holds the JWK text inside the file to the rules of the file', async () => {
    const deep = '['.repeat(65) + ']'.repeat(65);
    const long = '1'.repeat(4301);
    const cases: Array<[string, string]> = [
      [deep, 'the key file is damaged: identity file is damaged: it is nested too deeply (more than 64 levels)'],
      [`{"n": ${long}}`, 'the key file is damaged: identity file is damaged: it holds a number that is too long'],
      [`{"n": -${long}}`, 'the key file is damaged: identity file is damaged: it holds a number that is too long'],
      ['{"n": NaN}', 'the private key is not a JWK'],
      ['{"n": Infinity}', 'the private key is not a JWK'],
      ['not json', 'the private key is not a JWK'],
      [`{"n": ${'1'.repeat(4300)}}`, 'the key must be an Ed25519 JWK (kty OKP, crv Ed25519)'],
      ['['.repeat(64) + ']'.repeat(64), 'the key must be an Ed25519 JWK (kty OKP, crv Ed25519)'],
    ];
    for (const [privateKey, reason] of cases) {
      const file = write({ private_key: privateKey });
      expect([privateKey.slice(0, 20), await startupError(['--key', file, '--did', 'did:web:x'])]).toEqual([
        privateKey.slice(0, 20),
        reason,
      ]);
    }
  });
});
