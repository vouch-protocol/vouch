/**
 * `VOUCH_GRANT`: the operator names the grant an agent signs under. Mirrors
 * `tests/test_operator_grant.py` for the clients of this SDK.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { AgentIdentity, Signer, sign, signAiSdkTools, signMastraTools, verify } from '../src/index';
import type { VouchCredential } from '../src/index';

type Obj = Record<string, any>;

const NAMES = ['VOUCH_GRANT', 'VOUCH_DID', 'VOUCH_KEY'];
let saved: Obj;
let folder: string;
let file: string;
let owner: AgentIdentity;
let me: AgentIdentity;
let warned: string[];

const quiet = { persist: false, allowKeyExport: true };

async function hand(over: Obj = {}): Promise<VouchCredential> {
  const grant = (await owner.signer.sign({
    intent: {
      action: 'read',
      target: 'files',
      resource: 'reports',
      delegatee: me.did,
      ...over,
    } as never,
    validSeconds: 600,
  })) as VouchCredential;
  fs.writeFileSync(file, JSON.stringify(grant));
  return grant;
}

beforeEach(async () => {
  saved = Object.fromEntries(NAMES.map((name) => [name, process.env[name]]));
  for (const name of NAMES) delete process.env[name];
  warned = [];
  vi.spyOn(console, 'warn').mockImplementation((line: string) => void warned.push(line));
  folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-grant-'));
  file = path.join(folder, 'grant.json');
  owner = await AgentIdentity.create(undefined, quiet);
  me = await AgentIdentity.create(undefined, quiet);
  process.env.VOUCH_KEY = me.privateKeyJwk();
  process.env.VOUCH_GRANT = file;
  await hand();
});

afterEach(() => {
  vi.restoreAllMocks();
  for (const name of NAMES) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name];
  }
  fs.rmSync(folder, { recursive: true, force: true });
});

const links = (credential: Obj): Obj[] => credential.credentialSubject.delegationChain ?? [];

/** Run one tool call: what ran, what was signed, and the refusal if there was one. */
async function call(
  wrap: typeof signAiSdkTools,
  name: string,
  options: Obj = {},
  input: Obj = { doc: 'q3' },
): Promise<{ ran: number; signed: VouchCredential[]; refused?: string }> {
  let ran = 0;
  const signed: VouchCredential[] = [];
  const tools = wrap(
    { [name]: { execute: async () => { ran += 1; return 'ran'; } } } as Obj,
    {
      signer: me,
      resource: 'reports/{doc}',
      onRefused: 'throw',
      onSigned: (credential) => void signed.push(credential),
      ...options,
    },
  );
  try {
    await tools[name].execute(input, {});
    return { ran, signed };
  } catch (error) {
    return { ran, signed, refused: (error as Error).message };
  }
}

describe.each([
  ['signAiSdkTools', signAiSdkTools],
  ['signMastraTools', signMastraTools as typeof signAiSdkTools],
])('%s under VOUCH_GRANT', (_name, wrap) => {
  it('signs under the grant, for its target', async () => {
    const { ran, signed } = await call(wrap, 'read');
    expect(ran).toBe(1);
    expect(links(signed[0])).toHaveLength(1);
    expect((signed[0].credentialSubject as Obj).intent.target).toBe('files');
  });

  it('does not run a call the grant does not cover', async () => {
    const outside = await call(wrap, 'write');
    expect(outside).toMatchObject({ ran: 0, signed: [] });
    expect(outside.refused).toContain('grant VOUCH_GRANT names');
    await hand({ policy: { maxSpend: 10 } });
    expect((await call(wrap, 'read')).refused).toContain('maxSpend');
    const over = await call(wrap, 'read', { amount: 'cost' }, { doc: 'q3', cost: 11 });
    expect(over).toMatchObject({ ran: 0, signed: [] });
    expect((await call(wrap, 'read', { amount: 'cost' }, { doc: 'q3', cost: 10 })).ran).toBe(1);
  });

  it('does not run anything while the grant cannot be used', async () => {
    const cases: Array<[string, string]> = [
      ['', 'set but empty'],
      [' ', 'set but empty'],
      [fs.readFileSync(file, 'utf8'), 'takes the path'],
      [path.join(folder, 'none.json'), 'no such file'],
      [folder, 'not a file'],
    ];
    for (const [value, why] of cases) {
      process.env.VOUCH_GRANT = value;
      const result = await call(wrap, 'read');
      expect(result).toMatchObject({ ran: 0, signed: [] });
      expect(result.refused).toContain(why);
    }
    process.env.VOUCH_GRANT = file;
    const texts: Array<[string | Buffer, string]> = [
      ['', 'not JSON'],
      ['[]', 'not a grant'],
      ['"x"', 'not a grant'],
      ['{"a": 1}', 'cannot be signed under the grant'],
      ['[{"credentialSubject": 7}]', 'cannot be signed under the grant'],
      ['[null]', 'cannot be signed under the grant'],
      [`{"a": "${'x'.repeat(1_200_000)}"}`, 'too large'],
      [Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]), 'UTF-8'],
    ];
    for (const [text, why] of texts) {
      fs.writeFileSync(file, text);
      const result = await call(wrap, 'read');
      expect(result).toMatchObject({ ran: 0, signed: [] });
      expect(result.refused).toContain(why);
    }
  });

  it('refuses an expired grant and one for another agent', async () => {
    const past = await owner.signer.sign({
      intent: { action: 'read', target: 'files', resource: 'reports', delegatee: me.did } as never,
      validFrom: new Date(Date.now() - 3_600_000),
      validSeconds: 60,
    });
    fs.writeFileSync(file, JSON.stringify(past));
    expect((await call(wrap, 'read')).refused).toContain('expired');
    const other = await AgentIdentity.create(undefined, quiet);
    await hand({ delegatee: other.did });
    const { ran, refused } = await call(wrap, 'read');
    expect(ran).toBe(0);
    expect(refused).toContain(other.did);
  });

  it('puts a grant given in code first', async () => {
    const wider = await hand({ action: ['read', 'write'] });
    await hand();
    expect((await call(wrap, 'write', { parentCredential: wider })).ran).toBe(1);
  });

  it('is for this process: another signer does not use it, and is told once', async () => {
    const other = await AgentIdentity.create(undefined, quiet);
    warned = [];
    const { ran, signed } = await call(wrap, 'write', { signer: other });
    expect(ran).toBe(1);
    expect(links(signed[0])).toHaveLength(0);
    await call(wrap, 'write', { signer: other.signer });
    expect(warned.filter((line) => line.includes('VOUCH_GRANT'))).toHaveLength(1);
    // With no identity of its own, every signer uses it.
    delete process.env.VOUCH_KEY;
    expect((await call(wrap, 'read', { signer: other })).refused).toContain(me.did);
    expect((await call(wrap, 'read')).ran).toBe(1);
    process.env.VOUCH_DID = me.did;
    expect((await call(wrap, 'write', { signer: other })).ran).toBe(1);
  });

  it('refuses every signer while nobody knows whose the grant is', async () => {
    const named = new Signer({ privateKey: me.privateKeyJwk(), did: 'did:web:agent.example.com' });
    const other = await AgentIdentity.create(undefined, quiet);
    for (const broken of [undefined, '', '{', '{}']) {
      // Another path each time: whose grant it was is remembered for a path.
      process.env.VOUCH_GRANT = path.join(folder, `broken-${String(broken)}`);
      if (broken !== undefined) fs.writeFileSync(process.env.VOUCH_GRANT, broken);
      for (const signer of [named, other]) {
        expect(await call(wrap, 'write', { signer })).toMatchObject({ ran: 0, signed: [] });
      }
    }
    // Once it was seen to be for another agent, a broken file stops only that one.
    process.env.VOUCH_GRANT = file;
    expect((await call(wrap, 'write', { signer: other })).ran).toBe(1);
    fs.writeFileSync(file, '{');
    expect((await call(wrap, 'write', { signer: other })).ran).toBe(1);
    expect((await call(wrap, 'read')).ran).toBe(0);
  });

  it('knows the process under every DID it signs as', async () => {
    const named = new Signer({ privateKey: me.privateKeyJwk(), did: 'did:web:agent.example.com' });
    expect((await call(wrap, 'read', { signer: named })).refused).toContain('did:web:agent.example.com');
    await hand({ delegatee: 'did:web:agent.example.com' });
    expect((await call(wrap, 'read', { signer: named })).ran).toBe(1);
    expect((await call(wrap, 'write', { signer: named })).ran).toBe(0);
  });

  it('names neither the file nor what is in it, except in the log', async () => {
    const secret = 'sk-live-0123456789';
    let said = (await call(wrap, 'write')).refused as string;
    for (const text of [secret, `"${secret}`, `{${secret}`]) {
      fs.writeFileSync(file, text);
      said += (await call(wrap, 'read')).refused;
    }
    fs.rmSync(file);
    said += (await call(wrap, 'read')).refused;
    expect(said).not.toContain(folder);
    expect(said).not.toContain('sk-live');
    expect(warned.join()).toContain(file);
  });

  it('does not repeat a strange name a grant gives', async () => {
    const strange = JSON.parse(JSON.stringify(await hand()));
    strange.credentialSubject.intent.delegatee = 'did:web:evil\n\u001b[31mRED';
    fs.writeFileSync(file, JSON.stringify(strange));
    const { refused } = await call(wrap, 'read');
    expect(refused).toContain('is for a DID with unusual characters');
    const other = await AgentIdentity.create(undefined, { persist: false });
    expect((await call(wrap, 'read', { signer: other })).ran).toBe(1);
    expect(warned.join()).toContain('is for a DID with unusual characters');
    // The signers' own DIDs and the grant's path are shown, and a random
    // did:key or folder name can hold the letters RED. Only the grant's own
    // text must never come back.
    const fromGrant = (text: string): string =>
      [me.did, other.did, file].reduce((left, shown) => left.split(shown).join(''), text);
    expect(fromGrant(`${refused}${warned.join()}`)).not.toContain('RED');
    expect(`${refused}${warned.join()}`).not.toContain('\u001b');
    // This agent's own DID with something behind it is another name.
    strange.credentialSubject.intent.delegatee = `${me.did}#\n\u001b[31mRED`;
    fs.writeFileSync(file, JSON.stringify(strange));
    const again = await call(wrap, 'read');
    expect(again.refused).toContain('is for a DID with unusual characters');
    expect(fromGrant(`${again.refused}${warned.join()}`)).not.toContain('RED');
    expect(`${again.refused}${warned.join()}`).not.toContain('\u001b');
  });

  it('says what to write when a tool does not name its resource', async () => {
    const bare = { resource: undefined };
    const whole = await call(wrap, 'read', bare, { count: 3, name: 'reports/q3' });
    expect(whole.refused).toContain("Pass resource (for example '{name}')");
    const part = await call(wrap, 'read', bare, { count: 3, name: 'q3' });
    expect(part.refused).toContain("Pass resource (for example 'reports/{name}')");
  });

  it('counts for a signer that does not say who it is', async () => {
    const nameless = { sign: (opts: Obj) => me.signer.sign(opts as never) };
    expect((await call(wrap, 'read', { signer: nameless })).ran).toBe(1);
    expect((await call(wrap, 'write', { signer: nameless })).ran).toBe(0);
  });
});

describe('AgentIdentity under VOUCH_GRANT', () => {
  const inside = { action: 'read', target: 'files', resource: 'reports/q3' };

  it('signs under it, and reads it again for each call', async () => {
    expect(links(await me.sign({ intent: inside } as never))).toHaveLength(1);
    await expect(me.sign({ intent: { ...inside, action: 'write' } } as never)).rejects.toThrow(/VOUCH_GRANT names/);
    fs.writeFileSync(file, `\ufeff${JSON.stringify([await hand()])}`);
    expect(links(await me.sign({ intent: inside } as never))).toHaveLength(1);
    fs.rmSync(file);
    await expect(me.sign({ intent: inside } as never)).rejects.toThrow(/cannot be used/);
    // So does the one-line form.
    const keys = { privateKeyJwk: me.privateKeyJwk(), did: me.did };
    await expect(sign(keys, inside)).rejects.toThrow(/cannot be used/);
    await hand();
    expect(links(await sign(keys, inside))).toHaveLength(1);
    await expect(sign(keys, { ...inside, action: 'write' })).rejects.toThrow(/VOUCH_GRANT names/);
    // The low-level Signer signs what it is given.
    expect(links(await (me.signer as Signer).sign({ intent: inside } as never))).toHaveLength(0);
  });

  it('hands on the whole chain, which the delegatee can use as it is', async () => {
    const helper = await AgentIdentity.create(undefined, quiet);
    const asCall = { intent: { ...inside, delegatee: helper.did } };
    await expect(me.sign(asCall as never)).rejects.toThrow(/Use delegate\(\)/);
    const chain = (await me.delegate({ ...inside, to: helper.did })) as VouchCredential[];
    expect(chain.map((grant) => grant.issuer)).toEqual([owner.did, me.did]);
    delete process.env.VOUCH_GRANT;
    const credential = await helper.sign({ intent: inside, parentCredential: chain } as never);
    expect((await verify(credential, undefined, { trustedRoot: [owner.did] } as never)).valid).toBe(true);
    process.env.VOUCH_GRANT = file;
    await expect(me.delegate(inside)).rejects.toThrow(/needs to/);
    await expect(me.delegate({ ...inside, resource: 'payroll', to: helper.did })).rejects.toThrow(/VOUCH_GRANT names/);
    // Given in code, the caller holds the grant above it: the grant alone, as before.
    const alone = await me.delegate({ ...inside, to: helper.did, parentCredential: await hand() });
    expect(alone.issuer).toBe(me.did);
  });

  it('treats a did:web written two ways as one agent', async () => {
    process.env.VOUCH_DID = 'did:web:Agent.example.com';
    await hand({ delegatee: 'did:web:agent.example.com' });
    const agent = AgentIdentity.load(me.privateKeyJwk(), 'did:web:agent.example.com');
    expect(links(await agent.sign({ intent: inside } as never))).toHaveLength(1);
    await expect(agent.sign({ intent: { ...inside, action: 'write' } } as never)).rejects.toThrow();
  });
});

describe('a key pasted into VOUCH_GRANT', () => {
  const seed = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 37 + 11) % 256));
  const d = seed.toString('base64url');
  const std = seed.toString('base64');
  const pasted: Array<[string, string]> = [
    [d, d],
    [seed.toString('hex'), seed.toString('hex')],
    [std, std.replace(/=+$/, '')],
    [`/tmp/${std}`, std.replace(/=+$/, '')],
    [JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d }), d],
    [`/tmp/${seed.toString('hex')}.json`, seed.toString('hex')],
  ];

  it('is not repeated by a log line', async () => {
    for (const [value, secret] of pasted) {
      warned = [];
      process.env.VOUCH_GRANT = value;
      expect((await call(signAiSdkTools, 'read')).ran).toBe(0);
      const said = warned.join('\n');
      for (let at = 0; at + 8 <= secret.length; at += 4) expect(said).not.toContain(secret.slice(at, at + 8));
    }
  });

  it('leaves a plain path as it is', async () => {
    const { shownSetting } = await import('../src/operator-grant');
    for (const value of ['/etc/vouch/grant.json', '~/grants/agent-a.json', 'C:\\grants\\agent.json']) {
      expect(shownSetting(value)).toBe(value);
    }
    for (const [value] of pasted) expect(shownSetting(value)).not.toBe(value);
  });
});
