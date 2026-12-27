/**
 * A path is read as the system reads it: a link is followed before the `..`
 * after it. Here `work/current` is a link to `real/release`, as many deploys
 * have one, so `current/../shared` is `real/shared`. As text it looks like
 * `work/shared`.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, PolicyError, loadPolicy } from '../src/index';
import { parseKeySpec } from '../src/keysource';
import { EncryptedFileKeyStore } from '../src/keystore';
import { grantFor } from '../src/operator-grant';
import { pathAsFound, inFolder, realPath, pathAsWritten } from '../src/paths';
import { cliPolicyPath } from '../src/policy/index';
import { RevokedList } from '../src/policy/revoked';
import { expandHome, vouchDir } from '../src/readfile';
import { cacheDir, findSidecarBinary } from '../src/sidecar/launcher';
import { resolveSidecarToken } from '../src/vouch-client';

const NAME = 'vouch-policy.json';
const LIST = 'vouch-revoked.json';
let root: string;
let work: string;
let real: string;
const SETTINGS = ['HOME', 'VOUCH_POLICY', 'VOUCH_GRANT', 'VOUCH_DIR', 'VOUCH_KEY', 'VOUCH_DID', 'VOUCH_SIDECAR_TOKEN'];
let before: Array<[string, string | undefined]>;
const here = process.cwd();

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'paths-')));
  work = path.join(root, 'work');
  real = path.join(root, 'real');
  for (const folder of [`${work}/shared`, `${real}/shared`, `${real}/release`]) fs.mkdirSync(folder, { recursive: true });
  fs.symlinkSync(`${real}/release`, `${work}/current`);
  before = SETTINGS.map((name) => [name, process.env[name]]);
  for (const name of SETTINGS.slice(1)) delete process.env[name];
  process.chdir(work);
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

afterEach(() => {
  vi.restoreAllMocks();
  process.chdir(here);
  for (const [name, value] of before) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(process.platform === 'win32')('a path', () => {
  test.each([
    ['p.json', 'work/p.json'],
    ['./p.json', 'work/p.json'],
    ['shared//./p.json', 'work/shared/p.json'],
    ['shared/../p.json', 'work/p.json'],
    ['../real/p.json', 'real/p.json'],
    ['current/p.json', 'work/current/p.json'],
    ['shared/../current/p.json', 'work/current/p.json'],
    ['current/../p.json', 'real/p.json'],
    ['current/../shared/p.json', 'real/shared/p.json'],
    ['shared/../current/../p.json', 'real/p.json'],
    ['current/..', 'real'],
    ['shared/..', 'work'],
    ['current/', 'work/current'],
    // The system finds nothing there, so what is said is what was typed.
    ['missing/../p.json', 'work/missing/../p.json'],
    ['shared/file/../p.json', 'work/shared/file/../p.json'],
  ])('%s in full', (given, full) => {
    fs.writeFileSync(`${work}/shared/file`, '');
    for (const file of [given, `${work}/${given}`]) {
      expect(pathAsFound(file)).toBe(`${root}/${full}`);
      expect(path.isAbsolute(pathAsWritten(file))).toBe(true);
      expect(realPath(pathAsWritten(file))).toBe(realPath(`${work}/${given}`));
    }
  });

  test('two folders that share one file are still two folders', () => {
    fs.writeFileSync(`${real}/data`, '');
    fs.symlinkSync(`${real}/data`, `${real}/p.json`);
    fs.symlinkSync(`${real}/data`, `${work}/p.json`);
    expect(pathAsFound('current/../p.json')).toBe(`${real}/p.json`);
  });

  test('a path that starts with .. is counted from the folder this runs in', () => {
    process.chdir(`${work}/current`);
    expect(pathAsWritten('../p.json')).toBe(`${real}/p.json`);
    expect(pathAsWritten('./.././shared/p.json')).toBe(`${real}/shared/p.json`);
    expect(pathAsWritten('../..')).toBe(root);
    expect(pathAsWritten(`${'../'.repeat(40)}p.json`)).toBe('/p.json');
  });

  test('nothing is taken out when a name is joined to a folder', () => {
    expect(inFolder('a/..', 'b')).toBe('a/../b');
    expect(inFolder('a', '../b')).toBe('a/../b');
    expect(inFolder('a/', 'b')).toBe('a/b');
  });
});

describe.skipIf(process.platform === 'win32')('the folder a path means', () => {
  let company: AgentIdentity;
  let agent: AgentIdentity;

  beforeEach(async () => {
    [company, agent] = await Promise.all([0, 1].map(() => AgentIdentity.create(undefined, { persist: false })));
  });

  const policy = (folder: string, checks?: Record<string, unknown>) =>
    fs.writeFileSync(
      `${folder}/${NAME}`,
      JSON.stringify({
        version: 1,
        target: 'files',
        trust: { roots: [company.did] },
        ...(checks && { checks }),
        rules: [{ did: '*', allow: [{ action: 'read', resource: '**' }] }],
      }),
      { mode: 0o600 },
    );
  const list = (folder: string, ...dids: string[]) =>
    fs.writeFileSync(`${folder}/${LIST}`, JSON.stringify({ version: 1, revoked: dids.map((did) => ({ did })) }), {
      mode: 0o600,
    });
  const guardOf = (file?: string) => new Guard(loadPolicy(file), { replayStore: new MemoryReplayStore(), log: false });
  const allowed = async (guard: Guard) => {
    const grant = await company.delegate({ to: agent.did, action: 'read', target: 'files', resource: 'r' } as never);
    const signed = await agent.sign({
      intent: { action: 'read', target: 'files', resource: 'r' },
      parentCredential: grant,
    } as never);
    return (await guard.check(signed, { action: 'read', resource: 'r' })).allowed;
  };
  const through = `current/../shared/${NAME}`;

  test('the revoked list is next to the policy that was loaded', async () => {
    policy(`${real}/shared`);
    list(`${real}/shared`, agent.did);
    for (const file of [through, `${work}/${through}`]) {
      expect(RevokedList.of(loadPolicy(file))?.path).toBe(`${real}/shared/${LIST}`);
      expect(await allowed(guardOf(file))).toBe(false);
    }
    process.env.VOUCH_POLICY = through;
    expect(await allowed(guardOf())).toBe(false);
    // Another one that only looks right does not count.
    policy(real);
    list(work, agent.did);
    expect(await allowed(guardOf(`current/../${NAME}`))).toBe(true);
  });

  test('a policy in code that says which file it is from', () => {
    const source = through;
    expect(RevokedList.of({ source, checks: {} } as never)?.path).toBe(`${real}/shared/${LIST}`);
  });

  test('a list the policy names and that is not there refuses', () => {
    policy(`${real}/shared`, { revokedList: LIST });
    list(`${work}/shared`);
    expect(() => guardOf(through)).toThrow(/the revoked list is not there/);
  });

  test('the name of the list is read the same way', async () => {
    list(`${work}/shared`);
    list(`${real}/shared`, agent.did);
    for (const named of [`current/../shared/${LIST}`, `${work}/current/../shared/${LIST}`]) {
      policy(work, { revokedList: named });
      expect(await allowed(guardOf(`${work}/${NAME}`))).toBe(false);
    }
    for (const named of [`missing/../shared/${LIST}`, `${work}/missing/../shared/${LIST}`]) {
      policy(work, { revokedList: named });
      expect(() => guardOf(`${work}/${NAME}`)).toThrow(PolicyError);
    }
    // What people see is as short as the path can be.
    policy(work, { revokedList: `current/../../work/./shared/none.json` });
    expect(RevokedList.of(loadPolicy(`${work}/${NAME}`))?.path).toBe(`${work}/shared/none.json`);
  });

  test('the list moves with the link', async () => {
    policy(`${real}/shared`);
    const guard = guardOf(through);
    expect(await allowed(guard)).toBe(true);
    for (const folder of ['later/release', 'later/shared']) fs.mkdirSync(`${root}/${folder}`, { recursive: true });
    policy(`${root}/later/shared`);
    list(`${root}/later/shared`, agent.did);
    fs.rmSync(`${work}/current`);
    fs.symlinkSync(`${root}/later/release`, `${work}/current`);
    expect(await allowed(guard)).toBe(false);
  });

  test('a list that is gone is missed however the policy path is written', () => {
    // One policy, loaded by two ways of writing its path. The link then leads
    // to a release that has no list: the list is gone, it never was none.
    policy(`${real}/release`);
    list(`${real}/release`, agent.did);
    expect(RevokedList.of(loadPolicy(`current/${NAME}`))?.read()).toBeDefined();
    fs.mkdirSync(`${root}/later`);
    policy(`${root}/later`);
    fs.rmSync(`${work}/current`);
    fs.symlinkSync(`${root}/later`, `${work}/current`);
    for (const written of [`current/${NAME}`, `shared/../current/${NAME}`]) {
      expect(() => RevokedList.of(loadPolicy(written))?.read()).toThrow(/the revoked list is not there/);
    }
  });

  test.each([true, false])(
    'a list that is gone is missed after a link before the .. moves (later shared folder: %s)',
    async (laterHasShared) => {
      // The policy is loaded as current/../shared/... and its list revokes the
      // agent. The link then leads to a release whose shared folder has no
      // list. The guard built before, the list held from before and one made
      // anew all refuse: the list is gone, it never was none.
      policy(`${real}/shared`);
      list(`${real}/shared`, agent.did);
      const loaded = loadPolicy(through);
      const guard = new Guard(loaded, { replayStore: new MemoryReplayStore(), log: false });
      const held = RevokedList.of(loaded);
      expect(held?.read()).toBeDefined();
      expect(await allowed(guard)).toBe(false);
      fs.mkdirSync(`${root}/later/release`, { recursive: true });
      if (laterHasShared) {
        fs.mkdirSync(`${root}/later/shared`);
        policy(`${root}/later/shared`);
      }
      fs.rmSync(`${work}/current`);
      fs.symlinkSync(`${root}/later/release`, `${work}/current`);
      for (const revoked of [held, RevokedList.of(loaded)]) {
        expect(() => revoked?.read()).toThrow(/the revoked list is not there/);
      }
      expect(await allowed(guard)).toBe(false);
    },
  );

  test('a policy is not taken for another one that had a list', () => {
    // Two different policies, one written with a `..` after a link. The one
    // that never had a list is not taken for the one that had.
    policy(`${real}/shared`);
    list(`${real}/shared`, agent.did);
    expect(RevokedList.of(loadPolicy(through))?.read()).toBeDefined();
    policy(`${work}/shared`);
    expect(RevokedList.of(loadPolicy(`shared/${NAME}`))?.read()).toBeUndefined();
  });

  test('a policy that is a link, whose file is gone for a moment', async () => {
    policy(`${real}/shared`);
    fs.symlinkSync(`${real}/shared/${NAME}`, `${work}/${NAME}`);
    const guard = guardOf(`${work}/${NAME}`);
    fs.rmSync(`${real}/shared/${NAME}`);
    list(`${real}/shared`, agent.did);
    expect(await allowed(guard)).toBe(false);
  });

  test('the identity folder and the personal policy', () => {
    const home = `${work}/current/../home`;
    expect(vouchDir({ HOME: '/h', VOUCH_DIR: '~/current/../id' })).toBe('/h/current/../id');
    expect(vouchDir({ HOME: '/h', VOUCH_DIR: '~' })).toBe('/h');
    expect(cliPolicyPath({ VOUCH_DIR: home })).toBe(`${home}/policy.json`);
    process.env.VOUCH_DIR = home;
    expect(realPath(new EncryptedFileKeyStore().directory)).toBe(`${real}/home/keys`);
  });

  test('a leading ~name in the identity folder is that user\'s home, as in Python and Go', () => {
    const me = os.userInfo();
    expect(vouchDir({ HOME: '/h', VOUCH_DIR: `~${me.username}/vouch` })).toBe(`${me.homedir}/vouch`);
    expect(vouchDir({ HOME: '/h', VOUCH_DIR: `~${me.username}` })).toBe(me.homedir);
    // Node can look up no other user, so the SDK refuses rather than guess.
    expect(() => vouchDir({ HOME: '/h', VOUCH_DIR: '~root-or-anyone-else/vouch' })).toThrow(/full path/);
  });

  test('a leading ~name is read the same way for a key file, a grant and a bundle', async () => {
    const me = os.userInfo();
    expect(expandHome(`~${me.username}/grant.json`)).toBe(`${me.homedir}/grant.json`);
    expect(expandHome(`~${me.username}//key.json`)).toBe(`${me.homedir}/key.json`);
    expect(expandHome('~/key.json', '/h')).toBe('/h/key.json');
    expect(expandHome('key/~/x')).toBe('key/~/x');
    expect(parseKeySpec(`~${me.username}/key.json`).value).toBe(`${me.homedir}/key.json`);
    // Never the file ./~name/... in the folder this runs in.
    fs.mkdirSync(`${work}/~someone-else`);
    fs.writeFileSync(`${work}/~someone-else/grant.json`, '{"it":"here"}');
    expect(() => expandHome('~someone-else/grant.json')).toThrow(/full path/);
    expect(() => parseKeySpec('~someone-else/key.json')).toThrow(/VOUCH_KEY=.*full path/);
    process.env.VOUCH_GRANT = '~someone-else/grant.json';
    await expect(grantFor(agent)).rejects.toThrow(/VOUCH_GRANT=.*full path/);
  });

  test('a key file, a grant, a token and a file of bindings', async () => {
    process.env.HOME = `${work}/current/..`;
    expect(realPath(parseKeySpec('~/key.json').value)).toBe(`${real}/key.json`);
    expect(realPath(parseKeySpec('~//key.json').value)).toBe(`${real}/key.json`);
    expect(realPath(pathAsWritten(expandHome(`${work}/current/../bindings.json`)))).toBe(`${real}/bindings.json`);
    fs.writeFileSync(`${real}/grant.json`, '{"it":"real"}');
    fs.writeFileSync(`${work}/grant.json`, '{"it":"text"}');
    process.env.VOUCH_GRANT = 'current/../grant.json';
    expect((await grantFor(agent)).parent).toEqual({ it: 'real' });
    process.env.VOUCH_GRANT = 'missing/../grant.json';
    await expect(grantFor(agent)).rejects.toThrow(/cannot be used/);
    for (const folder of [real, work]) {
      fs.mkdirSync(`${folder}/.vouch`);
      fs.writeFileSync(`${folder}/.vouch/sidecar-token`, folder === real ? 'real' : 'text', { mode: 0o600 });
    }
    expect(resolveSidecarToken()).toBe('real');
  });

  test('the home folder, when no identity folder is named', () => {
    expect(vouchDir({ HOME: `${work}/current/..` })).toBe(`${work}/current/../.vouch`);
    expect(realPath(cliPolicyPath({ HOME: `${work}/current/..` }))).toBe(`${real}/.vouch/policy.json`);
  });

  test('the sidecar program is the one in the folder the path means', () => {
    const program = (folder: string, says: string) => {
      fs.mkdirSync(folder, { recursive: true });
      fs.writeFileSync(`${folder}/vouch-sidecar`, `#!/bin/sh\necho ${says}\n`, { mode: 0o700 });
    };
    for (const kind of ['bin', 'go/bin']) {
      program(`${real}/${kind}`, 'real');
      program(`${work}/${kind}`, 'text');
    }
    const through = `${work}/current/..`;
    const none = `${work}/none`;
    for (const env of [
      { PATH: `${through}/bin`, HOME: none },
      { PATH: '', HOME: none, GOPATH: through },
      { PATH: '', HOME: through },
    ]) {
      expect(fs.readFileSync(findSidecarBinary(env), 'utf8')).toContain('echo real');
    }
    expect(realPath(cacheDir({ HOME: through }))).toBe(`${real}/.vouch/bin`);
  });
});
