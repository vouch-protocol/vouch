/**
 * The job counter in a folder (`FileJobStore`), the one every guard on a
 * computer shares: it plays the counter and edge vectors exactly as the
 * memory counter does, keeps the core's folder layout, refuses a folder
 * others may change, and is what a guard in Node counts in when it is given
 * no store of its own. On Windows the folder's access list is what is
 * checked: the Windows tests run on the Windows CI job.
 */

import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, policyFromObject, requireGuard } from '../src/index';
import { checkJobCall, issueJobCard, jobAnswer, jobCallResource, jobRule, newJobIds, type JobCheck, type JobRequest } from '../src/job';
import { FileJobStore, jobsFolder } from '../src/job-file';

const dir = path.join(__dirname, '../../../test-vectors/job');
const load = (name: string) => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
const COUNTER = load('counter.json');
const EDGE = load('edge.json');

let home: string;
const saved = { VOUCH_DIR: process.env.VOUCH_DIR };

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-job-file-'));
  fs.chmodSync(home, 0o700);
  process.env.VOUCH_DIR = path.join(home, '.vouch');
});

afterEach(() => {
  if (saved.VOUCH_DIR === undefined) delete process.env.VOUCH_DIR;
  else process.env.VOUCH_DIR = saved.VOUCH_DIR;
  fs.rmSync(home, { recursive: true, force: true });
});

function stripState(request: JobRequest): Omit<JobRequest, 'approved' | 'used'> {
  const { approved: _a, used: _u, ...rest } = request;
  return rest;
}

const posix = process.platform !== 'win32';
const windows = !posix;
/** On Windows each store asks PowerShell about its folder, which takes a second or two. */
const SLOW = windows ? 120_000 : undefined;

describe('the folder counter plays the shared vectors', { timeout: SLOW }, () => {
  it('plays the counter vector step by step', () => {
    const store = new FileJobStore(COUNTER.storeId, { create: true });
    COUNTER.steps.forEach(
      (step: { what: string; now: string; check: JobCheck; arguments: Record<string, unknown>; taken: unknown; answer: unknown }, i: number) => {
        for (const event of COUNTER.events as { after: number; kind: string; n: number; seed: string; seconds: number; now: string; mldsaSecretKey: string }[]) {
          if (event.after !== i) continue;
          if (event.kind === 'stop') {
            store.stop();
            continue;
          }
          const request = store.read().requests[event.n - 1];
          const { approval } = jobRule<{ approval: Record<string, unknown> }>('approval.build', {
            card: COUNTER.card,
            request: stripState(request),
            now: event.now,
            seconds: event.seconds,
            seed: event.seed,
            mldsaSecretKey: event.mldsaSecretKey,
          });
          store.approve(event.n, approval, COUNTER.card, event.now);
        }
        const taken = step.check.kind === 'free' ? store.free(step.check) : store.take(step.check, step.arguments, step.now);
        const { usedApproval: _used, ...said } = taken;
        expect(said, step.what).toEqual(step.taken);
        expect(jobAnswer(step.check, taken), step.what).toEqual(step.answer);
      },
    );
    const held = store.read();
    expect(held.lines).toEqual(COUNTER.end.lines);
    expect(held.requests.map(({ requestId: _id, ...rest }) => rest)).toEqual(COUNTER.end.requests);
    const byDid = (a: { did: string }, b: { did: string }) => (a.did < b.did ? -1 : a.did > b.did ? 1 : 0);
    expect([...held.members].sort(byDid)).toEqual([...COUNTER.end.members].sort(byDid));
  });

  it('plays the edge vector: shares, a yes as a file and a signed stop', () => {
    const card = EDGE.card;
    const stores = new Map<string, FileJobStore>();
    const at = (id: string): FileJobStore => {
      if (!stores.has(id)) stores.set(id, new FileJobStore(id, { create: true }));
      return stores.get(id)!;
    };
    EDGE.steps.forEach((step: Record<string, any>, i: number) => {
      for (const event of EDGE.events) {
        if (event.after !== i) continue;
        if (event.kind === 'approve') at(event.store).approve(event.n, event.approval, card, event.now);
        else at(event.store).stop(event.stop, event.card ?? card, event.now);
      }
      const checked = checkJobCall({ credential: step.credential, call: step.call, storeId: step.store });
      expect(checked, `step ${i}: ${step.what}`).toEqual(step.check);
      let taken: Record<string, unknown>;
      if ('refusal' in checked) taken = { answer: 'unavailable' };
      else if (checked.kind === 'free') taken = at(step.store).free(checked);
      else {
        taken = at(step.store).take(checked, step.call.arguments, step.now);
        delete taken.usedApproval;
      }
      expect(taken, `step ${i}: ${step.what}`).toEqual(step.taken);
      expect(jobAnswer(checked, taken as never)).toEqual(step.answer);
    });
    // The folder keeps a request's id with no boot text: it survives a restart.
    for (const id of EDGE.alone) expect(at(id).read()).toEqual(EDGE.end[id]);
    expect(at(EDGE.hub).read().lines).toEqual(EDGE.end[EDGE.hub].lines);
  });
});

describe('the folder is the one every language counts in', { timeout: SLOW }, () => {
  it("keeps the core's layout under $VOUCH_DIR/jobs/<store id>", () => {
    const { storeId } = newJobIds();
    const store = new FileJobStore(storeId, { create: true });
    expect(store.folder).toBe(path.join(jobsFolder(), storeId));
    expect(JSON.parse(fs.readFileSync(path.join(store.folder, 'store.json'), 'utf8'))).toEqual({ format: 1, storeId });
    for (const part of ['lines', 'creds', 'requests', 'calls', 'approvals', 'used', 'members']) {
      expect(fs.statSync(path.join(store.folder, part)).isDirectory()).toBe(true);
    }
    if (posix) expect(fs.statSync(store.folder).mode & 0o777).toBe(0o700);
  });

  it('refuses every call when the store is not there, or names another id', () => {
    const step = COUNTER.steps[0];
    const missing = new FileJobStore(COUNTER.storeId);
    expect(missing.take(step.check, step.arguments, step.now).answer).toBe('unavailable');
    expect(() => missing.read()).toThrow(/cannot look at|no job counter/);
    const other = newJobIds().storeId;
    const made = new FileJobStore(other, { create: true });
    const swapped = new FileJobStore(COUNTER.storeId, { folder: made.folder });
    expect(swapped.take(step.check, step.arguments, step.now)).toEqual({ answer: 'wrong_store' });
  });

  it.runIf(posix)('refuses a folder others may write in, and says how to fix one above it', () => {
    const store = new FileJobStore(COUNTER.storeId, { create: true });
    const step = COUNTER.steps[0];
    fs.chmodSync(store.folder, 0o770);
    expect(store.take(step.check, step.arguments, step.now)).toMatchObject({ answer: 'unavailable' });
    expect(() => store.read()).toThrow(/others may write/);
    fs.chmodSync(store.folder, 0o700);
    fs.chmodSync(jobsFolder(), 0o777);
    expect(() => store.read()).toThrow(/chmod go-w/);
    fs.chmodSync(jobsFolder(), 0o700);
    expect(store.read().storeId).toBe(COUNTER.storeId);
  });

  it('refuses a store folder that is a link', () => {
    const real = new FileJobStore(newJobIds().storeId, { create: true });
    const linked = path.join(jobsFolder(), COUNTER.storeId);
    // A junction on Windows, which needs no special right to make.
    fs.symlinkSync(real.folder, linked, windows ? 'junction' : 'dir');
    expect(() => new FileJobStore(COUNTER.storeId).read()).toThrow(/is not a folder/);
  });

  it('refuses a store id that is not one', () => {
    expect(() => new FileJobStore('st_../../etc')).toThrow(/store id/);
    expect(() => new FileJobStore('../x')).toThrow(/store id/);
  });

  it('takes over a lock file left by a program that ended, and waits for a live one', () => {
    const store = new FileJobStore(COUNTER.storeId, { create: true });
    const step = COUNTER.steps.find((s: { check: JobCheck }) => s.check.kind !== 'free');
    const key = (step.check.takes as { keyHex: string }[])[0].keyHex;
    const line = path.join(store.folder, 'lines', key);
    fs.mkdirSync(path.join(line, 'v'), { recursive: true, mode: 0o700 });
    const lock = path.join(line, '.vouch-job.lock');
    // A program number that is not running, on this computer: left behind.
    let place = os.hostname();
    if (process.platform === 'linux') {
      const boot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
      place += `/${boot}/${fs.statSync('/proc/self/ns/pid', { bigint: true }).ino}/1/none/0`;
    }
    fs.writeFileSync(lock, `999999999@${place}\n`);
    // The host alone is how 5.0.0 wrote it: that one goes after ten minutes.
    const old = new Date(Date.now() - 660_000);
    fs.utimesSync(lock, old, old);
    expect(store.take(step.check, step.arguments, step.now).answer).toBe('allowed');
    expect(fs.existsSync(lock)).toBe(false);
  });

  it('starts again once its lock is another one', () => {
    const store = new FileJobStore(COUNTER.storeId, { create: true });
    const step = COUNTER.steps.find((s: { check: JobCheck }) => s.check.kind !== 'free');
    const line = path.join(store.folder, 'lines', (step.check.takes as { keyHex: string }[])[0].keyHex);
    const lock = path.join(line, '.vouch-job.lock');
    const nodeFs = process.getBuiltinModule('node:fs');
    const real = nodeFs.writeFileSync.bind(nodeFs);
    // While the new count is written, another take has a turn of its own.
    let turns = 0;
    const spy = vi.spyOn(nodeFs, 'writeFileSync').mockImplementation((file, data, options) => {
      if (typeof file === 'number' && String(data).startsWith('{"n":') && ++turns === 1) {
        fs.unlinkSync(lock);
        real(path.join(line, 'count'), '{"n":4,"total":0}');
      }
      return real(file, data, options);
    });
    const late = store.take(step.check, step.arguments, step.now);
    spy.mockRestore();
    expect(late.answer).toBe('allowed');
    expect(turns).toBe(2);
    expect(JSON.parse(fs.readFileSync(path.join(line, 'count'), 'utf8')).n).toBe(5);
    expect(fs.readdirSync(line).sort()).toEqual(['count', 'v']);
  });
});

describe('a guard in Node counts in the folder store by default', { timeout: SLOW }, () => {
  async function family(body: Record<string, unknown>) {
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const store = new FileJobStore(newJobIds().storeId, { create: true });
    const card = await issueJobCard(owner, agent.did, body as never, { storeId: store.storeId, target: 'acme-dev' });
    const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
    const policy = policyFromObject(
      {
        version: 1,
        target: 'acme-dev',
        trust: { roots: [owner.did] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore() });
    const sign = (action: string, args: Record<string, unknown>) =>
      agent.sign({ intent: { action, target: 'acme-dev', resource: jobCallResource(cardId, args) }, parentCredential: card });
    return { store, guard, sign };
  }

  it('counts each call in the folder, and stops at the limit', async () => {
    const { store, guard, sign } = await family({
      title: 'Look up 1 customer',
      endsIn: 3600,
      lines: [{ action: 'crm_lookup', different: 'customer_id', max: 1 }],
    });
    const ran: unknown[] = [];
    const lookup = requireGuard(guard, async (a: Record<string, unknown>) => ran.push(a), { action: 'crm_lookup' });
    await lookup({ customer_id: 'C1', credential: await sign('crm_lookup', { customer_id: 'C1' }) });
    await expect(lookup({ customer_id: 'C2', credential: await sign('crm_lookup', { customer_id: 'C2' }) })).rejects.toThrow();
    expect(ran).toHaveLength(1);
    expect(store.read().lines.map((l) => l.values)).toEqual([1]);
    expect(store.read().requests.map((r) => r.kind)).toEqual(['full']);
  });

  it('judges the card on the set of arguments that was signed', async () => {
    const { guard, sign } = await family({
      title: 'Email Asha',
      endsIn: 3600,
      lines: [{ action: 'send_email', max: 2, where: { to: { value: 'asha@acme.com' } } }],
    });
    const call = async (signed: Record<string, unknown>, args: Record<string, unknown>, asSent: Record<string, unknown>) => {
      const credential = await sign('send_email', signed);
      return guard.check(credential, { action: 'send_email', resource: '', arguments: args, argumentsAsSent: asSent });
    };
    const filled = { to: 'asha@acme.com', body: '' };
    // Signed with the tool's default filled in, or as sent: both count.
    expect((await call(filled, filled, { to: 'asha@acme.com' })).allowed).toBe(true);
    expect((await call({ to: 'asha@acme.com' }, filled, { to: 'asha@acme.com' })).allowed).toBe(true);
    // A ruled argument the call left out is judged as left out, whatever the default.
    const left = await call({}, { to: 'asha@acme.com' }, {});
    expect(left.allowed).toBe(false);
    expect(left.code).toBe('job_outside');
  });
});

describe.runIf(windows)('on Windows the folder is this user\'s alone, by the core\'s rule', { timeout: SLOW }, () => {
  const system = (name: string) => path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', name);
  const icacls = (...args: string[]) => execFileSync(system('icacls.exe'), args, { encoding: 'utf8' });
  const powershell = (command: string, env: Record<string, string> = {}) =>
    execFileSync(system(path.join('WindowsPowerShell', 'v1.0', 'powershell.exe')), ['-NoProfile', '-NonInteractive', '-Command', command], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    }).trim();
  /** The folder's access list in Windows' text form. */
  const sddl = (folder: string) => powershell('(Get-Acl -LiteralPath $env:VOUCH_TEST_FOLDER).Sddl', { VOUCH_TEST_FOLDER: folder });
  /**
   * How Windows writes this user in that text form: the full SID, or a short
   * name for a well-known account (`LA` for the built-in Administrator, which
   * the CI runner is). Windows makes it from this user's own SID, so it names
   * this user and nobody else.
   */
  const me = () =>
    powershell(
      '$s = New-Object System.Security.AccessControl.DirectorySecurity; ' +
        '$s.SetOwner([System.Security.Principal.WindowsIdentity]::GetCurrent().User); ' +
        "$s.GetSecurityDescriptorSddlForm('Owner')",
    ).replace(/^O:/, '');
  const EVERYONE = '*S-1-1-0';

  it('makes the store folder owned by this user, with an access list that names this user alone', () => {
    const store = new FileJobStore(newJobIds().storeId, { create: true });
    const text = sddl(store.folder);
    const owner = me();
    expect(owner).toMatch(/^([A-Z]{2}|S-1-[0-9-]+)$/);
    expect(text.startsWith(`O:${owner}G:`) || text.startsWith(`O:${owner}D:`), text).toBe(true);
    expect(text.endsWith(`D:P(A;OICI;FA;;;${owner})`), text).toBe(true);
    // What is made inside takes the same entry on, and nothing else.
    expect(sddl(path.join(store.folder, 'lines'))).toMatch(new RegExp(`D:(AI|PAI)?\\(A;OICIID;FA;;;${owner}\\)$`));
    expect(store.read().storeId).toBe(store.storeId);
  });

  it('refuses a folder others may change, names the icacls command, and counts again once it is run', () => {
    // The step counts in the vectors' store, so the store has that id.
    const made = new FileJobStore(COUNTER.storeId, { create: true });
    const step = COUNTER.steps[0];
    icacls(made.folder, '/grant', `${EVERYONE}:(OI)(CI)M`);
    const store = new FileJobStore(made.storeId);
    expect(store.take(step.check, step.arguments, step.now)).toMatchObject({ answer: 'unavailable' });
    let why = '';
    try {
      store.read();
    } catch (error) {
      why = (error as Error).message;
    }
    expect(why).toMatch(/^others may change the job counter in .* Everyone \(S-1-1-0\); to fix it, run: icacls "/);
    const fix = why.split('to fix it, run: ')[1].replace(/\), so its counts cannot be trusted$/, '');
    const args = [...fix.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2]).slice(1);
    icacls(...args);
    expect(new FileJobStore(made.storeId).read().storeId).toBe(made.storeId);
  });

  it('refuses the store when others may rename what is in a folder above it', () => {
    const store = new FileJobStore(newJobIds().storeId, { create: true });
    icacls(jobsFolder(), '/grant', `${EVERYONE}:(DC)`);
    try {
      expect(() => new FileJobStore(store.storeId).read()).toThrow(/^others may rename folders in .*so they could swap the job counter in .*to fix it, run: icacls/);
    } finally {
      icacls(jobsFolder(), '/remove:g', EVERYONE);
    }
    expect(new FileJobStore(store.storeId).read().storeId).toBe(store.storeId);
  });

  it('asks about a folder once for each store object: nobody else can change it after it passes', () => {
    const store = new FileJobStore(newJobIds().storeId, { create: true });
    expect(store.read().storeId).toBe(store.storeId);
    icacls(store.folder, '/grant', `${EVERYONE}:(OI)(CI)M`);
    expect(store.read().storeId).toBe(store.storeId);
    expect(() => new FileJobStore(store.storeId).read()).toThrow(/Everyone \(S-1-1-0\)/);
  });
});
