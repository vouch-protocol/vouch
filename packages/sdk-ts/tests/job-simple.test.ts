/**
 * Job cards in a few lines: `lead.helper({ actions })` makes a helper under
 * the card, `helper.signCall(...)` signs one call, and
 * `guard.checkCall(request)` decides it. The log says a repeated refusal
 * once, a missing live pass is named, a copy that hands on what it may not
 * is named, and a replica comes back as an AgentIdentity.
 *
 * Each test is adversarial: a changed argument, a widened helper, a forged
 * request, a copy that makes copies. The same story as Python's
 * tests/test_job_simple.py.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, policyFromObject } from '../src/index';
import { mintedInMemoryCount, sayMinted } from '../src/agent';
import { attachSignature, prepareProof } from '../src/data-integrity';
import { REPLICA_OF, chainLinks, grantDigest } from '../src/grant-chain';
import { MemoryJobStore, jobCallResource, jobRule } from '../src/job';
import { issueReplicaIdentity } from '../src/replica';
import type { VouchCredential } from '../src/vc';

const TARGET = 'shop';
const TOOLS = [
  { name: 'look_up_customer', arguments: ['customer_id'] },
  { name: 'send_email', arguments: ['to', 'body'] },
  { name: 'deploy', arguments: ['env'] },
];
const PROMPT = 'Look up 20 customers and send 1 email to asha@acme.com. Deploy when done';
const REPLICA_WORDS = 'a copy of an agent cannot hand this on: ask the agent it was copied from';

type Obj = Record<string, unknown>;

function policyFor(owner: AgentIdentity) {
  return policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { roots: [owner.did] },
      checks: { revocation: false },
      rules: [
        {
          did: '*',
          allow: ['look_up_customer', 'send_email', 'deploy'].map((action) => ({ action, resource: 'job:*/*' })),
        },
      ],
    },
    { env: {} },
  );
}

async function job(opts: { log?: boolean } = {}) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const lead = await AgentIdentity.create(undefined, { persist: false });
  const store = new MemoryJobStore();
  const card = await owner.jobCard(PROMPT, { to: lead.did, tools: TOOLS, target: TARGET, store, approve: () => true });
  const guard = new Guard(policyFor(owner), {
    jobStore: store,
    replayStore: new MemoryReplayStore(),
    audit: false,
    ...(opts.log ? {} : { log: false }),
  });
  return { owner, lead, card, guard, store };
}

const cardIdOf = (card: VouchCredential): string =>
  String((card.credentialSubject as unknown as { intent: { resource: string } }).intent.resource).slice('job:'.length);

afterEach(() => {
  delete process.env.VOUCH_GRANT;
  delete process.env.NODE_DEBUG;
  vi.restoreAllMocks();
});

describe('one line each: helper, signCall, checkCall', () => {
  it("Ram's story: one lead, twenty helpers, one card", async () => {
    const { lead, card, guard, store } = await job();
    const helpers: AgentIdentity[] = [];
    for (let i = 0; i < 20; i += 1) {
      helpers.push(await lead.helper({ actions: ['look_up_customer', 'send_email'], parentCredential: card }));
    }
    expect(new Set(helpers.map((h) => h.did)).size).toBe(20);
    const looked = [];
    for (let i = 0; i < 100; i += 1) {
      const request = await helpers[i % 20].signCall('look_up_customer', { customer_id: `C${i}` }, { target: TARGET });
      looked.push(await guard.checkCall(request));
    }
    expect(looked.filter((d) => d.allowed).length).toBe(20);
    expect(new Set(looked.filter((d) => !d.allowed).map((d) => d.code))).toEqual(new Set(['job_full']));
    const emails = [];
    for (const h of helpers) {
      emails.push(await guard.checkCall(await h.signCall('send_email', { to: 'asha@acme.com', body: 'Done.' })));
    }
    expect(emails.filter((d) => d.allowed).length).toBe(1);
    const deploy = await guard.checkCall(await lead.signCall('deploy', { env: 'prod' }, { parentCredential: card }));
    expect(deploy.allowed).toBe(false);
    expect(deploy.code).toBe('job_ask');
    const family = new Set(store.read().members.map((m) => m.did));
    for (const h of helpers) expect(family.has(h.did)).toBe(true);
    // The owner sees one entry per card line, each agent once under it (the core's job.requests).
    const { lines } = jobRule<{ lines: string[] }>('job.requests', {
      requests: store.read().requests,
      card: (card.credentialSubject as unknown as { intent: { policy: { job: unknown } } }).intent.policy.job,
    });
    const entries = lines.filter((line) => !line.startsWith('  - '));
    expect(entries.length).toBe(3);
    expect(lines.length).toBe(3 + 1 + 20 + 19);
    expect(lines[0]).toBe('deploy: 1 call from 1 agent waits for you, because it needs your yes.');
    expect(lines[1]).toBe(`  - ${lead.did} asked 1 time. Say yes to its first with: vouch job approve 100`);
    expect(entries[1]).toBe('look_up_customer: 80 calls from 20 agents wait for you, because its limit of 20 is reached.');
    expect(entries[2]).toBe('send_email: 19 calls from 19 agents wait for you, because its limit of 1 is reached.');
  });

  it('a helper of a helper counts with the family and needs no card', async () => {
    const { lead, card, guard, store } = await job();
    const helper = await lead.helper({ actions: ['look_up_customer'], parentCredential: card });
    const grand = await helper.helper({ actions: ['look_up_customer'] });
    expect((await guard.checkCall(await grand.signCall('look_up_customer', { customer_id: 'C1' }))).allowed).toBe(true);
    expect((await guard.checkCall(await helper.signCall('look_up_customer', { customer_id: 'C2' }))).allowed).toBe(true);
    expect(store.read().lines[0].n).toBe(2);
  });

  it('a helper is never wider than the agent that made it', async () => {
    const { lead, card } = await job();
    const helper = await lead.helper({ actions: ['look_up_customer'], parentCredential: card });
    await expect(helper.helper({ actions: ['send_email'] })).rejects.toThrow();
    await expect(helper.signCall('send_email', { to: 'asha@acme.com', body: 'x' })).rejects.toThrow(
      "cannot sign 'send_email': this agent's grant does not give it 'send_email'",
    );
    await expect(helper.signCall('wire_money', { amount: 5 })).rejects.toThrow(/not on this job card/);
    await expect(helper.signCall('look_up_customer', { customer_id: 'C1' }, { target: 'prod' })).rejects.toThrow(/'shop'/);
    await expect(lead.helper({ actions: 'look_up_customer' as never, parentCredential: card })).rejects.toThrow(
      /list of tool names/,
    );
    await expect(lead.helper({ actions: [], parentCredential: card })).rejects.toThrow(/list of tool names/);
    await expect(lead.helper({ actions: [''], parentCredential: card })).rejects.toThrow(/list of tool names/);
  });

  it('an agent with no card signs no call', async () => {
    const lead = await AgentIdentity.create(undefined, { persist: false });
    await expect(lead.signCall('look_up_customer', { customer_id: 'C1' })).rejects.toThrow(/holds no job card/);
    await expect(lead.helper({ actions: ['look_up_customer'] })).rejects.toThrow(/holds no job card/);
  });

  it('the card comes from VOUCH_GRANT', async () => {
    const { lead, card, guard } = await job();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-card-'));
    const file = path.join(dir, 'card.json');
    fs.writeFileSync(file, JSON.stringify(card));
    process.env.VOUCH_GRANT = file;
    const helper = await lead.helper({ actions: ['look_up_customer'] });
    expect((await guard.checkCall(await helper.signCall('look_up_customer', { customer_id: 'C1' }))).allowed).toBe(true);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('the lead keeps the card it was given once', async () => {
    const { lead, card, guard } = await job();
    const first = await lead.helper({ actions: ['look_up_customer'], parentCredential: card });
    const second = await lead.helper({ actions: ['look_up_customer'] });
    expect(second.did).not.toBe(first.did);
    expect((await guard.checkCall(await second.signCall('look_up_customer', { customer_id: 'C1' }))).allowed).toBe(true);
    expect((await guard.checkCall(await lead.signCall('look_up_customer', { customer_id: 'C2' }))).allowed).toBe(true);
  });

  it('checkCall takes what came with the call, and the request alone says what the call is', async () => {
    const { lead, card, guard } = await job();
    const request = await lead.signCall('look_up_customer', { customer_id: 'C1' }, { parentCredential: card });
    const seen: unknown[] = [];
    const real = guard.check.bind(guard);
    (guard as unknown as { check: typeof guard.check }).check = (credential, call) => {
      seen.push(call);
      return real(credential, call);
    };
    const livePass = { type: ['VerifiableCredential', 'LivePass'] };
    await guard.checkCall(request, { livePass });
    expect((seen[0] as { livePass?: unknown }).livePass).toEqual(livePass);
    expect((seen[0] as { arguments?: unknown }).arguments).toEqual({ customer_id: 'C1' });
    for (const name of ['action', 'resource', 'arguments']) {
      await expect(guard.checkCall(request, { [name]: 'x' } as never)).rejects.toThrow(/from the request alone/);
    }
  });

  it('changed arguments are refused and take no slot', async () => {
    const { lead, card, guard, store } = await job();
    const helper = await lead.helper({ actions: ['look_up_customer'], parentCredential: card });
    const request = await helper.signCall('look_up_customer', { customer_id: 'C1' });
    request.arguments.customer_id = 'C2';
    const decision = await guard.checkCall(request);
    expect(decision.allowed).toBe(false);
    expect(decision.detail).toBe('intent.resource does not match these arguments');
    expect(store.read().lines).toEqual([]);
  });

  it('a forged or odd request is refused and never throws', async () => {
    const { lead, card, guard } = await job();
    const good = await lead.signCall('look_up_customer', { customer_id: 'C1' }, { parentCredential: card });
    const { credential: _left, ...noCredential } = good;
    const circular: Obj = { action: 'look_up_customer' };
    circular.arguments = circular;
    const cases: Array<[unknown, string]> = [
      [noCredential, 'no credential'],
      [{ ...good, resource: 'job:x' }, 'credential does not match request'],
      [{ ...good, action: 'deploy' }, 'credential does not match request'],
      ['not json', 'credential does not match request'],
      [new Uint8Array([0xff, 0xfe]), 'credential does not match request'],
      [null, 'credential does not match request'],
      [undefined, 'credential does not match request'],
      [[good], 'credential does not match request'],
      [JSON.stringify({ ...good, credential: 'text' }), 'credential not readable'],
      [' '.repeat(10_000_000), 'credential does not match request'],
      [{ ...good, arguments: { customer_id: 10n } }, 'credential not readable'],
      [circular, 'credential not readable'],
    ];
    for (const [request, reason] of cases) {
      const decision = await guard.checkCall(request);
      expect(decision.allowed, String(reason)).toBe(false);
      expect(decision.reason, JSON.stringify(decision)).toBe(reason);
    }
    // The same signed call twice: the second is refused, and counts nothing.
    expect((await guard.checkCall(JSON.stringify(good))).allowed).toBe(true);
    expect((await guard.checkCall(good)).allowed).toBe(false);
  });

  it('a card from someone the guard does not trust is refused', async () => {
    const { guard } = await job();
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const lead = await AgentIdentity.create(undefined, { persist: false });
    const fake = await stranger.jobCard(PROMPT, {
      to: lead.did,
      tools: TOOLS,
      target: TARGET,
      store: new MemoryJobStore(),
      approve: () => true,
    });
    const request = await lead.signCall('look_up_customer', { customer_id: 'C1' }, { parentCredential: fake });
    expect((await guard.checkCall(request)).allowed).toBe(false);
  });
});

describe('fewer log lines', () => {
  it('twenty helpers say "minted" once, and one helper\'s repeated refusal is counted', async () => {
    const { lead, card, guard } = await job({ log: true });
    const warned = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});
    const before = mintedInMemoryCount();
    const helpers: AgentIdentity[] = [];
    for (let i = 0; i < 20; i += 1) helpers.push(await lead.helper({ actions: ['send_email'], parentCredential: card }));
    // One email to Asha is allowed; one helper then asks eight times.
    for (const h of [helpers[0], ...Array(8).fill(helpers[1])] as AgentIdentity[]) {
      await guard.checkCall(await h.signCall('send_email', { to: 'asha@acme.com', body: 'x' }));
    }
    expect(mintedInMemoryCount()).toBe(before + 20);
    expect(warned.mock.calls.filter(([line]) => String(line).includes('minted identity'))).toEqual([]);
    const denies = () => logged.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('DENY'));
    expect(denies().length).toBe(5);
    const who = denies()[0].split(/\s+/)[1];
    // Adversarial: every other helper's refusal is its own, said in full,
    // even after the first used up its five lines.
    logged.mockClear();
    for (const h of helpers.slice(2)) await guard.checkCall(await h.signCall('send_email', { to: 'asha@acme.com', body: 'x' }));
    expect(denies().length).toBe(18);
    logged.mockClear();
    // What the guard says on its own after 10 seconds, and when the program ends.
    (guard as unknown as { denyLines: { flush(): void } }).denyLines.flush();
    expect(denies().length).toBe(1);
    expect(denies()[0].startsWith(`DENY x3  ${who}  `)).toBe(true);
    // Verbose: every line.
    logged.mockClear();
    process.env.NODE_DEBUG = 'vouch';
    for (const h of helpers.slice(0, 3)) await guard.checkCall(await h.signCall('send_email', { to: 'asha@acme.com', body: 'y' }));
    expect(denies().filter((line) => line.startsWith('DENY ')).length).toBe(3);
    // One summary at the end.
    warned.mockClear();
    sayMinted();
    expect(String(warned.mock.calls[0]?.[0])).toMatch(/identities made in memory only in this run; none were saved\.$/);
  });

  it('a refusal prints in full again in each new window, and each caller and resource is its own', async () => {
    const { guard } = await job({ log: true });
    type Lines = new (write: (line: string) => void, now: () => number) => {
      say(issuer: string, action: string, resource: string, words: string, line: string): void;
      flush(): void;
    };
    const Made = (guard as unknown as { denyLines: { constructor: Lines } }).denyLines.constructor;
    const said: string[] = [];
    let at = 1_000_000;
    const lines = new Made((line) => said.push(line), () => at);
    const refuse = (n: number, issuer = 'did:key:z6MkA', resource = 'sha256:r') => {
      for (let i = 0; i < n; i += 1) lines.say(issuer, 'sha256:a', resource, 'job limit reached', `DENY   ${issuer} ${resource}`);
    };
    refuse(7);
    expect(said.length).toBe(5);
    // The window ends: its count is said, and the next five print in full.
    at += 10_000;
    refuse(5);
    expect(said[5].startsWith('DENY x2  did:key:z6MkA  sha256:a  sha256:r  job limit reached')).toBe(true);
    expect(said.slice(6)).toEqual(Array(5).fill('DENY   did:key:z6MkA sha256:r'));
    refuse(1, 'did:key:z6MkB');
    refuse(1, 'did:key:z6MkA', 'sha256:other');
    expect(said.slice(-2)).toEqual(['DENY   did:key:z6MkB sha256:r', 'DENY   did:key:z6MkA sha256:other']);
  });

  it('a log function of your own gets every line', async () => {
    const { lead, card, owner, store } = await job();
    const lines: string[] = [];
    const guard = new Guard(policyFor(owner), {
      jobStore: store,
      replayStore: new MemoryReplayStore(),
      audit: false,
      log: (line) => lines.push(line),
    });
    for (let i = 0; i < 3; i += 1) {
      await guard.checkCall(await lead.signCall('send_email', { to: 'eve@evil.example', body: `${i}` }, { parentCredential: card }));
    }
    expect(lines.filter((line) => line.startsWith('DENY ')).length).toBe(3);
  });
});

describe('a replica is an AgentIdentity, and the replica rule names its words', () => {
  it('under a card, a replica helper counts with the family, and a copy of a copy is refused', async () => {
    const { lead, card, guard, store } = await job();
    const { replica, grant } = await issueReplicaIdentity(lead, { parentCredential: card });
    expect(replica).toBeInstanceOf(AgentIdentity);
    expect(Array.isArray(grant)).toBe(true);
    const helper = await replica.helper({ actions: ['look_up_customer'] });
    expect((await guard.checkCall(await helper.signCall('look_up_customer', { customer_id: 'C1' }))).allowed).toBe(true);
    expect((await guard.checkCall(await replica.signCall('look_up_customer', { customer_id: 'C2' }))).allowed).toBe(true);
    expect(store.read().lines[0].n).toBe(2);
    const members = new Map(store.read().members.map((m) => [m.did, m.parent]));
    expect(members.get(helper.did)).toBe(replica.did);
    // A replica of the replica is refused when it is signed.
    await expect(issueReplicaIdentity(replica)).rejects.toThrow(/replica_chain_too_long/);
    // A replica's helper may not make a replica either.
    await expect(issueReplicaIdentity(helper)).rejects.toThrow(/replica_chain_too_long/);

    // Made by hand anyway (an SDK without the rule): the guard names why.
    const held = (grant as VouchCredential[]).slice();
    const copy = await AgentIdentity.create(undefined, { persist: false });
    const loose = (await replica.signer.sign({
      intent: {
        action: ['look_up_customer'],
        target: TARGET,
        resource: `job:${cardIdOf(card)}`,
        delegatee: copy.did,
        [REPLICA_OF]: replica.did,
      } as never,
    })) as unknown as Obj;
    const { proof: _gone, ...body } = loose;
    (body.credentialSubject as Obj).parentGrantDigest = grantDigest(held[held.length - 1]);
    const signer = replica.signer;
    const prepared = prepareProof(body, {
      verificationMethod: signer.verificationMethodId(),
      created: new Date(String(body.validFrom)),
    });
    const forged = { ...body, proof: attachSignature(prepared.proof, await signer.signBytes(prepared.signingInput)) };
    const chain = [...held, forged] as unknown as Obj[];
    const args = { customer_id: 'C3' };
    const intent = { action: 'look_up_customer', target: TARGET, resource: jobCallResource(cardIdOf(card), args) };
    const call = await copy.signer.sign({ intent: intent as never, delegationChain: chainLinks(chain, intent) as never });
    const decision = await guard.checkCall({ action: 'look_up_customer', arguments: args, credential: call });
    expect(decision.allowed).toBe(false);
    expect(decision.detail).toBe(REPLICA_WORDS);
    expect(decision.help ?? '').toMatch(/copy/);
  });

  it('without a card, a replica still hands nothing on', async () => {
    const parent = await AgentIdentity.create(undefined, { persist: false });
    const { replica, grant } = await issueReplicaIdentity(parent, {
      action: 'read',
      target: 'inbox',
      resource: 'https://mail.example/inbox',
    });
    expect(replica).toBeInstanceOf(AgentIdentity);
    expect(replica.did).not.toBe(parent.did);
    expect(Array.isArray(grant)).toBe(false);
    const other = await AgentIdentity.create(undefined, { persist: false });
    await expect(
      replica.delegate({ to: other.did, action: 'read', target: 'inbox', resource: 'https://mail.example/inbox' }),
    ).rejects.toThrow(/replica_chain_too_long/);
    // The replica works under its grant with no parentCredential.
    const call = await replica.sign({ action: 'read', target: 'inbox', resource: 'https://mail.example/inbox/1' });
    expect((await replica.verify(call, { trustedRoot: [parent.did] })).valid).toBe(true);
    await expect(
      issueReplicaIdentity(parent, { action: 'read', target: 'i', resource: 'r', replica: 'x' as never }),
    ).rejects.toThrow(TypeError);
  });
});
