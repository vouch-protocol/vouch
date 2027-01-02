import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { limitsCall } from '../src/limits/store';
import { withRealDefaults } from './pq-defaults-helper';
import {
  AuthorityEpochs,
  Guard,
  InputLevels,
  IssuingEpochs,
  LimitStore,
  MemoryLimitStore,
  MemoryReplayStore,
  Signer,
  TaskGrantGuard,
  buildDecisionRecord,
  compileTask,
  endWorkerAuthority,
  generateDidKeyIdentity,
  inputPolicy,
  peerGrant,
  publishTo,
  replayKey,
  signDecisionRecord,
  signGovernedCall,
  signOwnerRequest,
  signPeerMessage,
  toolPolicy,
  verifyDecisionRecord,
} from '../src';

const v = JSON.parse(readFileSync(new URL('../../../test-vectors/governor/vector.json', import.meta.url), 'utf8'));

/** The signer of one of the vector's people, from their seed, with the ML-DSA key the vector holds. */
function person(name: string): Signer {
  const p = v.people[name];
  const seed = Buffer.from(p.seed, 'hex');
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const jwk = key.export({ format: 'jwk' });
  const mldsaKey = {
    publicKey: Buffer.from(p.mldsaPublicKey, 'base64'),
    secretKey: Buffer.from(p.mldsaSecretKey, 'base64'),
  };
  return new Signer({ privateKey: JSON.stringify(jwk), did: p.did, mldsaKey });
}

async function party() {
  const identity = await generateDidKeyIdentity();
  const signer = new Signer({ privateKey: identity.privateKeyJwk, did: identity.did! });
  return { signer, did: identity.did! };
}

function play(case_: any): any[] {
  const used = new Set<string>();
  const mark = (slot: any) => !used.has(slot.key) && !!used.add(slot.key);
  return case_.steps.map((step: any) => {
    const first = limitsCall<any>({ fn: 'governor.task', tool: step.tool, arguments: step.arguments });
    if (first.next === 'done') return first.answer;
    const request: any = {
      fn: 'governor.task',
      tool: step.tool,
      arguments: step.arguments,
      credential: step.credential,
      governor: v.people.governor.did,
      now: step.now,
      maxTaskSeconds: case_.maxTaskSeconds,
      amounts: case_.amounts,
      epochs: case_.epochs ? {} : undefined,
    };
    let out = limitsCall<any>(request);
    if (out.next === 'epochs') {
      request.epochs = Object.fromEntries(out.dids.map((did: string) => [did, case_.epochs[did] ?? null]));
      out = limitsCall<any>(request);
    }
    if (out.next === 'done') return out.answer;
    if (!mark(out.counted)) return out.ifReplayed;
    return out.slots.some(mark) ? out.ifAllowed : out.ifUsedUp;
  });
}

describe('governor vectors', () => {
  it('the check at the tool', () => {
    for (const case_ of v.task) {
      play(case_).forEach((got, i) => {
        const want = case_.steps[i].expect;
        expect(got.allowed, `${case_.name}: ${JSON.stringify(got)}`).toBe(want.allowed);
        if (!want.allowed) expect(got.reason, case_.name).toBe(want.reason);
      });
    }
  });

  it('input levels', () => {
    for (const case_ of v.levels) {
      const results: unknown[] = [];
      for (;;) {
        const out = limitsCall<any>({
          fn: 'governor.levels',
          request: case_.request,
          owner: v.people.owner.did,
          worker: v.people.worker.did,
          results,
        });
        if (out.next === 'done') {
          expect(out.assignment, case_.name).toEqual(case_.assignment);
          break;
        }
        results.push(case_.results[results.length]);
      }
    }
  });

  it('compiling a task', async () => {
    const { standing, now, governor: _, ...request } = v.compile.request;
    const plan = await compileTask(person('governor'), { ...request, standing, now: new Date(now) });
    expect(plan.sources).toEqual(v.compile.sources);
    expect(plan.policyHash).toBe(v.compile.policyHash);
    for (const [tool, intent] of Object.entries(v.compile.intents)) {
      expect((plan.grants[tool].at(-1) as any).credentialSubject.intent).toEqual(intent);
    }
  });

  it("the worker's call", async () => {
    const c = v.signing.call;
    const call = await signGovernedCall(person('worker'), c.grant, c.tool, c.arguments, {
      target: c.target,
      anchors: c.anchors,
      now: new Date(c.now),
      postQuantum: true,
    });
    expect(call.credential.credentialSubject).toMatchObject(c.credentialSubject);
    // Both proofs, and the justification added without dropping the ML-DSA one.
    const suites = (call.credential.proof as any[]).map((p) => p.cryptosuite);
    expect(suites).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
  });

  it('a pinned tool guard takes a call with both proofs, under the real defaults', async () => {
    await withRealDefaults(async () => {
      const c = v.signing.call;
      const now = new Date(c.now);
      const call = await signGovernedCall(person('worker'), c.grant, c.tool, c.arguments, {
        target: c.target,
        anchors: c.anchors,
        now,
      });
      const tools = { send_email: 'routine', transfer: 'routine' } as const;
      const guardOf = (keys?: any) =>
        new TaskGrantGuard(
          new Guard(toolPolicy({ owner: v.people.owner.did, target: c.target, tools, keys }), {
            log: false,
            audit: false,
            now: () => now,
          }),
          { governorDid: v.people.governor.did },
        );
      const ok = await guardOf(v.pins).check(call.credential, c.tool, c.arguments);
      expect(ok, `${ok.reason} ${ok.detail}`).toMatchObject({ allowed: true });
      // No pins: the did:key ML-DSA keys are unknown, so the default rule refuses.
      expect((await guardOf().check(call.credential, c.tool, c.arguments)).allowed).toBe(false);
      // The ML-DSA proof cut off: the pin asks for it.
      const cut = { ...call.credential, proof: (call.credential.proof as any[])[0] };
      expect((await guardOf(v.pins).check(cut, c.tool, c.arguments)).allowed).toBe(false);
    });
  });

  it('the epoch of a worker', async () => {
    for (const case_ of v.epoch) {
      const governor = (await party()).signer;
      const worker = (await party()).did;
      let records = new Map<string, string>();
      let saved = records;
      const store: LimitStore = {
        read: (key) => records.get(key) ?? null,
        swap: (key, old, next) => {
          if ((records.get(key) ?? null) !== old) return false;
          records.set(key, next);
          return true;
        },
      };
      let mode = 'ok';
      let held: number | undefined;
      let published: number[] = [];
      const publish = (state: any): number[] => {
        const epoch: number = state.credentialSubject.authorityEpoch;
        published.push(epoch);
        if (mode === 'fail') throw new Error('down');
        if (mode === 'deaf') return [];
        if (mode === 'stuck') return [held!];
        held = Math.max(held ?? 0, epoch);
        return [held];
      };
      let issuing = new IssuingEpochs(governor, publish, { store });
      for (const [at, step] of case_.steps.entries()) {
        if (step.op === 'new') issuing = new IssuingEpochs(governor, publish, { store });
        else if (step.op === 'mode') mode = step.mode;
        else if (step.op === 'save') saved = new Map(records);
        else if (step.op === 'restore') records = saved;
        else if (step.op === 'wipe') records = new Map();
        else {
          published = [];
          const name = `${case_.name}, step ${at} (${step.op})`;
          const answer = issuing[step.op as 'start' | 'cancel' | 'read'](worker);
          if (step.ok) expect(await answer, name).toBe(step.epoch);
          else await expect(answer, name).rejects.toThrow();
          expect(published, name).toEqual(step.published);
        }
      }
    }
  });
});

describe('a task, end to end', () => {
  it('refuses a wrong argument, too many calls, a replay and a cancelled epoch', async () => {
    const [owner, governor, worker] = [await party(), await party(), await party()];
    const levels = new InputLevels(new Guard(inputPolicy(owner.did, governor.did), { log: false, audit: false }), {
      ownerDid: owner.did,
      workerDid: worker.did,
    });
    const request = 'send the note to ana@example.com';
    const assignment = await levels.assign({
      owner_policy: request,
      owner_signature: {
        credential: await signOwnerRequest(owner.signer, request, { governorDid: governor.did, validSeconds: 300 }),
      },
    });
    expect(assignment.denied).toEqual([]);

    const standing = await owner.signer.sign({
      intent: { action: 'send_email', target: 'mail', resource: 'tool-call', delegatee: governor.did },
      validSeconds: 600,
    });
    const epochs = new AuthorityEpochs([governor.did]);
    const issuing = new IssuingEpochs(governor.signer, publishTo(epochs), { store: new MemoryLimitStore() });
    const epoch = await issuing.start(worker.did);
    const plan = await compileTask(governor.signer, {
      tools: {
        send_email: { arguments: { to: { value: 'ana@example.com', source: 'owner' } }, calls: 2 },
      },
      assignment,
      standing,
      worker: worker.did,
      target: 'mail',
      workerEpoch: epoch,
    });

    const guard = new Guard(toolPolicy({ owner: owner.did, target: 'mail', tools: { send_email: 'routine' } }), {
      log: false,
      audit: false,
    });
    const tool = new TaskGrantGuard(guard, { governorDid: governor.did, epochs });
    const sign = async (to: string) =>
      (
        await signGovernedCall(worker.signer, plan.grants.send_email, 'send_email', { to }, {
          target: 'mail',
          anchors: [{ type: 'artifact', claim: 'asked', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
        })
      ).credential;

    const first = await sign('ana@example.com');
    const changed = await tool.check(first, 'send_email', { to: 'eve@evil.example' });
    expect(changed.allowed).toBe(false);
    const ok = await tool.check(first, 'send_email', { to: 'ana@example.com' });
    expect(ok, `${ok.reason} ${ok.detail}`).toMatchObject({ allowed: true, arguments: { to: 'ana@example.com' } });
    expect((await tool.check(first, 'send_email', { to: 'ana@example.com' })).allowed).toBe(false);
    expect((await tool.check(await sign('ana@example.com'), 'send_email', { to: 'ana@example.com' })).allowed).toBe(true);
    const over = await tool.check(await sign('ana@example.com'), 'send_email', { to: 'ana@example.com' });
    expect(over.allowed).toBe(false);

    // A new grant, then the worker's tasks end.
    const again = await compileTask(governor.signer, {
      tools: { send_email: { arguments: { to: { value: 'ana@example.com', source: 'owner' } } } },
      assignment,
      standing,
      worker: worker.did,
      target: 'mail',
      workerEpoch: epoch,
    });
    const before = (
      await signGovernedCall(worker.signer, again.grants.send_email, 'send_email', { to: 'ana@example.com' }, {
        target: 'mail',
        anchors: [{ type: 'artifact', claim: 'asked', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
      })
    ).credential;
    expect(await issuing.cancel(worker.did)).toBe(epoch + 1);
    expect((await tool.check(before, 'send_email', { to: 'ana@example.com' })).allowed).toBe(false);
    await expect(issuing.start(worker.did)).rejects.toThrow(/already started/);

    // A restart over the same store still cancels; a publisher with the wrong key is refused.
    const wrong = new IssuingEpochs(worker.signer, publishTo(epochs), { store: new MemoryLimitStore() });
    await expect(wrong.start(worker.did)).rejects.toThrow();

    const record = await signDecisionRecord(
      buildDecisionRecord({ assignment, requestId: 'r-1', governor: governor.did, verdict: 'deny', reasons: ['test'] }),
      governor.signer,
    );
    expect(verifyDecisionRecord(record, governor.did)).toEqual({ ok: true, reason: null });
    expect(verifyDecisionRecord({ ...record, requestId: 'r-2' }, governor.did).ok).toBe(false);
  });

  /** A tool taking send_email under a task grant of `calls` calls, marking in `store`, and a way to sign a call. */
  async function grantTool(calls: number, store: MemoryReplayStore) {
    const [owner, governor, worker] = [await party(), await party(), await party()];
    const levels = new InputLevels(new Guard(inputPolicy(owner.did, governor.did), { log: false, audit: false }), {
      ownerDid: owner.did,
      workerDid: worker.did,
    });
    const request = 'send the note to ana@example.com';
    const assignment = await levels.assign({
      owner_policy: request,
      owner_signature: {
        credential: await signOwnerRequest(owner.signer, request, { governorDid: governor.did, validSeconds: 300 }),
      },
    });
    const standing = await owner.signer.sign({
      intent: { action: 'send_email', target: 'mail', resource: 'tool-call', delegatee: governor.did },
      validSeconds: 600,
    });
    const plan = await compileTask(governor.signer, {
      tools: { send_email: { arguments: { to: { value: 'ana@example.com', source: 'owner' } }, calls } },
      assignment,
      standing,
      worker: worker.did,
      target: 'mail',
    });
    const guard = new Guard(toolPolicy({ owner: owner.did, target: 'mail', tools: { send_email: 'routine' } }), {
      log: false,
      audit: false,
      replayStore: store,
    });
    const tool = new TaskGrantGuard(guard, { governorDid: governor.did });
    const sign = async (): Promise<any> =>
      (
        await signGovernedCall(worker.signer, plan.grants.send_email, 'send_email', { to: 'ana@example.com' }, {
          target: 'mail',
          anchors: [{ type: 'artifact', claim: 'asked', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
        })
      ).credential;
    const left = async (): Promise<number> => {
      let n = 0;
      while ((await tool.check(await sign(), 'send_email', { to: 'ana@example.com' })).allowed) {
        n += 1;
        expect(n).toBeLessThan(100);
      }
      return n;
    };
    return { tool, sign, left };
  }

  /** The replay key the guard marks for `credential`. */
  function replayKeyOf(credential: any): string {
    const issuer = typeof credential.issuer === 'string' ? credential.issuer : credential.issuer.id;
    const proofs = Array.isArray(credential.proof) ? credential.proof : [credential.proof];
    const proof = proofs.find((p: any) => p.cryptosuite === 'eddsa-jcs-2022');
    return replayKey(issuer, proof.proofValue);
  }

  it('takes no call of the grant for a call refused at the last step', async () => {
    const store = new MemoryReplayStore();
    const { tool, sign, left } = await grantTool(2, store);
    // Used already, elsewhere on the same store: the guard's mark refuses it,
    // after the grant's rule said yes.
    const used = await sign();
    expect(store.checkAndMark(replayKeyOf(used), Date.now() + 3_600_000, Date.now())).toBe(true);
    const refused = await tool.check(used, 'send_email', { to: 'ana@example.com' });
    expect(refused).toMatchObject({ allowed: false, reason: 'credential already used' });
    // A credential that does not verify is refused too.
    const wrong = await sign();
    wrong.credentialSubject.intent.target = 'other-tool';
    expect((await tool.check(wrong, 'send_email', { to: 'ana@example.com' })).allowed).toBe(false);
    expect(await left()).toBe(2);
  });

  it('never runs more calls at once than the grant allows', async () => {
    const { tool, sign } = await grantTool(3, new MemoryReplayStore());
    const credentials = await Promise.all(Array.from({ length: 24 }, () => sign()));
    const decisions = await Promise.all(credentials.map((c) => tool.check(c, 'send_email', { to: 'ana@example.com' })));
    expect(decisions.filter((d) => d.allowed).length).toBe(3);
  });

  it('hands the tool exactly the arguments the worker signed, or refuses', async () => {
    const [owner, governor, worker] = [await party(), await party(), await party()];
    const levels = new InputLevels(new Guard(inputPolicy(owner.did, governor.did), { log: false, audit: false }), {
      ownerDid: owner.did,
      workerDid: worker.did,
    });
    const request = 'send the note to ana@example.com';
    const assignment = await levels.assign({
      owner_policy: request,
      owner_signature: {
        credential: await signOwnerRequest(owner.signer, request, { governorDid: governor.did, validSeconds: 300 }),
      },
    });
    const standing = await owner.signer.sign({
      intent: { action: 'send_email', target: 'mail', resource: 'tool-call', delegatee: governor.did },
      validSeconds: 600,
    });
    const plan = await compileTask(governor.signer, {
      tools: {
        send_email: {
          arguments: { to: { value: 'ana@example.com', source: 'owner' }, account: { source: 'data', type: 'integer' } },
          calls: 3,
        },
      },
      assignment,
      standing,
      worker: worker.did,
      target: 'mail',
    });
    const guard = new Guard(toolPolicy({ owner: owner.did, target: 'mail', tools: { send_email: 'routine' } }), {
      log: false,
      audit: false,
    });
    const tool = new TaskGrantGuard(guard, { governorDid: governor.did });
    const signed = async (args: string) =>
      (
        await signGovernedCall(worker.signer, plan.grants.send_email, 'send_email', args, {
          target: 'mail',
          anchors: [{ type: 'artifact', claim: 'asked', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
        })
      ).credential;
    // A whole number JavaScript cannot hold: the tool would run with another one.
    const wide = '{"to":"ana@example.com","account":9007199254740993}';
    const refused = await tool.check(await signed(wide), 'send_email', wide);
    expect(refused.allowed).toBe(false);
    expect(refused.arguments).toBeUndefined();
    // The same call with a number JavaScript holds exactly runs, and uses a call.
    const exact = '{"to":"ana@example.com","account":9007199254740991}';
    const ok = await tool.check(await signed(exact), 'send_email', exact);
    expect(ok, `${ok.reason} ${ok.detail}`).toMatchObject({ allowed: true, arguments: { account: 9007199254740991 } });
  });

  it('refuses to end an epoch below zero', async () => {
    const governor = (await party()).signer;
    expect(() => endWorkerAuthority(governor, 'did:example:worker', -1)).toThrow(/afterEpoch/);
    const state = await endWorkerAuthority(governor, 'did:example:worker', 0);
    expect((state.credentialSubject as { authorityEpoch: number }).authorityEpoch).toBe(1);
  });

  it('keeps only whole epochs a publisher answers', async () => {
    const governor = (await party()).signer;
    const worker = (await party()).did;
    const epochs = new AuthorityEpochs([governor.getDid()]);
    const real = publishTo(epochs);
    let answer: unknown = 'not a number';
    const issuing = new IssuingEpochs(
      governor,
      (state) => (answer === undefined ? real(state) : (real(state), [answer] as number[])),
      { store: new MemoryLimitStore() },
    );
    expect(await issuing.start(worker)).toBe(0);
    answer = undefined;
    // An answer that is no epoch says nothing, as an empty one does: the
    // cancel cannot tell epoch 1 is new to the tools, so it goes one higher.
    expect(await issuing.cancel(worker)).toBe(2);
    expect(epochs.epoch(worker)).toBe(2);
  });

  it('speaks for a peer under the owner, and cancels after a restart', async () => {
    const [owner, governor, peer, worker] = [await party(), await party(), await party(), await party()];
    const grant = await peerGrant(owner.signer, peer.did, {
      scopes: ['data'],
      governorDid: governor.did,
      validSeconds: 600,
    });
    const request = 'pay the rent';
    const message = 'rent is 1200';
    const owned = await signOwnerRequest(owner.signer, request, { governorDid: governor.did, validSeconds: 300 });
    const said = await signPeerMessage(peer.signer, message, {
      scope: 'data',
      governorDid: governor.did,
      anchors: [{ type: 'artifact', claim: 'read', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
      grant,
      validSeconds: 300,
    });
    const levels = new InputLevels(new Guard(inputPolicy(owner.did, governor.did), { log: false, audit: false }), {
      ownerDid: owner.did,
    });
    const assignment = await levels.assign({
      owner_policy: request,
      owner_signature: { credential: owned },
      peer_inputs: [{ text: message, source: 'peer', credential: said }],
    });
    expect((assignment.spans as unknown[]).length).toBeGreaterThan(1);

    const store = new MemoryLimitStore();
    const epochs = new AuthorityEpochs([governor.did]);
    const first = new IssuingEpochs(governor.signer, publishTo(epochs), { store });
    await first.start(worker.did);
    const restarted = new IssuingEpochs(governor.signer, publishTo(epochs), { store });
    expect(await restarted.cancel(worker.did)).toBe(1);
    expect(epochs.epoch(worker.did)).toBe(1);
  });
});
