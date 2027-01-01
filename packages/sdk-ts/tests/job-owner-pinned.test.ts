/**
 * Helpers under the post-quantum default.
 *
 * A helper is made while the job runs, so no guard can be told of it before.
 * The card names the ML-DSA key of the agent it is for, and each helper's
 * grant names the helper's: the owner's two keys are all a guard has pinned.
 * A key that is named always needs its proof. When nothing names an agent's
 * ML-DSA key, as under a card for its DID alone, its Ed25519 proof is checked,
 * under a pinned owner's card only, and the answer and the log name it.
 */
import { describe, expect, it } from 'vitest';

import { AgentIdentity, Guard, MemoryJobStore, policyFromObject, refusalPayload } from '../src/index';
import {
  DETAIL_FAILED,
  NOTE_GRANT_NAMES_NO_KEY,
  NOTE_JOB_CALL_ED25519_ALONE,
  NOTE_NO_MLDSA_PIN,
  NOTE_ONE_SIGNATURE,
  NOTE_ONLY_ED25519_CHECKED,
  REASON_DID_NOT_VERIFY,
  type Decision,
} from '../src/guard/engine';
import { encodeMLDSAPublic, generateMLDSAKeyPair, issueBinding, SpiffeBindings, type BindingSigner, type SignedCall } from '../src/index';
import { POST_QUANTUM_DEFAULTS } from '../src/pq-defaults';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

const TOOLS = [{ name: 'crm_lookup', arguments: ['customer_id'] }];

/** Both public keys of `agent`, as a trust.keys pin. */
async function pinOf(agent: AgentIdentity): Promise<{ ed25519: string; mldsa: string }> {
  return { ed25519: await agent.signer.getPublicKeyMultikey(), mldsa: agent.signer.publicKeyMLDSAMultikey() };
}

async function setUp(names = true) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const lead = await AgentIdentity.create(undefined, { persist: false });
  const store = new MemoryJobStore();
  const card = await owner.jobCard('Look up 20 customers', {
    to: names ? lead : lead.did,
    tools: TOOLS,
    target: 'shop',
    store,
    approve: () => true,
  });
  const lines: string[] = [];
  // The default policy: requirePostQuantum is left as it is (true).
  const guardWith = (keys: Record<string, unknown>, credential: Record<string, unknown> = {}, roots = [owner.did], spiffe?: SpiffeBindings) =>
    new Guard(
      policyFromObject({
        version: 1,
        target: 'shop',
        trust: { roots, keys },
        checks: { revocation: false },
        credential,
        rules: [
          {
            did: '*',
            allow: [
              { action: 'crm_lookup', resource: 'job:*/*' },
              { action: 'crm_lookup', resource: 'db:customers' },
            ],
          },
        ],
      }),
      { jobStore: store, audit: false, spiffe, log: (line: string) => lines.push(line) },
    );
  return { owner, lead, card, lines, guardWith, ownerPin: await pinOf(owner) };
}

/** The keys of `agent`, as `issueBinding` takes them. */
async function bindingSigner(agent: AgentIdentity): Promise<BindingSigner> {
  const held = agent.signer as unknown as {
    proofSignOptions(): Promise<Omit<BindingSigner, 'did'>>;
    mldsaSecretKey: Uint8Array;
  };
  return { ...(await held.proofSignOptions()), did: agent.did, mldsaSecretKey: held.mldsaSecretKey };
}

const proofCount = (document: unknown): number => {
  const proof = (document as { proof?: unknown }).proof;
  return Array.isArray(proof) ? proof.length : proof === undefined ? 0 : 1;
};

describe('a helper under the default policy, with only the owner pinned', () => {
  it('allows the lead, a helper and a helper of the helper, with both signatures', async () => {
    const { owner, lead, card, guardWith, ownerPin } = await setUp();
    const guard = guardWith({ [owner.did]: ownerPin });
    expect(proofCount(card)).toBe(2);
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
    const grand = await helper.helper({ actions: ['crm_lookup'] });
    for (const [who, by] of [[lead, owner], [helper, lead], [grand, helper]] as const) {
      const request = await who.signCall('crm_lookup', { customer_id: who.did });
      expect(proofCount(request.credential)).toBe(2);
      const decision = await guard.checkCall(request);
      expect(decision.allowed, JSON.stringify(decision)).toBe(true);
      expect(decision.note).toBeUndefined();
      expect(decision.passport?.keyNamedBy).toBe(by.did);
    }
  });

  it('refuses a call or a grant with one signature, and the log says what to do', async () => {
    const { owner, lead, card, lines, guardWith, ownerPin } = await setUp();
    const guard = guardWith({ [owner.did]: ownerPin });
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
    const older = await lead.helper({ actions: ['crm_lookup'], postQuantum: false });
    const one = { postQuantum: false };
    for (const [request, what] of [
      [await helper.signCall('crm_lookup', { customer_id: 'C1' }, one), 'the call'],
      [await lead.signCall('crm_lookup', { customer_id: 'C1' }, one), 'the call'],
      [await older.signCall('crm_lookup', { customer_id: 'C1' }), 'a grant in its chain'],
    ] as const) {
      const decision = await guard.checkCall(request);
      expect(decision.allowed).toBe(false);
      expect(decision.note?.startsWith(`${NOTE_ONE_SIGNATURE} ${what} has Ed25519 alone`)).toBe(true);
      expect(lines.at(-1)).toContain(`[${decision.note}]`);
      expect(JSON.stringify(refusalPayload(decision, 'crm_lookup'))).not.toContain('requirePostQuantum');
    }
  });

  it('checks an agent whose key nothing names on Ed25519, under a card made for a DID alone, and says so', async () => {
    const { owner, lead, card, lines, guardWith, ownerPin } = await setUp(false);
    const guard = guardWith({ [owner.did]: ownerPin });
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
    // The lead's grant names the helper's key, so both of its signatures count.
    const checked = [lead.did];
    for (const who of [lead, helper]) {
      const decision = await guard.checkCall(await who.signCall('crm_lookup', { customer_id: who.did }));
      expect(decision.allowed, JSON.stringify(decision)).toBe(true);
      expect(decision.oneSignature).toEqual(checked);
      expect(decision.note).toBe(`${NOTE_ONLY_ED25519_CHECKED} ${checked.join(', ')}`);
      expect(decision.passport?.keyNamedBy).toBeUndefined();
      expect(lines.at(-1)).toContain(`[${decision.note}]`);
    }
    const one = await helper.signCall('crm_lookup', { customer_id: 'C9' }, { postQuantum: false });
    expect((await guard.checkCall(one)).allowed).toBe(false);
    const pinned = guardWith({ [owner.did]: ownerPin, [lead.did]: await pinOf(lead) });
    for (const who of [lead, helper]) {
      const decision = await pinned.checkCall(await who.signCall('crm_lookup', { customer_id: `${who.did}-2` }));
      expect(decision.allowed, JSON.stringify(decision)).toBe(true);
      expect(decision.oneSignature).toBeUndefined();
    }
  });

  it('refuses a grant for a DID alone from an owner who gave no card, and says how to name or pin the key', async () => {
    const { owner, lead, lines, guardWith, ownerPin } = await setUp(false);
    const grant = await owner.delegate({ to: lead.did, action: 'crm_lookup', target: 'shop', resource: 'db:customers' });
    const plain = await lead.sign({
      intent: { action: 'crm_lookup', target: 'shop', resource: 'db:customers' },
      parentCredential: grant as never,
    });
    const decision = await guardWith({ [owner.did]: ownerPin }).check(plain, { action: 'crm_lookup', resource: 'db:customers' });
    expect(decision.allowed).toBe(false);
    expect(decision.note?.startsWith(`${NOTE_GRANT_NAMES_NO_KEY} ${lead.did}.`), decision.note).toBe(true);
    expect(lines.at(-1)).toContain(`[${decision.note}]`);
  });

  it('takes one signature only when no card or grant names a key', async () => {
    const { owner, lead, card, guardWith, ownerPin } = await setUp(false);
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card, postQuantum: false });
    const request = await helper.signCall('crm_lookup', { customer_id: 'C1' }, { postQuantum: false });
    expect(proofCount(request.credential)).toBe(1);
    expect((await guardWith({}).checkCall(request)).allowed).toBe(false);
    const again = await helper.signCall('crm_lookup', { customer_id: 'C2' }, { postQuantum: false });
    for (const [asked, credential] of [[request, {}], [again, { requirePostQuantum: false }]] as const) {
      const taken = await guardWith({ [owner.did]: ownerPin }, credential).checkCall(asked);
      expect(taken.allowed, JSON.stringify(taken)).toBe(true);
      expect(taken.note).toBe(NOTE_JOB_CALL_ED25519_ALONE);
      expect(taken.oneSignature).toEqual([lead.did, helper.did]);
    }
    // A named key always needs its proof.
    const named = await setUp();
    await named.lead.helper({ actions: ['crm_lookup'], parentCredential: named.card });
    const alone = await named.lead.signCall('crm_lookup', { customer_id: 'C1' }, { postQuantum: false });
    const lax = named.guardWith({ [named.owner.did]: named.ownerPin }, { requirePostQuantum: false });
    expect((await lax.checkCall(alone)).allowed).toBe(false);
  });

  it('refuses an Ed25519-only call under no card from a trusted did:key with no ML-DSA pin, and the log says how to pin it', async () => {
    const { owner, lead, lines, guardWith, ownerPin } = await setUp();
    const guard = guardWith({ [owner.did]: ownerPin }, {}, [owner.did, lead.did]);
    const plain = await lead.sign({
      intent: { action: 'crm_lookup', target: 'shop', resource: 'db:customers' },
      postQuantum: false,
    });
    const decision = await guard.check(plain, { action: 'crm_lookup', resource: 'db:customers' });
    expect(decision.allowed).toBe(false);
    // The caller is told what it was told before.
    expect(decision.reason).toBe(REASON_DID_NOT_VERIFY);
    expect(decision.detail).toBe(DETAIL_FAILED);
    expect(JSON.stringify(refusalPayload(decision, 'crm_lookup'))).not.toContain(NOTE_NO_MLDSA_PIN);
    // The log note names the DID and how to pin its ML-DSA key.
    const note = decision.note ?? '';
    expect(note.startsWith(NOTE_NO_MLDSA_PIN)).toBe(true);
    const ed25519 = lead.did.slice('did:key:'.length);
    expect(note).toBe(
      `${NOTE_NO_MLDSA_PIN} ${lead.did}: a did:key names only its Ed25519 key. Pin its ML-DSA key in trust.keys: ` +
        `"${lead.did}": {"ed25519": "${ed25519}", "mldsa": "<what vouch whoami --mldsa-key prints on the signer's computer>"}`,
    );
    expect(lines.at(-1)).toContain(`[${note}]`);
  });

  it('gives the same note for a call with both proofs whose ML-DSA key the policy does not pin, and allows it once pinned', async () => {
    const { owner, lead, guardWith, ownerPin } = await setUp();
    const dual = await lead.sign({ intent: { action: 'crm_lookup', target: 'shop', resource: 'db:customers' } });
    const call = { action: 'crm_lookup', resource: 'db:customers' };
    const refused = await guardWith({ [owner.did]: ownerPin }, {}, [owner.did, lead.did]).check(dual, call);
    expect(refused.allowed).toBe(false);
    expect(refused.note?.startsWith(`${NOTE_NO_MLDSA_PIN} ${lead.did}:`)).toBe(true);
    const again = await lead.sign({ intent: { action: 'crm_lookup', target: 'shop', resource: 'db:customers' } });
    const pinned = guardWith({ [owner.did]: ownerPin, [lead.did]: await pinOf(lead) }, {}, [owner.did, lead.did]);
    expect((await pinned.check(again, call)).allowed).toBe(true);
  });

  it('names the card owner when the caller is not one the policy names', async () => {
    const { owner, lead, card, guardWith } = await setUp();
    // The owner is a trusted root with no ML-DSA pin; the helper is not named.
    const guard = guardWith({});
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
    const decision: Decision = await guard.checkCall(await helper.signCall('crm_lookup', { customer_id: 'C1' }));
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toBe(REASON_DID_NOT_VERIFY);
    expect(decision.detail).toBe(DETAIL_FAILED);
    expect(decision.note?.startsWith(`${NOTE_NO_MLDSA_PIN} ${owner.did}:`)).toBe(true);
  });
});

describe('no other call is eased', () => {
  it("refuses the helper's call when the guard does not pin the owner", async () => {
    const { lead, card, guardWith } = await setUp();
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
    const request = await helper.signCall('crm_lookup', { customer_id: 'C1' });
    const decision = await guardWith({}).checkCall(request);
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toBe(REASON_DID_NOT_VERIFY);
  });

  it('refuses it when the owner is pinned under another ML-DSA key than the card names', async () => {
    const { owner, lead, card, guardWith, ownerPin } = await setUp();
    const other = encodeMLDSAPublic(generateMLDSAKeyPair().publicKey);
    const guard = guardWith({ [owner.did]: { ed25519: ownerPin.ed25519, mldsa: other } });
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
    const request = await helper.signCall('crm_lookup', { customer_id: 'C1' });
    const decision = await guard.checkCall(request);
    expect(decision.allowed).toBe(false);
    expect(decision.reason).toBe(REASON_DID_NOT_VERIFY);
  });

  it('refuses it when the owner is pinned with the Ed25519 key alone', async () => {
    const { owner, lead, card, guardWith, ownerPin } = await setUp();
    const guard = guardWith({ [owner.did]: { ed25519: ownerPin.ed25519 } });
    const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
    const decision = await guard.checkCall(await helper.signCall('crm_lookup', { customer_id: 'C1' }));
    expect(decision.allowed).toBe(false);
  });

  it('refuses a call under a card whose owner signs with Ed25519 alone, even with that key pinned', async () => {
    const lead = await AgentIdentity.create(undefined, { persist: false });
    const store = new MemoryJobStore();
    // An owner made, and its card signed, under the opt-out: no ML-DSA key.
    Object.assign(POST_QUANTUM_DEFAULTS, { newIdentity: false, sign: false });
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const card = await owner.jobCard('Look up 20 customers', { to: lead, tools: TOOLS, target: 'shop', store, approve: () => true });
    Object.assign(POST_QUANTUM_DEFAULTS, { newIdentity: true, sign: true });
    expect(proofCount(card)).toBe(1);
    const guard = new Guard(
      policyFromObject({
        version: 1,
        target: 'shop',
        trust: { roots: [owner.did], keys: { [owner.did]: { ed25519: await owner.signer.getPublicKeyMultikey() } } },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: 'crm_lookup', resource: 'job:*/*' }] }],
      }),
      { jobStore: store, audit: false, log: false },
    );
    const request = await lead.signCall('crm_lookup', { customer_id: 'C1' }, { parentCredential: card });
    expect((await guard.checkCall(request)).allowed).toBe(false);
  });
});

describe("a lead's call with both proofs, under the owner's card", () => {
  const both = (lead: AgentIdentity, card: unknown, id: string) =>
    lead.signCall('crm_lookup', { customer_id: id }, { parentCredential: card as never, postQuantum: true });
  const withProofs = (request: SignedCall, change: (proofs: unknown[]) => unknown): SignedCall => {
    const made = structuredClone(request) as unknown as { credential: { proof: unknown } };
    made.credential.proof = change(made.credential.proof as unknown[]);
    return made as unknown as SignedCall;
  };

  it('is taken on its Ed25519 proof when its ML-DSA key is not known, once, and the answer says so', async () => {
    const { owner, lead, card, lines, guardWith, ownerPin } = await setUp(false);
    const guard = guardWith({ [owner.did]: ownerPin });
    const request = await both(lead, card, 'C1');
    const decision = await guard.checkCall(request);
    expect(decision.allowed, JSON.stringify(decision)).toBe(true);
    expect(decision.oneSignature).toEqual([lead.did]);
    expect(decision.note).toBe(`${NOTE_ONLY_ED25519_CHECKED} ${lead.did}`);
    expect(lines.at(-1)).toContain(`[${decision.note}]`);
    // Taking the other proof off gives no second run.
    expect((await guard.checkCall(withProofs(request, (p) => p[0]))).allowed).toBe(false);
  });

  it('needs both proofs, each its own, when the guard pins its ML-DSA key', async () => {
    const { owner, lead, card, guardWith, ownerPin } = await setUp(false);
    const guard = guardWith({ [owner.did]: ownerPin, [lead.did]: await pinOf(lead) });
    const [one, two] = [await both(lead, card, 'C1'), await both(lead, card, 'C2')];
    const other = (two.credential as unknown as { proof: unknown[] }).proof[1];
    expect((await guard.checkCall(withProofs(one, (p) => p[0]))).allowed).toBe(false);
    expect((await guard.checkCall(withProofs(one, (p) => [p[0], other]))).allowed).toBe(false);
    const decision = await guard.checkCall(one);
    expect(decision.allowed).toBe(true);
    expect(decision.oneSignature).toBeUndefined();
    expect(decision.note).toBeUndefined();
    // Pinned with another ML-DSA key: its proof was made with the wrong one.
    const mldsa = encodeMLDSAPublic(generateMLDSAKeyPair().publicKey);
    const wrong = guardWith({ [owner.did]: ownerPin, [lead.did]: { ...(await pinOf(lead)), mldsa } });
    expect((await wrong.checkCall(two)).allowed).toBe(false);
  });

  it('needs both proofs on its workload binding only when its ML-DSA key is known', async () => {
    const { owner, lead, card, guardWith, ownerPin } = await setUp(false);
    const peer = 'spiffe://example.org/lead';
    const keys = { [owner.did]: ownerPin };
    const pinned = { ...keys, [lead.did]: await pinOf(lead) };
    const ask = async (credential: object, postQuantum: boolean, pins = keys, peerSpiffeId = peer, by = lead) => {
      const spiffe = new SpiffeBindings([issueBinding(await bindingSigner(by), peer, { postQuantum })]);
      return guardWith(pins, credential, [owner.did], spiffe).checkCall(await both(lead, card, 'C1'), { peerSpiffeId });
    };
    for (const postQuantum of [false, true]) {
      // The default policy, and one that asks for no post-quantum proof.
      for (const credential of [{}, { requirePostQuantum: false }]) {
        const decision = await ask(credential, postQuantum);
        expect(decision.allowed, JSON.stringify(decision)).toBe(true);
        expect(decision.oneSignature).toEqual([lead.did]);
        expect((await ask(credential, postQuantum, pinned)).allowed).toBe(postQuantum);
        expect((await ask(credential, postQuantum, keys, 'spiffe://example.org/other')).allowed).toBe(false);
        expect((await ask(credential, postQuantum, keys, peer, owner)).allowed).toBe(false);
      }
      // A guard that asks for ML-DSA by name takes no such call at all.
      expect((await ask({ requireSuites: ['mldsa44-jcs-2024'] }, postQuantum)).detail).toBe(DETAIL_FAILED);
    }
  });

  it('is refused when the owner is not pinned with the ML-DSA key the card names', async () => {
    const { owner, lead, card, guardWith, ownerPin } = await setUp(false);
    const mldsa = encodeMLDSAPublic(generateMLDSAKeyPair().publicKey);
    for (const keys of [{}, { [owner.did]: { ed25519: ownerPin.ed25519 } }, { [owner.did]: { ...ownerPin, mldsa } }]) {
      expect((await guardWith(keys).checkCall(await both(lead, card, 'C1'))).allowed).toBe(false);
    }
  });
});
