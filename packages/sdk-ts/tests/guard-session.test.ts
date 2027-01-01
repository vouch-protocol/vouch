/**
 * The guard's freshness step on the Rust core: a LivePass from the
 * trusted heartbeat vitals services (one, or M of N), its decayed trust, and the
 * AuthorityState attached to a call. Adversarial by default: forged,
 * tampered, self-issued, expired, someone else's, below the threshold.
 */

import * as crypto from 'crypto';

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  PolicyError,
  authorityStateDigest,
  buildProof,
  encodeEd25519Public,
  policyFromObject,
  signAuthorityState,
} from '../src';
import { ed25519RawPublicKey } from '../src/data-integrity';
import { newEd25519KeyPair } from '../src/ed25519-key';

const TARGET = 'files';
const ALL = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];
const CALL = { action: 'read', resource: 'reports/q3' };

interface Key {
  did: string;
  priv: crypto.KeyObject;
  multikey: string;
}

function newKey(): Key {
  const { privateKey, publicKey } = newEd25519KeyPair();
  const multikey = encodeEd25519Public(ed25519RawPublicKey(publicKey)!);
  return { did: `did:key:${multikey}`, priv: privateKey, multikey };
}

function livePass(
  signer: Key,
  subject: string,
  opts: { from?: Date; seconds?: number; initialTrust?: number; decayLambda?: number; issuer?: string; extra?: Record<string, unknown> } = {},
): Record<string, unknown> {
  const from = opts.from ?? new Date(Date.now() - 1000);
  const doc: Record<string, unknown> = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential', 'LivePass'],
    issuer: opts.issuer ?? signer.did,
    validFrom: from.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    validUntil: new Date(from.getTime() + (opts.seconds ?? 300) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    credentialSubject: {
      id: subject,
      initialTrust: opts.initialTrust ?? 1.0,
      decayLambda: opts.decayLambda ?? 0.0001,
      ...(opts.extra ?? {}),
    },
  };
  doc.proof = buildProof(doc, { privateKey: signer.priv, verificationMethod: `${signer.did}#key-1`, created: from });
  return doc;
}

function cosign(doc: Record<string, unknown>, signer: Key): Record<string, unknown> {
  const { proof, ...unsigned } = doc;
  const second = buildProof(unsigned, { privateKey: signer.priv, verificationMethod: `${signer.did}#key-1` });
  return { ...unsigned, proof: [...(Array.isArray(proof) ? proof : [proof]), second] };
}

function sessionGuard(agentDid: string, vitalsServices: string[], extra: Record<string, unknown> = {}, quorum = 1, options = {}) {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [agentDid] },
      checks: { revocation: false },
      rules: ALL,
      heartbeat: { vitals: vitalsServices, quorum },
      freshness: { tiers: { sensitive: { requireSession: true, trustThreshold: 0.5 } } },
      ...extra,
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore(), ...options });
}

describe('live passes on the guard', () => {
  test('a live pass from the trusted vitals service, for this agent, lets the call through', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const vitals = newKey();
    const g = sessionGuard(agent.did, [vitals.did]);
    const d = await g.check(await agent.sign({ ...CALL, target: TARGET }), {
      ...CALL,
      tier: 'sensitive',
      livePass: livePass(vitals, agent.did),
    });
    expect(d.allowed).toBe(true);
  });

  test('no live pass on a tier that needs one is no live session', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = sessionGuard(agent.did, [newKey().did]);
    const d = await g.check(await agent.sign({ ...CALL, target: TARGET }), { ...CALL, tier: 'sensitive' });
    expect(d.reason).toBe('no live session');
    expect(d.note).toBe('live_pass_missing');
  });

  test('a forged, tampered, expired or misdirected live pass is refused', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const vitals = newKey();
    const g = sessionGuard(agent.did, [vitals.did]);
    const send = async (livePass: unknown) =>
      g.check(await agent.sign({ ...CALL, target: TARGET }), { ...CALL, tier: 'sensitive', livePass });

    // Signed by a stranger who names the trusted vitals service as issuer.
    const forged = livePass(newKey(), agent.did, { issuer: vitals.did });
    expect((await send(forged)).note).toBe('live_pass_signature_invalid');

    // Trust raised after signing.
    const tampered = livePass(vitals, agent.did, { initialTrust: 0.6 });
    (tampered.credentialSubject as Record<string, unknown>).initialTrust = 1.0;
    expect((await send(tampered)).note).toBe('live_pass_signature_invalid');

    // Out of its window.
    const old = livePass(vitals, agent.did, { from: new Date(Date.now() - 3600_000), seconds: 60 });
    expect((await send(old)).note).toBe('live_pass_expired');

    // Issued to another agent.
    const other = livePass(vitals, newKey().did);
    expect((await send(other)).note).toBe('live_pass_subject_mismatch');

    // Not a live pass at all.
    expect((await send({})).reason).toBe('no live session');
    expect((await send('not a live pass')).reason).toBe('no live session');
  });

  test('a live pass the agent issued to itself is refused', async () => {
    const self = newKey();
    const agent = await AgentIdentity.create(undefined, { persist: false });
    // The vitals service list names the agent's own key: the live pass it signs for
    // itself is still not a session.
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [self.did] },
        checks: { revocation: false },
        rules: ALL,
        heartbeat: { vitals: [self.did] },
        freshness: { tiers: { sensitive: { requireSession: true, trustThreshold: 0.5 } } },
      },
      { env: {} },
    );
    void agent;
    const g = new Guard(policy, { replayStore: new MemoryReplayStore() });
    const cred: Record<string, unknown> = {
      '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'],
      id: `urn:uuid:${crypto.randomUUID()}`,
      type: ['VerifiableCredential', 'VouchCredential'],
      issuer: self.did,
      validFrom: new Date(Date.now() - 1000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      validUntil: new Date(Date.now() + 120_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      credentialSubject: { id: self.did, vouchVersion: '1.0', intent: { ...CALL, target: TARGET } },
    };
    cred.proof = buildProof(cred, { privateKey: self.priv, verificationMethod: `${self.did}#key-1` });
    const d = await g.check(cred, { ...CALL, tier: 'sensitive', livePass: livePass(self, self.did) });
    expect(d.reason).toBe('no live session');
    expect(d.note).toBe('live_pass_self_issued');
  });

  test('decayed trust below the tier threshold is refused', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const vitals = newKey();
    const g = sessionGuard(agent.did, [vitals.did]);
    const d = await g.check(await agent.sign({ ...CALL, target: TARGET }), {
      ...CALL,
      tier: 'sensitive',
      livePass: livePass(vitals, agent.did, { initialTrust: 0.4 }),
    });
    expect(d.reason).toBe('trust below threshold');
    expect(d.note).toMatch(/^trust_below_threshold:0\.(3999|4000)<0\.5$/);
  });

  test('a quorum needs that many distinct trusted vitals services', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const [a, b, c] = [newKey(), newKey(), newKey()];
    const g = sessionGuard(agent.did, [a.did, b.did, c.did], {}, 2);
    const send = async (livePass: unknown) =>
      g.check(await agent.sign({ ...CALL, target: TARGET }), { ...CALL, tier: 'sensitive', livePass });

    const base = livePass(a, agent.did, { issuer: undefined });
    const both = { ...base, issuer: [a.did, b.did] };
    const { proof: _drop, ...unsigned } = both;
    void _drop;
    const signedByA = { ...unsigned, proof: buildProof(unsigned, { privateKey: a.priv, verificationMethod: `${a.did}#key-1` }) };
    expect((await send(signedByA)).note).toBe('live_pass_quorum_not_met:1<2');
    expect((await send(cosign(signedByA, b))).allowed).toBe(true);
    // The same vitals service twice is still one.
    expect((await send(cosign(signedByA, a))).note).toBe('live_pass_quorum_not_met:1<2');
  });

  test('a vitals service with no usable key is a policy error', () => {
    expect(() => sessionGuard('did:web:agent.example', ['did:web:vitals.example'])).toThrow(PolicyError);
  });
});

describe('authority state on the guard', () => {
  test('an attached AuthorityState must verify and match the live pass', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const vitals = newKey();
    const authority = newKey();
    const now = new Date();
    const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
    const state = signAuthorityState(
      {
        issuerDid: authority.did,
        credentialId: `urn:uuid:${crypto.randomUUID()}`,
        authorityEpoch: 7,
        status: 'active',
        validFrom: iso(new Date(now.getTime() - 1000)),
        validUntil: iso(new Date(now.getTime() + 300_000)),
        subjectDid: agent.did,
      },
      { privateKey: authority.priv, verificationMethod: `${authority.did}#key-1` },
    );
    const digest = authorityStateDigest(state);
    const recorded = livePass(vitals, agent.did, {
      extra: { authorityStateDigest: digest, authorityEpoch: 7, authorityStatus: 'active', authorityIssuer: authority.did },
    });
    let facts: Record<string, unknown> = { state, trustedAuthorities: [authority.did], requirePostQuantum: false, lastSeenEpoch: 7 };
    const g = sessionGuard(agent.did, [vitals.did], {}, 1, { authoritySource: () => facts });
    const send = async (livePass: unknown) =>
      g.check(await agent.sign({ ...CALL, target: TARGET }), { ...CALL, tier: 'sensitive', livePass });

    expect((await send(recorded)).allowed).toBe(true);

    // A newer epoch seen since: the live pass's state is stale.
    facts = { state, trustedAuthorities: [authority.did], requirePostQuantum: false, lastSeenEpoch: 8 };
    const stale = await send(recorded);
    expect(stale.reason).toBe('authority not fresh');
    expect(stale.note).toMatch(/authority_epoch_stale/);

    // The live pass records another state.
    facts = { state, trustedAuthorities: [authority.did], requirePostQuantum: false };
    const other = livePass(vitals, agent.did, {
      extra: { authorityStateDigest: 'uAAAA', authorityEpoch: 7, authorityStatus: 'active', authorityIssuer: authority.did },
    });
    expect((await send(other)).note).toBe('authority_state_digest_mismatch');

    // A state from an authority nobody trusts.
    facts = { state, trustedAuthorities: [newKey().did] };
    expect((await send(recorded)).note).toBe('authority_issuer_untrusted');

    // A tampered state.
    const changed = JSON.parse(JSON.stringify(state));
    changed.credentialSubject.authorityEpoch = 9;
    facts = { state: changed, trustedAuthorities: [authority.did], requirePostQuantum: false };
    expect((await send(recorded)).note).toBe('authority_state_missing');
  });

  test('an authority source that fails is not fresh', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const vitals = newKey();
    const g = sessionGuard(agent.did, [vitals.did], {}, 1, {
      authoritySource: () => {
        throw new TypeError('down');
      },
    });
    const d = await g.check(await agent.sign({ ...CALL, target: TARGET }), {
      ...CALL,
      tier: 'sensitive',
      livePass: livePass(vitals, agent.did),
    });
    expect(d.reason).toBe('authority not fresh');
    expect(d.note).toBe('TypeError');
  });
});

describe('numbers with no JSON form never reach the core as null', () => {
  it('verifyLivePass refuses a threshold that is not a whole number', async () => {
    const { verifyLivePass } = await import('../src/live-pass');
    const v1 = newKey();
    const v2 = newKey();
    const agent = newKey();
    const doc = livePass(v1, agent.did);
    const vitalsServices = [v1.did, v2.did];
    expect(verifyLivePass(doc, vitalsServices).ok).toBe(true);
    expect(verifyLivePass(doc, vitalsServices, { threshold: 2 }).ok).toBe(false);
    for (const threshold of [NaN, Infinity, -Infinity, 1.5]) {
      expect(() => verifyLivePass(doc, vitalsServices, { threshold })).toThrow(TypeError);
    }
  });

  it('evaluateTrust refuses a threshold that is not a finite number', async () => {
    const { evaluateTrust } = await import('../src/live-pass');
    const doc = livePass(newKey(), newKey().did);
    expect(evaluateTrust(doc, 0.5).passed).toBe(true);
    for (const threshold of [NaN, Infinity, -Infinity]) {
      expect(() => evaluateTrust(doc, threshold)).toThrow();
    }
    expect(() => evaluateTrust(doc, undefined as any)).toThrow(/threshold/);
  });

  it('evaluateTrust refuses trust parameters that are not finite', async () => {
    const { evaluateTrust } = await import('../src/live-pass');
    const signer = newKey();
    for (const extra of [{ initialTrust: 'inf' }, { decayLambda: 'inf' }, { initialTrust: 'nan' }]) {
      const doc = livePass(signer, newKey().did, { extra });
      expect(() => evaluateTrust(doc, 0.5)).toThrow(/finite/);
    }
  });

  it('signing refuses an intent with a number that is not finite', async () => {
    const { generateDidKeyIdentity, sign } = await import('../src/signer');
    const me = await generateDidKeyIdentity();
    const intent = { action: 'pay', target: 'acct', resource: 'https://bank.example/pay' };
    await expect(sign(me, { intent })).resolves.toBeTruthy();
    for (const bad of [NaN, Infinity, -Infinity]) {
      await expect(sign(me, { intent: { ...intent, limit: bad } })).rejects.toThrow(/finite/);
      await expect(sign(me, { intent: { ...intent, constraints: { maxAmount: bad } } })).rejects.toThrow(/finite/);
    }
  });
});
