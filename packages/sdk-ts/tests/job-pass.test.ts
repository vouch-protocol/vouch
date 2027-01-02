/**
 * Job passes and session proofs: a call under a card counted at a vitals
 * service needs that card's job pass and a proof by the session key it names.
 * The rules are the core's; this file plays the shared vectors through the
 * core call, the job rule wrappers and the guard.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { Guard, MemoryReplayStore, SESSION_PROOF_HEADER, SESSION_PROOF_META_KEY, policyFromObject } from '../src/index';
import { core } from '../src/core';
import { MemoryJobStore, jobPassContext, jobRule, sessionKeyOf, sessionProof, sessionProofProblem } from '../src/job';

type Json = Record<string, unknown>;
const dir = join(__dirname, '..', '..', '..', 'test-vectors', 'job');
const PASS = JSON.parse(readFileSync(join(dir, 'job-pass.json'), 'utf8')) as { cases: Array<{ what: string; request: Json; code: string | null }> };
const PROOF = JSON.parse(readFileSync(join(dir, 'session-proof.json'), 'utf8')) as {
  sessionSeed: string;
  sessionKey: string;
  sessionMldsaKey: string;
  mldsaSecretKey: string;
  mldsaPublicKey: string;
  created: string;
  call: Json;
  sessionProof: Json[];
  oneSignature: Json;
  checks: Array<{ what: string; sessionProof: unknown; call: Json; now: string; ok: boolean }>;
};
const NOW = new Date('2026-12-28T10:00:00Z');
const caseOf = (what: string) => PASS.cases.find((c) => c.what === what)!;

describe('the job pass vectors', () => {
  for (const c of PASS.cases) {
    it(`the core gives its code: ${c.what}`, () => {
      const answer = JSON.parse(core().guardSessionRefusal(JSON.stringify(c.request))) as { refusal: { code?: string } | null };
      expect(answer.refusal ? answer.refusal.code : null).toBe(c.code);
    });
  }
});

describe('the session proof', () => {
  const raw = (text: string) => new Uint8Array(Buffer.from(text, 'base64'));
  const mldsaKey = { publicKey: raw(PROOF.mldsaPublicKey), secretKey: raw(PROOF.mldsaSecretKey) };
  const both = { sessionMldsaKey: PROOF.sessionMldsaKey, requirePostQuantum: true };

  it('is made byte for byte with one signature', () => {
    const seed = new Uint8Array(Buffer.from(PROOF.sessionSeed, 'hex'));
    expect(sessionProof(PROOF.call, seed, PROOF.created, { postQuantum: false })).toEqual(PROOF.oneSignature);
    expect(sessionKeyOf(seed)).toBe(PROOF.sessionKey);
    expect(() => sessionProof(PROOF.call, seed.slice(0, 31), PROOF.created)).toThrow();
  });
  it('is made with both signatures, and never quietly with one', () => {
    const seed = new Uint8Array(Buffer.from(PROOF.sessionSeed, 'hex'));
    const made = sessionProof(PROOF.call, seed, PROOF.created, { mldsaKey, postQuantum: true }) as unknown as Json[];
    expect(made).toHaveLength(2);
    expect(made[0]).toEqual(PROOF.sessionProof[0]);
    expect(sessionProofProblem(made, PROOF.call, PROOF.sessionKey, PROOF.created, both)).toBeNull();
    expect(() => sessionProof(PROOF.call, seed, PROOF.created, { postQuantum: true })).toThrow(/mldsaKey.*postQuantum: false/);
    expect(sessionProofProblem(made[0], PROOF.call, PROOF.sessionKey, PROOF.created, both)).toMatch(/^post_quantum_required/);
    expect(sessionProofProblem(made, PROOF.call, PROOF.sessionKey, PROOF.created, { requirePostQuantum: true })).toMatch(/^mldsa_key_missing/);
  });
  for (const check of PROOF.checks) {
    it(`is checked: ${check.what}`, () => {
      expect(sessionProofProblem(check.sessionProof, check.call, PROOF.sessionKey, check.now, both) === null).toBe(check.ok);
    });
  }
  it('travels under one meta key and one header', () => {
    expect(SESSION_PROOF_META_KEY).toBe('com.vouch-protocol/session-proof');
    expect(SESSION_PROOF_HEADER).toBe('Vouch-Session-Proof');
  });
});

describe('the guard', () => {
  const request = caseOf('the call has its job pass and a session proof').request;
  const credential = request.call as Json;
  const chain = (credential.credentialSubject as { delegationChain: Array<{ parentCredential: Json }> }).delegationChain;
  const issuer = chain[0].parentCredential.issuer;
  const owner = typeof issuer === 'string' ? issuer : (issuer as { id: string }).id;
  const resource = (credential.credentialSubject as { intent: { resource: string } }).intent.resource;

  async function decide(changes: Json = {}): Promise<string | undefined> {
    const policy = policyFromObject(
      {
        version: 1,
        target: 'acme-dev',
        trust: { roots: [owner] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: 'job:*/*' }] }],
      },
      { env: {} },
    );
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), jobStore: new MemoryJobStore(), now: () => NOW });
    const decision = await guard.check(credential, {
      action: 'run_tests',
      resource,
      arguments: {},
      livePass: request.livePass,
      sessionProof: request.sessionProof,
      ...changes,
    });
    return decision.code ?? undefined;
  }

  async function decideCall(changes: Json = {}): Promise<string | undefined> {
    const policy = policyFromObject(
      {
        version: 1,
        target: 'acme-dev',
        trust: { roots: [owner] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: 'job:*/*' }] }],
      },
      { env: {} },
    );
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), jobStore: new MemoryJobStore(), now: () => NOW });
    const action = (credential.credentialSubject as { intent: { action: string } }).intent.action;
    const signed = { action, arguments: {}, credential };
    const decision = await guard.checkCall(signed, { livePass: request.livePass, sessionProof: request.sessionProof, ...changes });
    return decision.code ?? undefined;
  }

  it('checkCall takes the job pass and the session proof beside the signed call', async () => {
    expect(await decideCall()).toBe('job_wrong_store');
    expect(await decideCall({ sessionProof: undefined })).toBe('job_session_proof_missing');
    expect(await decideCall({ livePass: undefined })).toBe('job_pass_missing');
    expect(await decideCall({ livePass: caseOf('a pass from another vitals service').request.livePass })).toBe('job_pass_wrong_vitals');
    expect(await decideCall({ sessionProof: caseOf('a session proof by another key').request.sessionProof })).toBe('job_session_proof_invalid');
  });

  it('names the card\'s vitals in the pass context', () => {
    expect(jobPassContext(credential)?.vitals).toBe((request.job as Json).vitals);
  });

  it('wants the job pass and the session proof', async () => {
    // With both, the session step passes and the job step goes on to the
    // counter: here a memory store, not the card's vitals.
    expect(await decide()).toBe('job_wrong_store');
    expect(await decide({ sessionProof: undefined })).toBe('job_session_proof_missing');
    expect(await decide({ livePass: undefined })).toBe('job_pass_missing');
    expect(await decide({ livePass: caseOf('a pass from another vitals service').request.livePass })).toBe('job_pass_wrong_vitals');
    expect(await decide({ sessionProof: caseOf('a session proof by another key').request.sessionProof })).toBe('job_session_proof_invalid');
  });

  it('lists the new reasons', () => {
    const codes = jobRule<{ reasons: Array<{ code: string }> }>('job.reasons').reasons.map((r) => r.code);
    for (const c of ['job_pass_missing', 'job_pass_wrong_vitals', 'job_pass_stale', 'job_session_proof_missing', 'job_session_proof_invalid', 'job_paused']) {
      expect(codes).toContain(c);
    }
  });
});
