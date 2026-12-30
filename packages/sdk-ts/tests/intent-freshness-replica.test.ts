/**
 * checkIntentFreshness (the event-triggered intent recheck) against the shared
 * intent-recheck vector, with the answers the Python SDK's MCP tool gives, and
 * issueReplicaIdentity (one DID per running copy of an agent).
 */

import * as fs from 'fs';
import * as path from 'path';

import type { VouchCredential } from '../src/vc';
import {
  AgentIdentity,
  INTENT_TIERS,
  Signer,
  Verifier,
  checkIntentFreshness,
  issueReplicaIdentity,
  referenceIntentMaxAge,
} from '../src';

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'intent-recheck', 'vector.json'), 'utf8'),
) as {
  public_key_hex: string;
  escrow_public_key_hex: string;
  mldsa_public_key: string;
  escrow_mldsa_public_key: string;
  cases: Array<{ name: string; tier: number; last_pulse: string; now: string; credential: Record<string, unknown> }>;
};

// check_reasoned_action (escrow required from high up), then
// verify_intent_freshness: what vouch/servers/mcp_signer.py answers.
const PYTHON: Record<string, string | null> = {
  accept_fresh_seal_in_window: null,
  reject_stale_seal_in_gap: 'intent_seal_stale:sealed_at=2026-08-02T09:59:50Z,last_pulse=2026-08-02T10:00:00Z',
  accept_non_sensitive_tier: null,
  reject_missing_seal: 'missing_escrow',
  reject_agent_seal_without_escrow: 'missing_escrow',
  reject_sealed_at_later_than_deposit: 'seal_after_deposit',
  reject_deposit_after_execution: 'escrow_after_execution',
  reject_receipt_for_another_agent: 'escrow_agent_mismatch',
  reject_receipt_for_another_digest: 'escrow_digest_mismatch',
  reject_receipt_signed_by_another_key: 'escrow_receipt_invalid',
  reject_forward_dated_seal: 'seal_in_future',
  reject_execution_not_current: 'intent_execution_not_current:valid_from=2026-08-02T10:00:20Z',
  reject_expired_critical_seal: 'intent_seal_expired:sealed_at=2026-08-02T10:00:05Z,max_age=60s',
  reject_seal_after_execution_without_escrow: 'seal_after_execution',
  accept_deposit_one_nanosecond_after_pulse: null,
  reject_deposit_one_nanosecond_before_pulse:
    'intent_seal_stale:sealed_at=2026-08-02T09:59:59.999999999Z,last_pulse=2026-08-02T10:00:00Z',
  reject_deposit_one_nanosecond_after_execution: 'escrow_after_execution',
  reject_seal_age_over_by_one_nanosecond: 'intent_seal_expired:sealed_at=2026-08-02T10:00:10Z,max_age=60s',
  reject_sealed_at_one_nanosecond_after_deposit: 'seal_after_deposit',
  reject_null_escrow_receipt: 'escrow_receipt_invalid',
  reject_receipt_with_partial_proof_context: 'escrow_receipt_invalid',
  accept_receipt_without_proof_context: null,
  reject_receipt_with_the_ed25519_proof_alone: 'escrow_receipt_invalid',
  reject_action_with_the_ed25519_proof_alone: 'invalid_proof',
};

const TIER_NAMES = Object.fromEntries(Object.entries(INTENT_TIERS).map(([k, v]) => [v, k])) as Record<
  number,
  keyof typeof INTENT_TIERS
>;
const AGENT = Uint8Array.from(Buffer.from(VECTOR.public_key_hex, 'hex'));
const ESCROW = Uint8Array.from(Buffer.from(VECTOR.escrow_public_key_hex, 'hex'));
// Every record of the vector carries both proofs.
const PQ = {
  agentMldsaPublicKey: VECTOR.mldsa_public_key,
  escrowMldsaPublicKey: VECTOR.escrow_mldsa_public_key,
  requirePostQuantum: true,
};

describe('checkIntentFreshness', () => {
  test('every vector case has a Python answer', () => {
    expect(VECTOR.cases.map((c) => c.name).sort()).toEqual(Object.keys(PYTHON).sort());
  });

  test.each(VECTOR.cases.map((c) => [c.name, c] as const))('%s', (name, c) => {
    // The shared vector is written against the reference max ages.
    const reference = referenceIntentMaxAge(TIER_NAMES[c.tier]);
    const got = checkIntentFreshness(c.credential, {
      tier: TIER_NAMES[c.tier],
      lastPulse: c.last_pulse,
      agentPublicKey: AGENT,
      ...PQ,
      escrowPublicKey: ESCROW,
      now: new Date(c.now),
      clockSkewSeconds: 30,
      ...(reference === null ? {} : { maxAgeSeconds: reference }),
    });
    expect(got).toBe(PYTHON[name]);
  });

  test('the reference max ages are 300 seconds high and 60 critical', () => {
    expect(referenceIntentMaxAge('high')).toBe(300);
    expect(referenceIntentMaxAge('critical')).toBe(60);
    expect(referenceIntentMaxAge('routine')).toBeNull();
  });

  test('without a max age an old seal made after the pulse is accepted', () => {
    const c = VECTOR.cases.find((v) => v.name === 'reject_expired_critical_seal')!;
    const options = {
      tier: TIER_NAMES[c.tier],
      lastPulse: c.last_pulse,
      agentPublicKey: AGENT,
      ...PQ,
      escrowPublicKey: ESCROW,
      now: new Date(c.now),
      clockSkewSeconds: 30,
    };
    expect(checkIntentFreshness(c.credential, options)).toBeNull();
    expect(checkIntentFreshness(c.credential, { ...options, maxAgeSeconds: 60 })).toBe(PYTHON[c.name]);
    expect(() => checkIntentFreshness(c.credential, { ...options, maxAgeSeconds: 0 })).toThrow(/maxAgeSeconds/);
    // A very long limit means no practical limit, past 2^53 and 2^64 too.
    for (const maxAgeSeconds of [2 ** 53, 2 ** 64, 1e30]) {
      expect(checkIntentFreshness(c.credential, { ...options, maxAgeSeconds })).toBeNull();
    }
  });

  test('the wrong agent key refuses before anything else', () => {
    const c = VECTOR.cases[0];
    const got = checkIntentFreshness(c.credential, {
      lastPulse: c.last_pulse,
      agentPublicKey: ESCROW,
      escrowPublicKey: ESCROW,
      now: new Date(c.now),
    });
    expect(got).not.toBeNull();
  });

  test('a tampered credential is refused', () => {
    const c = VECTOR.cases[0];
    const changed = JSON.parse(JSON.stringify(c.credential));
    changed.credentialSubject.intent.resource = 'https://bank.example/v1/other';
    expect(
      checkIntentFreshness(changed, { ...PQ, lastPulse: c.last_pulse, agentPublicKey: AGENT, escrowPublicKey: ESCROW, now: new Date(c.now) }),
    ).not.toBeNull();
  });

  test('a high tier with no escrow key cannot pass', () => {
    const c = VECTOR.cases[0];
    expect(
      checkIntentFreshness(c.credential, { tier: 'high', lastPulse: c.last_pulse, agentPublicKey: AGENT, now: new Date(c.now) }),
    ).not.toBeNull();
  });

  test('bad inputs are errors or refusals, never a pass', () => {
    const c = VECTOR.cases[0];
    const base = { ...PQ, lastPulse: c.last_pulse, agentPublicKey: AGENT, escrowPublicKey: ESCROW, now: new Date(c.now) };
    expect(() => checkIntentFreshness(c.credential, { ...base, tier: 'urgent' as never })).toThrow(/tier must be one of/);
    expect(() => checkIntentFreshness(c.credential, { ...base, agentPublicKey: new Uint8Array(31) })).toThrow(/32-byte/);
    expect(() => checkIntentFreshness(c.credential, { ...base, agentPublicKey: 'nope' })).toThrow(/neither a Multikey nor a JWK/);
    const standardX = Buffer.from('fbff'.repeat(8), 'hex').toString('base64').replace(/=+$/, '');
    expect(standardX).toMatch(/[+/]/);
    const standardJwk = { kty: 'OKP', crv: 'Ed25519', x: standardX };
    expect(() => checkIntentFreshness(c.credential, { ...base, agentPublicKey: standardJwk })).toThrow(/not a base64url/);
    expect(() => checkIntentFreshness(c.credential, { ...base, clockSkewSeconds: 500 })).toThrow(/clockSkewSeconds/);
    expect(() => checkIntentFreshness(c.credential, { ...base, now: new Date('x') })).toThrow(/not a valid date/);
    expect(checkIntentFreshness([], base)).toBe('malformed_credential');
    expect(checkIntentFreshness(null, base)).toBe('malformed_credential');
  });
});

describe('issueReplicaIdentity', () => {
  /** The one grant a replica gets outside any grant of the parent's. */
  const one = (grant: VouchCredential | VouchCredential[]): VouchCredential => {
    expect(Array.isArray(grant)).toBe(false);
    return grant as VouchCredential;
  };

  test('a replica gets its own DID and signs under the replica grant', async () => {
    const parent = await AgentIdentity.create(undefined, { persist: false });
    const { replica, grant: made } = await issueReplicaIdentity(parent, { action: 'read', target: 'cal', resource: 'cal' });
    const grant = one(made);
    expect(replica.did).not.toBe(parent.did);
    expect(replica.did.startsWith('did:key:')).toBe(true);
    const intent = (grant.credentialSubject as unknown as { intent: Record<string, unknown> }).intent;
    expect(intent).toMatchObject({ delegatee: replica.did, replicaOf: parent.did });
    const life = Date.parse(grant.validUntil as string) - Date.parse(grant.validFrom as string);
    expect(life).toBe(86400 * 1000);
    const cred = await replica.sign({ intent: { action: 'read', target: 'cal', resource: 'cal/x' }, parentCredential: grant });
    const result = await Verifier.verify(cred as never, undefined, 30, { trustedRoot: [parent.did] });
    expect(result.valid).toBe(true);
    expect(result.passport?.issuer).toBe(replica.did);
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const untrusted = await Verifier.verify(cred as never, undefined, 30, { trustedRoot: [stranger.did] });
    expect(untrusted.valid).toBe(false);
  });

  test('a replica cannot pass its authority on', async () => {
    const parent = await AgentIdentity.create(undefined, { persist: false });
    const { replica, grant: made } = await issueReplicaIdentity(parent, { action: 'read', target: 'cal', resource: 'cal' });
    const grant = one(made);
    const helper = await AgentIdentity.create(undefined, { persist: false });
    await expect(
      replica.sign({
        intent: { action: 'read', target: 'cal', resource: 'cal/x', delegatee: helper.did } as never,
        parentCredential: grant,
      }),
    ).rejects.toThrow();
  });

  test('a replica cannot reach past the grant', async () => {
    const parent = await AgentIdentity.create(undefined, { persist: false });
    const { replica, grant: made } = await issueReplicaIdentity(parent, { action: 'read', target: 'cal', resource: 'cal' });
    const grant = one(made);
    await expect(
      replica.sign({ intent: { action: 'write', target: 'cal', resource: 'cal/x' }, parentCredential: grant }),
    ).rejects.toThrow();
  });

  test('a given replica is used, and the parent DID is refused as a replica', async () => {
    const parent = await AgentIdentity.create(undefined, { persist: false });
    const keys = await (await import('../src')).generateIdentity('replica.example.com');
    const mine = AgentIdentity.load(keys.privateKeyJwk, 'did:web:replica.example.com');
    const { replica } = await issueReplicaIdentity(parent, { action: 'a', target: 't', resource: 'r', replica: mine, validSeconds: 60 });
    expect(replica).toBe(mine);
    await expect(issueReplicaIdentity(parent, { action: 'a', target: 't', resource: 'r', replica: parent })).rejects.toThrow(
      /a DID of its own/,
    );
    // A replica is an AgentIdentity: a bare Signer is refused.
    const signer = new Signer({ privateKey: keys.privateKeyJwk, did: 'did:web:replica.example.com' });
    await expect(
      issueReplicaIdentity(parent, { action: 'a', target: 't', resource: 'r', replica: signer as never }),
    ).rejects.toThrow(TypeError);
    await expect(issueReplicaIdentity(parent, { action: '', target: 't', resource: 'r' })).rejects.toThrow(/needs action/);
  });
});
