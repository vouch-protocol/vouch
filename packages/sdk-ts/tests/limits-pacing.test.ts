import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  FileLimitStore,
  PaceKeeper,
  QuorumPolicy,
  Signer,
  checkLoad,
  endorseAuthorization,
  endorseEpoch,
  generateDidKeyIdentity,
  halfLifeSeconds,
  identifierFor,
  loadAuthorization,
  paceEpoch,
  verifyEpoch,
} from '../src';

async function holder(did?: string) {
  const identity = await generateDidKeyIdentity();
  const signer = new Signer({ privateKey: identity.privateKeyJwk, did: did ?? identity.did! });
  return { signer, did: signer.getDid(), key: await signer.getPublicKeyMultikey() };
}

async function quorum() {
  const [a, b] = [await holder(), await holder()];
  const policy = new QuorumPolicy([a.did, b.did], 2);
  const keys = { [a.did]: a.key, [b.did]: b.key };
  const candidate = async (epoch: number, paceLambda: number, signers = [a.signer, b.signer]) => {
    const record = paceEpoch({ epoch, paceLambda, effectiveFrom: new Date(Date.now() - 60_000) });
    const endorsements = await Promise.all(signers.map((s) => endorseEpoch(s, record)));
    return JSON.stringify({ record, endorsements });
  };
  return { a, b, policy, keys, candidate };
}

describe('pacing', () => {
  it('keeps the stricter pace after a restart and refuses older and forged ones', async () => {
    const { a, policy, keys, candidate } = await quorum();
    const path = join(mkdtempSync(join(tmpdir(), 'pace-')), 'limits.json');
    const keeper = (options = {}) =>
      new PaceKeeper(policy, keys, { store: new FileLimitStore(path), ...options });
    const older = await candidate(1, 0.001);
    const newer = await candidate(2, 0.5);

    const unplaced = await keeper().accept([newer]);
    expect(unplaced.allowed).toBe(false);
    expect(unplaced.reasons).toContain('floor_needed');

    const first = await keeper({ newKeeper: true }).accept([newer]);
    expect(first.allowed, String(first.reasons)).toBe(true);
    expect(first.pace?.epoch).toBe(2);

    const replay = await keeper().accept([older]);
    expect(replay.pace?.paceLambda).toBe(0.5);
    expect(replay.changed).toBe(false);

    // Signed by a key that is not the holder's, in the holder's name.
    const imposter = await holder(a.did);
    const forged = await candidate(3, 0.0001, [imposter.signer, imposter.signer]);
    const answer = await keeper().accept([forged]);
    expect(answer.candidates[0]).toContain('invalid_endorsement');
    expect(answer.pace?.epoch).toBe(2);
  });

  it('judges epochs and loads with the core', async () => {
    const { a, b, policy, keys } = await quorum();
    const record = paceEpoch({ epoch: 1, paceLambda: 0 });
    expect(verifyEpoch(record, [await endorseEpoch(a.signer, record)], policy, keys)).toContain('quorum_not_met');
    expect(halfLifeSeconds(0)).toBe(Infinity);

    const tensors = [{ name: 'w', bytes: new Uint8Array([1, 2, 3]) }];
    const authorization = loadAuthorization({
      weightIdentifier: identifierFor(tensors),
      envelope: { maxConsequenceClass: 'routine', maxCalls: 10 },
      decayLambda: 0,
      anchoredAt: new Date(Date.now() - 60_000),
    });
    const endorsements = [
      await endorseAuthorization(a.signer, authorization),
      await endorseAuthorization(b.signer, authorization),
    ];
    const load = { record: authorization, endorsements, policy, holderPublicKeys: keys, deploymentClass: 'routine' };
    expect(checkLoad({ ...load, tensors }).reasons).toEqual([]);
    const changed = checkLoad({ ...load, tensors: [{ name: 'w', bytes: new Uint8Array([9]) }] });
    expect(changed.admitted).toBe(false);
    expect(changed.reasons).toEqual(['weight_identifier_mismatch']);
  });
});
