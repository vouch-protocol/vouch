import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  Census,
  Signer,
  buildCensus,
  censusDeviceDids,
  chainCensus,
  decommissionCensusDevice,
  enrollCensusDevice,
  generateDidKeyIdentity,
} from '../src';

const vector = JSON.parse(
  readFileSync(join(__dirname, '../../../test-vectors/pacing/vector.json'), 'utf8')
);

function expected(one: any) {
  return { census: one.census === null ? null : new Census(one.census), reasons: one.reasons };
}

describe('device census', () => {
  const { publicKeys, build, chain } = vector.census;

  it.each(build)('builds: $name', (one: any) => {
    expect(buildCensus(one.operator, one.enrollments, publicKeys)).toEqual(expected(one));
  });

  it.each(chain)('chains: $name', (one: any) => {
    const made = chainCensus(new Census(one.prior), {
      period: one.period,
      enrollments: one.enrollments,
      decommissions: one.decommissions,
      priorEnrollments: one.priorEnrollments,
      publicKeys,
    });
    expect(made).toEqual(expected(one));
    expect(censusDeviceDids(one.enrollments)).toEqual(one.deviceDids);
  });

  it('signs records that say what Python says, and counts them', async () => {
    const id = await generateDidKeyIdentity();
    const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
    const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
    const { enrollment, decommission } = vector.census;

    const record = await enrollCensusDevice(operator, {
      deviceDid: enrollment.deviceDid,
      deviceId: enrollment.deviceId,
      hardwareAttestation: enrollment.hardwareAttestation,
    });
    expect(record.credentialSubject).toEqual({ ...enrollment.subject, operator: operator.getDid() });
    const { census, reasons } = buildCensus(operator.getDid(), [record], keys);
    expect(reasons).toEqual([]);
    expect(census!.contains(enrollment.deviceDid)).toBe(true);

    const gone = await decommissionCensusDevice(operator, {
      deviceDid: decommission.deviceDid,
      period: decommission.period,
      reason: decommission.reason,
      censusCommitment: decommission.censusCommitment,
    });
    expect(gone.credentialSubject).toEqual({ ...decommission.subject, operator: operator.getDid() });
    const bound = await decommissionCensusDevice(operator, {
      deviceDid: decommission.deviceDid,
      period: decommission.period,
      reason: decommission.reason,
      censusCommitment: census!.commitmentDigest,
    });
    const next = chainCensus(census!, {
      period: decommission.period,
      enrollments: [],
      decommissions: [bound],
      priorEnrollments: [record],
      publicKeys: keys,
    });
    expect(next.reasons).toEqual([]);
    expect(next.census!.cardinality).toBe(0);
  });
});
