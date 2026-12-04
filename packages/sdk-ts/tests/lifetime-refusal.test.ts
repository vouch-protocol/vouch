/**
 * Every signed object refuses a lifetime of zero or less, or a fraction.
 * Mirrors tests/test_release40_lifetimes.py.
 */

import {
  INVALID_VALID_SECONDS,
  Signer,
  StatusList,
  buildAccessGrant,
  buildAuthorityState,
  buildRootOfTrust,
  buildStatusListCredential,
  buildVouchCredential,
  generateIdentity,
} from '../src';

const BAD = [0, -1, -3600, 1.5, Number.NaN, Number.POSITIVE_INFINITY];
const INTENT = { action: 'read', target: 't', resource: 'r' };

let signer: Signer;
let did: string;
let keys: Awaited<ReturnType<typeof generateIdentity>>;

beforeAll(async () => {
  keys = await generateIdentity('example.com');
  did = keys.did as string;
  signer = new Signer({ privateKey: keys.privateKeyJwk, did });
});

describe.each(BAD)('lifetime %s', (bad) => {
  test('Signer.sign refuses it', async () => {
    await expect(signer.sign({ intent: INTENT, validSeconds: bad })).rejects.toThrow(
      INVALID_VALID_SECONDS
    );
  });

  test('a Signer with that default lifetime is refused', () => {
    expect(
      () => new Signer({ privateKey: keys.privateKeyJwk, did, defaultExpirySeconds: bad })
    ).toThrow(INVALID_VALID_SECONDS);
  });

  test('buildVouchCredential refuses it', () => {
    expect(() => buildVouchCredential({ issuerDid: did, intent: INTENT, validSeconds: bad })).toThrow(
      INVALID_VALID_SECONDS
    );
  });

  test('buildStatusListCredential refuses it', () => {
    const statusList = new StatusList({ statusListId: 'https://example.com/sl' });
    expect(() => buildStatusListCredential({ issuerDid: did, statusList, validSeconds: bad })).toThrow(
      INVALID_VALID_SECONDS
    );
  });

  test('buildAuthorityState refuses it', () => {
    expect(() =>
      buildAuthorityState({
        issuerDid: did,
        authorityEpoch: 1,
        credentialId: 'urn:uuid:1',
        validFrom: new Date(),
        validSeconds: bad,
      })
    ).toThrow(INVALID_VALID_SECONDS);
  });

  test('buildRootOfTrust refuses it', async () => {
    await expect(buildRootOfTrust(signer, { name: 'root', validSeconds: bad })).rejects.toThrow(
      INVALID_VALID_SECONDS
    );
  });

  test('buildAccessGrant refuses it', async () => {
    await expect(
      buildAccessGrant(signer, { robotDid: did, resource: 'door', operations: ['open'], validSeconds: bad })
    ).rejects.toThrow(INVALID_VALID_SECONDS);
  });
});

test('one second still signs', async () => {
  const cred = await signer.sign({ intent: INTENT, validSeconds: 1 });
  expect(cred.validUntil).toBeDefined();
});
