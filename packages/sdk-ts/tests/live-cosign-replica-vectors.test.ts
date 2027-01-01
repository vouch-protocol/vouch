/**
 * Live authority co-signs against test-vectors/live-cosign, and replica
 * identities against test-vectors/replica-identity: the answers the Python
 * reference gives, and what each refuses.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import {
  AgentIdentity,
  Signer,
  ThresholdSigner,
  buildLiveAuthorityCosign,
  issueReplicaIdentity,
  thresholdGenerateKey,
  verifyLiveAuthorityCosign,
  verifyProof,
} from '../src';
import { core } from '../src/core';
import type { VouchCredential } from '../src/vc';
import { newEd25519KeyPair } from '../src/ed25519-key';

const VECTORS = path.join(__dirname, '..', '..', '..', 'test-vectors');
const read = (name: string) => JSON.parse(fs.readFileSync(path.join(VECTORS, name, 'vector.json'), 'utf8'));
const COSIGN = read('live-cosign');
const REPLICA = read('replica-identity');

type Obj = Record<string, unknown>;

function seedKey(seed: Uint8Array): crypto.KeyObject {
  const prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  return crypto.createPrivateKey({ key: Buffer.concat([prefix, Buffer.from(seed)]), format: 'der', type: 'pkcs8' });
}

function rawPublic(key: crypto.KeyObject): Uint8Array {
  const x = (crypto.createPublicKey(key).export({ format: 'jwk' }) as { x: string }).x;
  return new Uint8Array(Buffer.from(x, 'base64url'));
}

function jwkOf(keys: Obj): string {
  const seed = Buffer.from(keys.ed25519Seed as string, 'base64');
  const x = Buffer.from(keys.ed25519PublicKey as string, 'base64').toString('base64url');
  return JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: seed.toString('base64url'), x });
}

function signerOf(keys: Obj): Signer {
  return new Signer({ privateKey: jwkOf(keys), did: keys.did as string });
}

/** A replica is an AgentIdentity: the same keys, as one. */
function agentOf(keys: Obj): AgentIdentity {
  return AgentIdentity.load(jwkOf(keys), keys.did as string);
}

describe('live authority co-sign: the shared cases', () => {
  test('every prepare and verify case through the core', () => {
    for (const list of ['prepare', 'verify']) {
      for (const c of COSIGN[list] as Array<{ name: string; request: Obj; expect: Obj }>) {
        const ask = () => JSON.parse(core().authorityStateRules(JSON.stringify(c.request)));
        if (typeof c.expect.error === 'string') {
          expect(ask, c.name).toThrow(c.expect.error as string);
        } else {
          expect(ask(), c.name).toEqual(c.expect);
        }
      }
    }
  });

  test('every verify case through verifyLiveAuthorityCosign', () => {
    for (const c of COSIGN.verify as Array<{ name: string; request: Obj; expect: Obj }>) {
      const r = c.request;
      const got = verifyLiveAuthorityCosign(r.cosign, Buffer.from(r.groupPublicKey as string, 'base64'), {
        expectedNonce: r.expectedNonce as string,
        maxAgeSeconds: r.maxAgeSeconds as number,
        now: r.now as string,
      });
      expect(got, c.name).toEqual(c.expect);
    }
  });

  test('every build case gives the same co-sign', async () => {
    for (const c of COSIGN.build as Array<Obj>) {
      const key = seedKey(Buffer.from(c.seed as string, 'base64'));
      const made = await buildLiveAuthorityCosign(
        {
          authorityDid: c.authority as string,
          authorityEpoch: c.authorityEpoch as number,
          status: c.status as string,
          nonce: c.nonce as string,
          created: c.created as string,
        },
        (input) => new Uint8Array(crypto.sign(null, input, key)),
      );
      expect(JSON.stringify(made)).toBe(JSON.stringify(c.expect));
    }
  });
});

describe('live authority co-sign: what is refused', () => {
  const group = newEd25519KeyPair().privateKey;
  const created = new Date('2026-08-02T10:00:00Z');
  const at = (s: number) => new Date(created.getTime() + s * 1000);
  const made = () =>
    buildLiveAuthorityCosign(
      { authorityDid: 'did:web:a.example', authorityEpoch: 4, nonce: 'action-1', created },
      (input) => new Uint8Array(crypto.sign(null, input, group)),
    );

  test('good once, only for its nonce, its window and its group', async () => {
    const cosign = await made();
    const key = rawPublic(group);
    expect(verifyLiveAuthorityCosign(cosign, key, { expectedNonce: 'action-1', now: at(1) }).ok).toBe(true);
    expect(verifyLiveAuthorityCosign(cosign, group, { expectedNonce: 'action-1', now: at(1) }).ok).toBe(true);
    expect(verifyLiveAuthorityCosign(cosign, key, { expectedNonce: 'action-2', now: at(1) }).reason).toBe(
      'cosign_nonce_mismatch',
    );
    expect(verifyLiveAuthorityCosign(cosign, key, { expectedNonce: 'action-1', now: at(31) }).reason).toBe(
      'cosign_stale:age=31s>30s',
    );
    const outsider = rawPublic(newEd25519KeyPair().privateKey);
    const r = verifyLiveAuthorityCosign(cosign, outsider, { expectedNonce: 'action-1', now: at(1) });
    expect(r).toEqual({ ok: false, reason: 'cosign_signature_invalid', authorityEpoch: null, status: null });
    const changed = { ...cosign, authorityEpoch: 5 };
    expect(verifyLiveAuthorityCosign(changed, key, { expectedNonce: 'action-1', now: at(1) }).ok).toBe(false);
    expect(verifyLiveAuthorityCosign('not json', key, { expectedNonce: 'action-1' }).ok).toBe(false);
    expect(verifyLiveAuthorityCosign(cosign, new Uint8Array(31), { expectedNonce: 'action-1', now: at(1) }).reason).toBe(
      'cosign_bad_key',
    );
    expect(verifyLiveAuthorityCosign(cosign, key, { expectedNonce: 'action-1', now: 'later' }).reason).toBe(
      'cosign_malformed',
    );
  });

  test('a signing function that fails or gives no signature is refused', async () => {
    const opts = { authorityDid: 'did:web:a.example', authorityEpoch: 1 };
    await expect(buildLiveAuthorityCosign(opts, () => { throw new Error('no quorum'); })).rejects.toThrow(
      'the signing function did not sign',
    );
    await expect(buildLiveAuthorityCosign(opts, () => new Uint8Array(10))).rejects.toThrow('no Ed25519 signature');
    await expect(buildLiveAuthorityCosign({ ...opts, status: 'paused' }, () => new Uint8Array(64))).rejects.toThrow(
      'status must be one of',
    );
    await expect(buildLiveAuthorityCosign({ ...opts, authorityEpoch: -1 }, () => new Uint8Array(64))).rejects.toThrow(
      'authorityEpoch must be a whole number',
    );
    const a = await buildLiveAuthorityCosign(opts, () => new Uint8Array(64));
    const b = await buildLiveAuthorityCosign(opts, () => new Uint8Array(64));
    expect(a.nonce).toMatch(/^[0-9a-f]{32}$/);
    expect(a.nonce).not.toBe(b.nonce);
  });

  test('a FROST group co-signs with a plain Ed25519 signature', async () => {
    const made = await thresholdGenerateKey(2, 3);
    const signer = await ThresholdSigner.create(made.shares.slice(0, 2), made.groupPublicKey);
    const cosign = await buildLiveAuthorityCosign(
      { authorityDid: 'did:web:a.example', authorityEpoch: 2, nonce: 'n', created },
      signer.sign,
    );
    const key = Buffer.from(made.groupPublicKey.verifyingKey, 'base64');
    expect(verifyLiveAuthorityCosign(cosign, key, { expectedNonce: 'n', now: at(2) }).ok).toBe(true);
  });
});

describe('replica identity: the shared cases', () => {
  const parent = signerOf(REPLICA.parent);
  const replica = agentOf(REPLICA.replica);

  test('the grant has the reference shape, and the reference grant verifies', async () => {
    const shared = REPLICA.issue[0];
    const { grant: made } = await issueReplicaIdentity(parent, {
      action: shared.request.sign.action,
      target: shared.request.sign.target,
      resource: shared.request.sign.resource,
      replica,
    });
    const grant = made as VouchCredential;
    const want = shared.expect.credential;
    const subject = (grant as unknown as Obj).credentialSubject as Obj;
    expect(subject.intent).toEqual(want.credentialSubject.intent);
    expect(grant.issuer).toBe(want.issuer);
    expect((grant as unknown as Obj).type).toEqual(want.type);
    const life = Date.parse(grant.validUntil as string) - Date.parse(grant.validFrom as string);
    expect(life).toBe(Date.parse(want.validUntil) - Date.parse(want.validFrom));

    const parentKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(REPLICA.parent.ed25519PublicKey, 'base64').toString('base64url') },
      format: 'jwk',
    });
    expect(verifyProof(REPLICA.grant, parentKey)).toBe(true);
    const changed = JSON.parse(JSON.stringify(REPLICA.grant));
    changed.credentialSubject.intent.resource = 'salaries';
    expect(verifyProof(changed, parentKey)).toBe(false);
  });

  test('the parent DID as the replica is refused with the reference words', async () => {
    const own = REPLICA.issue.find((c: { name: string }) => c.name === 'own-did');
    await expect(
      issueReplicaIdentity(parent, { action: 'read', target: 'crm', resource: 'customers', replica: agentOf(REPLICA.parent) }),
    ).rejects.toThrow(own.expect.error);
  });

  test('the act cases: inside the grant, and the refusals', async () => {
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const { replica: copy, grant } = await issueReplicaIdentity(boss, { action: 'read', target: 'crm', resource: 'customers' });
    const under = (intent: Obj) => copy.sign({ intent: intent as never, parentCredential: grant });
    // The copy works under its grant with no parentCredential too.
    await expect(copy.sign({ action: 'read', target: 'crm', resource: 'customers/8' })).resolves.toBeTruthy();
    await expect(under({ action: 'read', target: 'crm', resource: 'customers/7' })).resolves.toBeTruthy();
    await expect(under({ action: 'read', target: 'crm', resource: 'salaries/7' })).rejects.toThrow();
    await expect(under({ action: 'delete', target: 'crm', resource: 'customers/7' })).rejects.toThrow();
    const other = await AgentIdentity.create(undefined, { persist: false });
    await expect(under({ action: 'read', target: 'crm', resource: 'customers', delegatee: other.did })).rejects.toThrow();
    await expect(
      signerOf(REPLICA.other).sign({ intent: { action: 'read', target: 'crm', resource: 'customers/7' }, parentCredential: grant as VouchCredential }),
    ).rejects.toThrow();
  });
});
