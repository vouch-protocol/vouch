/**
 * Root of trust edges the core answers as the reference does: a required
 * action compared as given, a credential with no canonical form (a lone
 * surrogate, an infinity, nesting too deep) refused as a malformed proof
 * rather than thrown, a root with no JSON form checked rather than skipped,
 * and a revocation answer read by its truth.
 */

import * as crypto from 'crypto';
import { describe, expect, it } from 'vitest';

import { encodeEd25519Public } from './multikey';
import { buildAgentIdentityCredential, buildRecognizedIssuer, buildRootOfTrust, verifyIdentityChain } from './root-of-trust';
import { Signer } from './signer';

function newSigner(): Signer {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = 'did:key:' + encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')));
  return new Signer({ privateKey: JSON.stringify(jwk), did });
}

async function chain() {
  const root = newSigner();
  const issuer = newSigner();
  const agent = newSigner();
  const rec = await buildRecognizedIssuer(root, { issuerDid: issuer.getDid() });
  const ident = await buildAgentIdentityCredential(issuer, { subjectDid: agent.getDid(), attributes: { o: 1 } });
  return { root, rec, ident };
}

describe('root of trust edges', () => {
  it('compares a required action as given', async () => {
    const { root, rec, ident } = await chain();
    const verify = (requiredAction: unknown) =>
      verifyIdentityChain(ident, rec, { trustedRoot: root.getDid(), replayStore: false, requiredAction } as never);
    expect((await verify(undefined)).ok).toBe(true);
    for (const odd of [5, ['issueAgentIdentity'], '', null]) {
      const r = await verify(odd);
      expect(r.ok).toBe(false);
      expect(r.reason).toBe('issuer_not_recognized_for_action');
    }
  });

  it('refuses a credential with no canonical form as a malformed proof', async () => {
    const { root, rec, ident } = await chain();
    const extras: Record<string, unknown> = {
      surrogate: '\ud800',
      infinity: JSON.parse('1e400'),
      deep: JSON.parse('['.repeat(5000) + ']'.repeat(5000)),
    };
    for (const [name, value] of Object.entries(extras)) {
      const id = await verifyIdentityChain({ ...ident, x: value }, rec, {
        trustedRoot: root.getDid(),
        replayStore: false,
      });
      expect(id.reason, name).toBe('identity_proof_malformed');
      const r = await verifyIdentityChain(ident, { ...rec, x: value }, {
        trustedRoot: root.getDid(),
        replayStore: false,
      });
      expect(r.reason, name).toBe('recognized_issuer_proof_malformed');
    }
    // Nested 130 levels has a canonical form: its proof is checked (and fails).
    const deep = await verifyIdentityChain({ ...ident, x: JSON.parse('['.repeat(130) + ']'.repeat(130)) }, rec, {
      trustedRoot: root.getDid(),
      replayStore: false,
    });
    expect(deep.reason).toBe('identity_proof_invalid');
  });

  it('checks a root credential with no JSON form instead of skipping it', async () => {
    const { root, rec, ident } = await chain();
    const odd: Record<string, unknown> = {
      nan: NaN,
      infinity: Infinity,
      surrogate: '\ud800',
      bigint: 5n,
      symbol: Symbol('x'),
      fn: () => 1,
    };
    for (const [name, rootCredential] of Object.entries(odd)) {
      const r = await verifyIdentityChain(ident, rec, { trustedRoot: root.getDid(), replayStore: false, rootCredential } as never);
      expect(r.reason, name).toBe('root_not_a_credential');
    }
    // An object that writes as null was still given: it has no credential type.
    for (const rootCredential of [{ toJSON: () => null }, new Date(NaN)]) {
      const r = await verifyIdentityChain(ident, rec, { trustedRoot: root.getDid(), replayStore: false, rootCredential } as never);
      expect(r.reason).toBe('root_wrong_type');
    }
  });

  it('reads caller options with no JSON form as the reference does', async () => {
    const { root, rec, ident } = await chain();
    const verify = (o: Record<string, unknown>) =>
      verifyIdentityChain(ident, rec, { trustedRoot: root.getDid(), replayStore: false, ...o } as never);
    const odd = [NaN, Infinity, '\ud800', 5n, Symbol('x'), () => 1, { a: NaN }, { toJSON: () => undefined }];
    for (const requiredAction of odd) {
      expect((await verify({ requiredAction })).reason).toBe('issuer_not_recognized_for_action');
    }
    for (const trustedRoot of [Infinity, '\ud800', 5n, Symbol('x'), () => 1, { a: NaN }, {}]) {
      expect((await verify({ trustedRoot })).reason).toBe('recognized_issuer_not_from_root');
    }
    expect((await verify({ trustedRoot: NaN })).reason).toBe('no_trusted_root');
  });

  it('reads a revocation answer by its truth, awaiting a promise', async () => {
    const { root, rec, ident } = await chain();
    const verify = (isRevoked: unknown) =>
      verifyIdentityChain(ident, rec, { trustedRoot: root.getDid(), replayStore: false, isRevoked } as never);
    for (const answer of [true, 1, 'yes', {}]) {
      expect((await verify(() => answer)).reason).toBe('recognized_issuer_revoked');
    }
    expect((await verify(async () => true)).reason).toBe('recognized_issuer_revoked');
    for (const answer of [false, 0, '', undefined, null]) {
      expect((await verify(() => answer)).ok).toBe(true);
    }
    expect((await verify(async () => false)).ok).toBe(true);
  });

  it('refuses wrong-typed builder members and a window past year 9999', async () => {
    const root = newSigner();
    await expect(buildRootOfTrust(root, { name: 'r', scope: 'robot' as never })).rejects.toThrow('scope must be a list');
    await expect(
      buildRootOfTrust(root, { name: 'r', validSeconds: 1e9, validFrom: new Date('9990-01-01T00:00:00Z') })
    ).rejects.toThrow('past 9999-12-31T23:59:59Z');
  });
});
