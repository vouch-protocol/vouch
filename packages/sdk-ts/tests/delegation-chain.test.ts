/**
 * Delegation chain verification against the shared vector, plus signer and
 * fleet narrowing. Mirrors tests/test_delegation_chain_vectors.py and
 * tests/test_delegation_verify.py (the Python reference).
 */

import * as fs from 'fs';
import * as path from 'path';

import { AgentIdentity, Verifier, codeFor, enrollDevice, verifyDelegatedChain, verifyDelegationChain } from '../src';

const VECTOR = path.join(__dirname, '..', '..', '..', 'test-vectors', 'delegation-chain', 'vector.json');
const CASES: Array<{
  name: string;
  now: string;
  credential: Record<string, unknown>;
  trustedRoots?: string[];
  expected: string | null;
}> = JSON.parse(fs.readFileSync(VECTOR, 'utf-8')).cases;

/** The cases whose last credential has a fault of its own, which the full verifier finds before it reads the chain. */
const OWN_FAULT = ['expired_grant', 'null_action_on_leaf'];

/** The code the full verifier gives: the one of the shared answer, whatever words it uses, or none for an own fault. */
const fullCode = (c: { name: string; expected: string | null }) =>
  OWN_FAULT.includes(c.name) ? undefined : codeFor(c.expected);

describe('delegation-chain vector', () => {
  test('has the full case set', () => {
    expect(CASES.length).toBeGreaterThanOrEqual(16);
  });

  test('every refusal of a chain has a code', () => {
    const refused = CASES.filter((c) => c.expected !== null);
    expect(refused.length).toBeGreaterThan(10);
    expect(refused.filter((c) => codeFor(c.expected) === undefined)).toEqual([]);
  });

  for (const c of CASES) {
    test(`chain verdict: ${c.name}`, async () => {
      expect(
        await verifyDelegationChain(c.credential, { now: new Date(c.now), trustedRoot: c.trustedRoots })
      ).toBe(c.expected);
    });

    test(`full verify agrees: ${c.name}`, async () => {
      const issuer = c.credential.issuer as string;
      // The vector runs the same credential through several checks, so the
      // replay store (on by default) is turned off here.
      const r = await Verifier.verify(c.credential, issuer.slice('did:key:'.length), 30, {
        now: new Date(c.now),
        trustedRoot: c.trustedRoots,
        replayStore: false,
      });
      expect(r.valid).toBe(c.expected === null);
      expect(r.code, r.reason).toBe(fullCode(c));
    });

    test(`auto key resolution agrees: ${c.name}`, async () => {
      const r = await Verifier.verify(c.credential, undefined, 30, {
        now: new Date(c.now),
        trustedRoot: c.trustedRoots,
        allowDidResolution: false,
        replayStore: false,
      });
      expect(r.valid).toBe(c.expected === null);
      expect(r.code, r.reason).toBe(fullCode(c));
    });
  }

  // test-vectors/delegation-chain/size-guard.json: copy a base case, pad a value
  // at `inflate.path`, and the 1 MiB guard decides before any signature.
  const GUARD = JSON.parse(
    fs.readFileSync(path.join(path.dirname(VECTOR), 'size-guard.json'), 'utf-8')
  ) as {
    maxChainBytes: number;
    cases: Array<{
      name: string;
      baseCase: string;
      inflate: { path: Array<string | number>; char: string; count: number };
      expected: string;
    }>;
  };
  for (const g of GUARD.cases) {
    test(`size guard: ${g.name}`, async () => {
      expect(GUARD.maxChainBytes).toBe(1024 * 1024);
      const base = CASES.find((c) => c.name === g.baseCase)!;
      const cred = JSON.parse(JSON.stringify(base.credential));
      let at = cred;
      for (const k of g.inflate.path.slice(0, -1)) at = at[k];
      at[g.inflate.path[g.inflate.path.length - 1]] = g.inflate.char.repeat(g.inflate.count);
      expect(
        await verifyDelegationChain(cred, { now: new Date(base.now), trustedRoot: base.trustedRoots })
      ).toBe(g.expected);
      expect(codeFor(g.expected)).toEqual(expect.any(String));
    });
  }

  // test-vectors/delegation-chain/grant-proofs-pq.json: a grant's ML-DSA-44
  // member is checked whenever its key is known, and required when
  // post-quantum is required; the earlier composite needs its key.
  const PQ = JSON.parse(fs.readFileSync(path.join(path.dirname(VECTOR), 'grant-proofs-pq.json'), 'utf-8')) as {
    cases: Array<{
      name: string;
      now: string;
      trustedRoots: string[];
      mldsa44Keys: Record<string, string>;
      requirePostQuantum: boolean;
      credential: Record<string, unknown>;
      expected: string | null;
    }>;
  };
  for (const c of PQ.cases) {
    test(`post-quantum grant: ${c.name}`, async () => {
      expect(
        await verifyDelegationChain(c.credential, {
          now: new Date(c.now),
          trustedRoot: c.trustedRoots,
          requirePostQuantum: c.requirePostQuantum,
          mldsa44KeyResolver: (did: string) => c.mldsa44Keys[did] ?? null,
        })
      ).toBe(c.expected);
    });
  }

  test('a pinned root that is not the chain root is refused', async () => {
    const valid = CASES.find((c) => c.name === 'valid_two_hop')!;
    expect(
      await verifyDelegationChain(valid.credential, {
        now: new Date(valid.now),
        trustedRoot: ['did:key:z6MkNotTheRoot'],
      })
    ).toBe('untrusted_principal');
  });
});

describe('signer and AgentIdentity refuse to widen a grant', () => {
  const cases: Array<[string, Record<string, string>]> = [
    ['action', { action: 'refund', target: 'api.bank', resource: 'https://api.bank/invoices/42' }],
    ['target', { action: 'charge', target: 'api.payroll', resource: 'https://api.bank/invoices/42' }],
    ['resource', { action: 'charge', target: 'api.bank', resource: 'https://api.bank/payroll' }],
  ];
  for (const [dim, intent] of cases) {
    test(`widened ${dim} is refused`, async () => {
      const principal = await AgentIdentity.create('principal.example', { persist: false });
      const worker = await AgentIdentity.create(undefined, { persist: false });
      const grant = await principal.delegate({
        action: 'charge',
        target: 'api.bank',
        resource: 'https://api.bank/invoices',
        to: worker.did,
      });
      await expect(worker.sign({ ...intent, parentCredential: grant } as never)).rejects.toThrow();
    });
  }

  test('an in-scope child chains and verifies against the principal', async () => {
    const principal = await AgentIdentity.create('principal.example', { persist: false });
    const worker = await AgentIdentity.create(undefined, { persist: false });
    const grant = await principal.delegate({
      action: 'charge',
      target: 'api.bank',
      resource: 'https://api.bank/invoices',
      to: worker.did,
    });
    const child = await worker.sign({
      action: 'charge',
      target: 'api.bank',
      resource: 'https://api.bank/invoices/42',
      parentCredential: grant,
    });
    expect(
      await verifyDelegationChain(child as never, { trustedRoot: { [principal.did]: principal.publicKeyJwk } })
    ).toBeNull();
  });
});

describe('fleet narrows action and target', () => {
  for (const [action, target] of [
    ['deploy', 'k8s.prod'],
    ['delete', 'k8s.staging'],
  ]) {
    test(`leaf ${action} on ${target} under a deploy/k8s.staging grant is refused`, async () => {
      const root = await AgentIdentity.create('root.example', { persist: false });
      const device = await AgentIdentity.create(undefined, { persist: false });
      const grant = await enrollDevice(root, {
        deviceDid: device.did,
        action: 'deploy',
        target: 'k8s.staging',
        resource: 'https://k8s.example/apps',
      });
      const leaf = await device.sign({ action, target, resource: 'https://k8s.example/apps' });
      const r = await verifyDelegatedChain([grant, leaf], {
        trustedRoot: { [root.did]: root.publicKeyJwk },
      });
      expect(r.ok).toBe(false);
      expect(r.reason).toContain('not within the granted');
    });
  }
});

describe('grant issuers are looked up from the trusted root down', () => {
  // A chain whose first grant does not verify, naming a did:web further down:
  // that DID is never handed to the resolver and its document never fetched.
  async function forgedFirstGrant() {
    const { generateDidKeyIdentity, sign } = await import('../src/signer');
    const root = await generateDidKeyIdentity();
    const agent = await generateDidKeyIdentity();
    const middle = 'did:web:middle.example';
    const junkProof = {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      proofPurpose: 'assertionMethod',
      verificationMethod: `${root.did}#${root.did.slice('did:key:'.length)}`,
      created: '2026-01-01T00:00:00Z',
      proofValue: 'z' + '1'.repeat(86),
    };
    const intent = { action: 'read', target: 'did:web:t.example', resource: 'https://a.example/x' };
    const grant0 = {
      '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'],
      type: ['VerifiableCredential', 'VouchCredential'],
      issuer: root.did,
      validFrom: '2026-01-01T00:00:00Z',
      validUntil: '2099-01-01T00:00:00Z',
      credentialSubject: { id: root.did, vouchVersion: '1.0', intent: { ...intent, delegatee: middle } },
      proof: junkProof,
    };
    const window = { validFrom: grant0.validFrom, validUntil: grant0.validUntil };
    const link0 = { issuer: root.did, subject: middle, intent, ...window, parentCredential: grant0 };
    const grant1 = {
      ...grant0,
      issuer: middle,
      credentialSubject: { id: middle, vouchVersion: '1.0', intent: { ...intent, delegatee: agent.did }, delegationChain: [link0] },
      proof: { ...junkProof, verificationMethod: `${middle}#k` },
    };
    const link1 = { issuer: middle, subject: agent.did, intent, ...window, parentCredential: grant1 };
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const cred = await sign(agent, { intent, delegationChain: [link0, link1], validSeconds: 300 } as any);
    const asked: string[] = [];
    const fetched: string[] = [];
    const options = {
      trustedRoot: { [root.did]: root.publicKeyMultikey },
      keyResolver: (did: string) => {
        asked.push(did);
        return null;
      },
      mldsa44KeyResolver: (did: string) => {
        asked.push(`ml:${did}`);
        return null;
      },
      allowDidResolution: true,
      fetchDidDocument: async (url: string) => {
        fetched.push(url);
        throw new Error('no network in tests');
      },
      checkStatus: false,
      replayStore: false as const,
    };
    return { cred, options, asked, fetched };
  }

  test('the full verifier asks for nothing below a forged grant', async () => {
    const { cred, options, asked, fetched } = await forgedFirstGrant();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const r = await Verifier.verify(cred as any, undefined, 30, options as any);
    expect(r.valid).toBe(false);
    expect(r.reason).toBe('delegation_signature_invalid');
    expect(asked.filter((d) => d.includes('middle.example'))).toEqual([]);
    expect(fetched).toEqual([]);
  });

  test('verifyDelegationChain asks for nothing below a forged grant', async () => {
    const { cred, options, asked, fetched } = await forgedFirstGrant();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect(await verifyDelegationChain(cred as any, options as any)).toBe('delegation_signature_invalid');
    expect(asked.filter((d) => d.includes('middle.example'))).toEqual([]);
    expect(fetched).toEqual([]);
  });
});
