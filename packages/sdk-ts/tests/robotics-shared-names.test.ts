/**
 * The robotics names every Vouch Protocol SDK shares (TypeScript). Mirrors
 * tests/test_robotics_shared_names.py.
 *
 * Each shared name is either the same function as an earlier name, or a check
 * that is stricter than the earlier one (it always checks a signature). The
 * tests run both names on the shared vectors, one case that passes and one
 * that fails at least, and attack the two checks that are new.
 */

import * as fs from 'fs';
import * as path from 'path';

import { beforeAll, describe, expect, it } from 'vitest';

import { Signer, generateDidKeyIdentity, generateIdentity } from '../src/signer';
import { buildRecognizedIssuer } from '../src/root-of-trust';
import {
  SCOPE_NOT_VERIFIED,
  buildPhysicalScopeCredential,
  checkPhysicalAction,
  checkSignedPhysicalAction,
  verifyPhysicalScopeCredential,
  type CheckResult,
  type PhysicalAction,
} from '../src/robotics/capability';
import * as dtn from '../src/robotics/dtn';
import { SoftwareRootOfTrust, mintRobotIdentity } from '../src/robotics/identity';
import * as lifecycle from '../src/robotics/lifecycle';
import { PerceptionLog, verifyPerceptionLog } from '../src/robotics/perception';
import * as pq from '../src/robotics/pq';
import { checkCredentialStatus, checkRobotCredentialStatus, KEYS_NEEDED } from '../src/robotics/revocation';
import * as rootIdentity from '../src/robotics/root-identity';
import { ACTION_ISSUE_ROBOT_IDENTITY } from '../src/robotics/root-identity';

type Obj = Record<string, any>;

const VECTORS = path.join(__dirname, '../../../test-vectors/robotics');
const load = (name: string): Obj => JSON.parse(fs.readFileSync(path.join(VECTORS, name), 'utf-8')) as Obj;
const BINDING = load('binding_vector.json').cases as Obj[];
const PARITY = load('parity_vector.json').cases as Obj[];
const MAIN = load('vector.json');

const raw = (x: string): Uint8Array => new Uint8Array(Buffer.from(x, 'base64url'));
const keyMap = (m: Obj): Record<string, Uint8Array> =>
  Object.fromEntries(Object.entries(m).map(([d, x]) => [d, raw(x as string)]));

const T0 = new Date('2026-01-01T00:00:00Z');
const NOW = '2026-01-01T00:05:00Z';
const ROBOT = 'did:web:robot.example.com';

async function party(domain?: string): Promise<{ signer: Signer; x: Uint8Array; did: string }> {
  const kp = domain ? await generateIdentity(domain) : await generateDidKeyIdentity();
  const did = kp.did as string;
  const signer = new Signer({ privateKey: kp.privateKeyJwk, did });
  const x = raw((JSON.parse(kp.publicKeyJwk) as { x: string }).x);
  return { signer, x, did };
}

// ---------------------------------------------------------------------------
// One function, two names
// ---------------------------------------------------------------------------

describe('a shared name is the earlier function', () => {
  const pairs: Array<[string, unknown, unknown]> = [
    ['buildOwnershipHead', lifecycle.buildOwnershipHead, lifecycle.buildCustodyHead],
    ['verifyOwnershipChain', lifecycle.verifyOwnershipChain, lifecycle.verifyCustodyChain],
    ['buildBundleCustodyTransfer', dtn.buildBundleCustodyTransfer, dtn.buildCustodyTransfer],
    ['verifyBundleCustodyTransfer', dtn.verifyBundleCustodyTransfer, dtn.verifyCustodyTransfer],
    ['bundleCustodyChainOk', dtn.bundleCustodyChainOk, dtn.custodyChainOk],
    ['signRobotPostQuantum', pq.signRobotPostQuantum, pq.signPq],
    ['verifyRobotPostQuantum', pq.verifyRobotPostQuantum, pq.verifyPq],
    ['isPostQuantum', pq.isPostQuantum, pq.isPq],
    ['migrateToPostQuantum', pq.migrateToPostQuantum, pq.migrateToPq],
    ['buildRobotIdentityCredential', rootIdentity.buildRobotIdentityCredential, rootIdentity.buildRobotIdentity],
  ];
  for (const [name, next, prev] of pairs) {
    it(name, () => {
      expect(typeof next).toBe('function');
      expect(next).toBe(prev);
    });
  }
});

// ---------------------------------------------------------------------------
// The shared vectors, under both names
// ---------------------------------------------------------------------------

describe('shared vectors under both names', () => {
  const ownership = BINDING.filter((c) => c.kind === 'ownership_chain');
  it('the ownership vectors hold a pass and a refusal', () => {
    expect(new Set(ownership.map((c) => c.expect.ok))).toEqual(new Set([true, false]));
  });
  for (const c of ownership) {
    it(`ownership: ${c.name}`, () => {
      const opts = {
        robotDid: c.robotDid,
        originOwner: c.originOwner ?? undefined,
        custodyHead: c.custodyHead ?? undefined,
        historyOnly: c.historyOnly ?? undefined,
        now: c.now,
      };
      const prev = lifecycle.verifyCustodyChain(c.transfers, keyMap(c.keys), opts);
      const next = lifecycle.verifyOwnershipChain(c.transfers, keyMap(c.keys), opts);
      expect(next).toEqual(prev);
      expect(next.ok).toBe(c.expect.ok);
      if (c.expect.ok && !c.historyOnly) expect(next.currentOwner).toBe(c.expect.currentOwner);
    });
  }

  for (const c of BINDING.filter((x) => x.kind === 'bundle_custody')) {
    it(`bundle custody: ${c.name}`, () => {
      const opts = { trustedIssuers: c.trustedIssuers ?? undefined, now: c.now };
      const prev = dtn.custodyChainOk(c.transfers, keyMap(c.keys), c.bundleId, c.originator, opts);
      const next = dtn.bundleCustodyChainOk(c.transfers, keyMap(c.keys), c.bundleId, c.originator, opts);
      expect([prev, next]).toEqual([c.expect.ok, c.expect.ok]);
    });
  }

  it('the post-quantum vector, and a changed copy', () => {
    const cred = MAIN.pq_robot_identity_credential as Obj;
    const ed = JSON.stringify(MAIN.robot_public_key_jwk);
    const ml = MAIN.robot_mldsa44_public_multikey as string;
    expect(pq.isPostQuantum(cred)).toBe(true);
    expect(pq.verifyRobotPostQuantum(cred, ed, ml)).toBe(pq.verifyPq(cred, ed, ml));
    expect(pq.verifyRobotPostQuantum(cred, ed, ml)).toBe(true);
    const tampered = structuredClone(cred);
    tampered.credentialSubject.serial = 'SN-FORGED';
    expect(pq.verifyRobotPostQuantum(tampered, ed, ml)).toBe(false);
    expect(pq.verifyPq(tampered, ed, ml)).toBe(false);
    expect(pq.isPostQuantum(MAIN.robot_identity_credential as Obj)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Builders under the shared names
// ---------------------------------------------------------------------------

describe('builders under the shared names', () => {
  it('signRobotPostQuantum makes two signatures that verify', async () => {
    const robot = await party('robot.example.com');
    const body: Obj = { ...(MAIN.robot_identity_credential as Obj), issuer: robot.did };
    delete body.proof;
    const signed = await pq.signRobotPostQuantum(body, robot.signer);
    expect((signed.proof as Obj[]).map((p) => p.cryptosuite)).toEqual([pq.CLASSICAL_CRYPTOSUITE, pq.PQ_CRYPTOSUITE]);
    const ml = robot.signer.publicKeyMLDSA44();
    const edJwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(robot.x).toString('base64url') });
    expect(pq.verifyRobotPostQuantum(signed, edJwk, ml)).toBe(true);
    const other = await party('other.example.com');
    const otherJwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(other.x).toString('base64url') });
    expect(pq.verifyRobotPostQuantum(signed, otherJwk, ml)).toBe(false);
    expect(pq.isPostQuantum(await pq.migrateToPostQuantum(body, robot.signer))).toBe(true);
  });

  it('a bundle custody transfer builds and verifies under the shared names', async () => {
    const relay = await party('relay.example.com');
    const t = await dtn.buildBundleCustodyTransfer(relay.signer, {
      bundleId: 'bundle-9',
      previousCustodian: 'did:web:origin.example.com',
      epoch: 1,
    });
    const subject = dtn.verifyBundleCustodyTransfer(t, { [relay.did]: relay.x });
    expect(subject?.id).toBe('bundle-9');
    expect(subject?.custodian).toBe(relay.did);
    const other = await party('other.example.com');
    expect(dtn.verifyBundleCustodyTransfer(t, { [relay.did]: other.x })).toBeUndefined();
  });

  it('the ownership head confirms the owner, and a former owner cannot sign one', async () => {
    const fleet = await party('fleet.example.com');
    const buyer = await party('buyer.example.com');
    const car = await party('car.example.com');
    const sale = await lifecycle.buildOwnershipTransfer(fleet.signer, { robotDid: car.did, toOwner: buyer.did });
    const head = await lifecycle.buildOwnershipHead(car.signer, {
      robotDid: car.did,
      owner: buyer.did,
      headTransferId: sale.id as string,
      challenge: 'c-1',
    });
    const keys = { [fleet.did]: fleet.x, [car.did]: car.x };
    const res = lifecycle.verifyOwnershipChain([sale], keys, {
      robotDid: car.did,
      originOwner: fleet.did,
      custodyHead: head,
      challenge: 'c-1',
    });
    expect(res.ok).toBe(true);
    expect(res.currentOwner).toBe(buyer.did);
    const forged = await lifecycle.buildOwnershipHead(fleet.signer, {
      robotDid: car.did,
      owner: fleet.did,
      headTransferId: sale.id as string,
    });
    expect(
      lifecycle.verifyOwnershipChain([sale], keys, { robotDid: car.did, originOwner: fleet.did, custodyHead: forged })
        .ok
    ).toBe(false);
  });

  it('PerceptionLog.append gives the entry record gives', () => {
    const a = new PerceptionLog();
    const b = new PerceptionLog();
    for (let i = 0; i < 3; i++) {
      const timestamp = `2026-01-01T00:00:0${i}Z`;
      const frame = new Uint8Array([i, 1, 2]);
      expect(b.append({ sensorId: 'cam-1', modality: 'camera', frame, timestamp })).toEqual(
        a.record({ sensorId: 'cam-1', modality: 'camera', frame, timestamp })
      );
    }
    expect(b.head()).toBe(a.head());
    expect(verifyPerceptionLog(b.entries()).ok).toBe(true);
  });

  it('PerceptionLog.append refuses what record refuses, and goes through record', () => {
    const log = new PerceptionLog();
    expect(() => log.append({ sensorId: 'cam-1', modality: 'smell', frame: new Uint8Array([1]) })).toThrow();
    expect(() => log.append({ sensorId: '', modality: 'camera', frame: new Uint8Array([1]) })).toThrow();
    expect(log.count()).toBe(0);
    const seen: string[] = [];
    class Watched extends PerceptionLog {
      record(opts: Parameters<PerceptionLog['record']>[0]): Record<string, unknown> {
        seen.push(opts.sensorId);
        return super.record(opts);
      }
    }
    new Watched().append({ sensorId: 'cam-7', modality: 'camera', frame: new Uint8Array([1]) });
    expect(seen).toEqual(['cam-7']);
  });
});

// ---------------------------------------------------------------------------
// The robot identity chain: pinnedKeys and its earlier name
// ---------------------------------------------------------------------------

describe('pinnedKeys in the robot identity chain', () => {
  async function scenario() {
    const root = await party();
    const maker = await party('maker.example.com');
    const robot = await party();
    const recognized = await buildRecognizedIssuer(root.signer, {
      issuerDid: maker.did,
      recognizedActions: [ACTION_ISSUE_ROBOT_IDENTITY],
    });
    const hw = new SoftwareRootOfTrust(new Uint8Array(32).fill(7), 'TPM');
    const hwCred = await mintRobotIdentity(robot.signer, hw, { make: 'Acme', model: 'AR-7', serial: 'SN-1' });
    const authority = await rootIdentity.buildRobotIdentityCredential(maker.signer, {
      robotDid: robot.did,
      hardwareKeyMultibase: await robot.signer.getPublicKeyMultikey(),
      attributes: { make: 'Acme', model: 'AR-7', serial: 'SN-1' },
      hardwareRootKeyMultibase: hw.publicKeyMultibase(),
    });
    const robotPublicKey = (await import('crypto')).createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(robot.x).toString('base64url') },
      format: 'jwk',
    });
    const keys = { [maker.did]: await maker.signer.getPublicKeyMultikey() };
    const run = (extra: Obj) =>
      rootIdentity.verifyRobotIdentityChain(authority, recognized, hwCred, {
        trustedRoot: root.did,
        robotPublicKey,
        ...extra,
      });
    return { keys, run, maker };
  }

  it('pinnedKeys verifies a did:web maker as trustedRoots does', async () => {
    const s = await scenario();
    const byNew = await s.run({ pinnedKeys: s.keys });
    const byOld = await s.run({ trustedRoots: s.keys });
    expect(byNew).toEqual(byOld);
    expect(byNew.ok).toBe(true);
    expect(byNew.hardwareRooted).toBe(true);
  });

  it("without the maker's key the chain is refused under both names", async () => {
    const s = await scenario();
    const stranger = await party('maker.example.com');
    const wrong = { [s.maker.did]: await stranger.signer.getPublicKeyMultikey() };
    for (const extra of [{}, { pinnedKeys: wrong }, { trustedRoots: wrong }]) {
      expect((await s.run(extra)).ok).toBe(false);
    }
  });

  it('pinnedKeys and trustedRoots together are refused before reading', async () => {
    await expect(
      rootIdentity.verifyRobotIdentityChain('x' as any, null as any, 42 as any, {
        trustedRoot: 'did:key:z6Mkfake',
        robotPublicKey: undefined as any,
        pinnedKeys: {},
        trustedRoots: {},
      })
    ).rejects.toThrow(new TypeError(rootIdentity.PINNED_KEYS_TWICE));
  });
});

// ---------------------------------------------------------------------------
// checkSignedPhysicalAction: the scope comes only from a signed credential
// ---------------------------------------------------------------------------

describe('checkSignedPhysicalAction', () => {
  let maker: { signer: Signer; x: Uint8Array; did: string };
  let cred: Obj;
  let keys: Record<string, Uint8Array>;
  let scope: Obj;
  beforeAll(async () => {
    maker = await party('maker.example.com');
    cred = await buildPhysicalScopeCredential(maker.signer, {
      subjectDid: ROBOT,
      maxForceN: 50,
      maxSpeedMps: 2,
      maxSpeedNearHumansMps: 0.5,
      allowedZones: ['cell-1', 'cell-2'],
      shiftWindows: [{ start: '06:00', end: '18:00' }],
      validFrom: T0,
      validSeconds: 3600,
    });
    keys = { [maker.did]: maker.x };
    scope = (cred.credentialSubject as Obj).physicalScope as Obj;
  });
  const signed = (c: unknown, a: PhysicalAction, k: unknown, opts: Obj = {}): CheckResult =>
    checkSignedPhysicalAction(c as Obj, a, k as any, { now: NOW, ...opts });
  const refused: CheckResult = { ok: false, reasons: [SCOPE_NOT_VERIFIED] };

  it('allows an action inside the signed scope', () => {
    expect(signed(cred, { forceN: 10, speedMps: 1, nearHumans: false, zone: 'cell-1', timeHm: '07:30' }, keys)).toEqual({
      ok: true,
      reasons: [],
    });
  });

  it("gives the plain check's reasons for an action outside", () => {
    const act = { forceN: 60, speedMps: 1, nearHumans: true, zone: 'cell-9', timeHm: '23:00' };
    const got = signed(cred, act, keys);
    expect(got.ok).toBe(false);
    expect(got).toEqual(checkPhysicalAction(scope, act));
  });

  it('refuses a changed scope', () => {
    const bad = structuredClone(cred) as Obj;
    bad.credentialSubject.physicalScope.maxForceN = 5000;
    expect(signed(bad, { forceN: 60 }, keys)).toEqual(refused);
  });

  it('refuses a scope signed by someone else under the same DID', async () => {
    const forger = await party('maker.example.com');
    const forged = await buildPhysicalScopeCredential(forger.signer, {
      subjectDid: ROBOT,
      maxForceN: 5000,
      validFrom: T0,
      validSeconds: 3600,
    });
    expect(forged.issuer).toBe(cred.issuer);
    expect(signed(forged, { forceN: 60 }, keys)).toEqual(refused);
  });

  const noKeys: Array<[string, () => unknown]> = [
    ['none', () => null],
    ['undefined', () => undefined],
    ['empty', () => ({})],
    ['other did', () => ({ 'did:web:someone-else.example.com': maker.x })],
    [
      'resolver throws',
      () => () => {
        throw new Error('resolver down');
      },
    ],
    ['resolver knows nothing', () => () => null],
  ];
  for (const [name, k] of noKeys) {
    it(`refuses with no usable key: ${name}`, () => {
      expect(signed(cred, { forceN: 1 }, k())).toEqual(refused);
    });
  }

  it('refuses a bare key for a did:web maker', () => {
    expect(signed(cred, { forceN: 1 }, maker.x).ok).toBe(false);
  });

  it('verifies a did:key maker under its own bare key only', async () => {
    const own = await party();
    const c = await buildPhysicalScopeCredential(own.signer, { subjectDid: ROBOT, maxForceN: 50, validFrom: T0, validSeconds: 3600 });
    expect(signed(c, { forceN: 1 }, own.x).ok).toBe(true);
    const other = await party();
    expect(signed(c, { forceN: 1 }, other.x).ok).toBe(false);
  });

  for (const [name, now] of [
    ['early', '2025-12-31T23:55:00Z'],
    ['late', '2026-01-01T02:00:00Z'],
    ['not a time', 'yesterday'],
  ]) {
    it(`refuses outside the window: ${name}`, () => {
      expect(signed(cred, { forceN: 1 }, keys, { now })).toEqual(refused);
    });
  }

  it('refuses the wrong robot', () => {
    const full = { forceN: 1, speedMps: 0.1, zone: 'cell-1', timeHm: '07:30' };
    expect(signed(cred, full, keys, { subjectDid: ROBOT }).ok).toBe(true);
    expect(signed(cred, { forceN: 1 }, keys, { subjectDid: 'did:web:other.example.com' })).toEqual(refused);
  });

  const mangles: Array<[string, (c: Obj) => void]> = [
    ['no proof', (c) => delete c.proof],
    ['wrong purpose', (c) => (c.proof.proofPurpose = 'authentication')],
    ['wrong type', (c) => (c.type = ['VerifiableCredential'])],
    ['no scope', (c) => delete c.credentialSubject.physicalScope],
    ['an unknown scope member', (c) => (c.credentialSubject.physicalScope.maxForceKn = 1)],
  ];
  for (const [name, mangle] of mangles) {
    it(`refuses a broken credential: ${name}`, () => {
      const bad = structuredClone(cred) as Obj;
      mangle(bad);
      expect(signed(bad, { forceN: 1 }, keys).ok).toBe(false);
    });
  }

  for (const notCred of [null, [], 'text', 7, {}]) {
    it(`refuses ${JSON.stringify(notCred)}`, () => {
      expect(signed(notCred, { forceN: 1 }, keys)).toEqual(refused);
    });
  }

  const badActions: Array<[string, unknown]> = [
    ['NaN', { forceN: Number.NaN }],
    ['infinity', { speedMps: Number.POSITIVE_INFINITY }],
    ['negative', { forceN: -1 }],
    ['not a boolean', { nearHumans: 'yes' }],
    ['time not text', { timeHm: 730 }],
    ['an unknown field', { forceN: 1, torqueNm: 5 }],
    ['not an object', 'push'],
  ];
  for (const [name, act] of badActions) {
    it(`gives the plain check's answer for an unreadable action: ${name}`, () => {
      const got = signed(cred, act as PhysicalAction, keys);
      expect(got.ok).toBe(false);
      expect(got).toEqual(checkPhysicalAction(cred.credentialSubject.physicalScope, act as PhysicalAction));
    });
  }

  it('matches verify then check on random inputs', async () => {
    const other = await party('other.example.com');
    let seed = 20261224;
    const rnd = (): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed / 2147483648;
    };
    const pick = <T>(xs: T[]): T => xs[Math.floor(rnd() * xs.length)];
    for (let i = 0; i < 300; i++) {
      const c = structuredClone(cred) as Obj;
      const roll = rnd();
      if (roll < 0.15) c.credentialSubject.physicalScope.maxForceN = pick([5, 500]);
      else if (roll < 0.2) c.credentialSubject.id = 'did:web:other.example.com';
      const k = rnd() < 0.85 ? keys : { [maker.did]: other.x };
      const now = pick(['2025-12-31T23:35:00Z', NOW, '2026-01-01T00:25:00Z', '2026-01-01T01:35:00Z']);
      const act: PhysicalAction = {};
      const f = pick([undefined, 0, 10, 49.99, 50, 50.01, 80]);
      if (f !== undefined) act.forceN = f;
      const sp = pick([undefined, 0.3, 0.5, 1, 2, 2.5]);
      if (sp !== undefined) act.speedMps = sp;
      act.nearHumans = rnd() < 0.5;
      const z = pick([undefined, 'cell-1', 'cell-2', 'cell-3', '']);
      if (z !== undefined) act.zone = z;
      const t = pick([undefined, '05:59', '06:00', '12:00', '18:00', '18:01', '25:00']);
      if (t !== undefined) act.timeHm = t;
      const subjectDid = pick([undefined, ROBOT, 'did:web:other.example.com']);
      const got = checkSignedPhysicalAction(c, act, k, { subjectDid, now });
      const v = verifyPhysicalScopeCredential(c, k, { subjectDid, now });
      const want = !v.ok ? refused : checkPhysicalAction(v.scope!, act);
      expect(got).toEqual(want);
    }
  });
});

// ---------------------------------------------------------------------------
// checkRobotCredentialStatus: the list's signature is always checked
// ---------------------------------------------------------------------------

describe('checkRobotCredentialStatus', () => {
  const STATUS = PARITY.filter((c) => c.kind === 'status_check');
  const answer = (f: () => boolean): Obj => {
    try {
      return { result: f(), error: false };
    } catch {
      return { result: null, error: true };
    }
  };

  it('the vectors with keys hold revoked, clear and an error', () => {
    expect(new Set(STATUS.filter((c) => c.keys).map((c) => JSON.stringify(c.expect))).size).toBeGreaterThanOrEqual(3);
  });

  for (const c of STATUS.filter((x) => x.keys)) {
    it(`status vector under both names: ${c.name}`, () => {
      const keys = keyMap(c.keys);
      const prev = answer(() => checkCredentialStatus(c.credential, c.statusList, { keys, now: NOW }));
      const next = answer(() => checkRobotCredentialStatus(c.credential, c.statusList, { keys, now: NOW }));
      expect([prev, next]).toEqual([c.expect, c.expect]);
    });
  }

  it('never reads an edited list, and needs keys', () => {
    const c = STATUS.find((x) => x.keys === null)!;
    expect(checkCredentialStatus(c.credential, c.statusList)).toBe(true);
    for (const opts of [undefined, null, {}, { keys: null }, { keys: undefined }]) {
      expect(() => checkRobotCredentialStatus(c.credential, c.statusList, opts as any)).toThrow(
        new TypeError(KEYS_NEEDED)
      );
    }
    const keys = keyMap(STATUS.find((x) => x.keys)!.keys);
    expect(() => checkRobotCredentialStatus(c.credential, c.statusList, { keys, now: NOW })).toThrow();
  });

  const signedCase = (): Obj => STATUS.find((c) => c.keys && c.expect.result === true)!;

  for (const [name, keys] of [
    ['empty map', {}],
    ['wrong key', (did: string) => (did ? new Uint8Array(32) : null)],
    ['resolver throws', () => {
      throw new Error('down');
    }],
    ['resolver knows nothing', () => null],
  ] as Array<[string, any]>) {
    it(`a list that does not verify is an error: ${name}`, () => {
      const c = signedCase();
      expect(() => checkRobotCredentialStatus(c.credential, c.statusList, { keys, now: NOW })).toThrow();
    });
  }

  it("checks the list's proof dates at now", () => {
    const c = signedCase();
    const keys = keyMap(c.keys);
    expect(checkRobotCredentialStatus(c.credential, c.statusList, { keys, now: '2026-01-01T00:02:00Z' })).toBe(true);
    expect(() => checkRobotCredentialStatus(c.credential, c.statusList, { keys, now: '2025-12-31T00:00:00Z' })).toThrow();
  });

  it('no entry for the purpose is not revoked', () => {
    const c = STATUS.find((x) => x.name === 'no entry for the purpose is not revoked')!;
    expect(checkRobotCredentialStatus(c.credential, c.statusList, { keys: keyMap(c.keys), now: NOW })).toBe(false);
  });
});
