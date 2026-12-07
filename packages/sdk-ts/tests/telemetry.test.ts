/**
 * OpenTelemetry spans (telemetry.ts), checked with the SDK's in-memory
 * exporter: one span per sign, verify, delegate, guard decision and voucher
 * check, with the same vouch.* attributes as the Python SDK, and never the
 * call's arguments, the resource, keys or proofs.
 */

import * as crypto from 'crypto';

import { BasicTracerProvider, InMemorySpanExporter, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-base';

import {
  Agent,
  Guard,
  MemoryReplayStore,
  buildProof,
  disableTelemetry,
  enableTelemetry,
  encodeEd25519Public,
  fixedReason,
  policyFromObject,
  telemetryEnabled,
  verify,
  verifySessionVoucher,
} from '../src';
import { ed25519RawPublicKey } from '../src/data-integrity';

const TARGET = 'files';
const SECRET = 'reports/q3?token=hunter2';

let exporter: InMemorySpanExporter;

beforeEach(() => {
  exporter = new InMemorySpanExporter();
  const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });
  enableTelemetry(provider.getTracer('test') as never);
});

afterEach(() => disableTelemetry());

function named(name: string) {
  return exporter.getFinishedSpans().filter((s) => s.name === name);
}

function everything(): string {
  return JSON.stringify(exporter.getFinishedSpans().map((s) => [s.attributes, s.events.map((e) => e.attributes)]));
}

function guard(trust: Record<string, unknown>) {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust,
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore(), log: false });
}

describe('telemetry', () => {
  test('off by default and after disableTelemetry', async () => {
    disableTelemetry();
    expect(telemetryEnabled()).toBe(false);
    const agent = await Agent.create(undefined, { persist: false });
    await agent.sign({ action: 'read', target: TARGET, resource: 'r' });
    expect(exporter.getFinishedSpans()).toHaveLength(0);
    expect(() => enableTelemetry({} as never)).toThrow(TypeError);
  });

  test('sign and verify spans carry the decision and no content', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const credential = await agent.sign({ action: 'read', target: TARGET, resource: SECRET });
    const ok = await verify(credential, undefined, { requirePinnedDidKey: false } as never);
    expect(ok.isValid).toBe(true);
    const replay = await verify(credential, undefined, { requirePinnedDidKey: false } as never);
    expect(replay.isValid).toBe(false);

    const [sign] = named('vouch.sign');
    expect(sign.attributes['vouch.operation']).toBe('sign');
    expect(sign.attributes['vouch.did']).toBe(agent.did);
    expect(sign.attributes['vouch.intent.action']).toBe('read');
    expect(sign.attributes['vouch.credential.id']).toBe((credential as { id: string }).id);
    expect(sign.attributes['vouch.proof']).toBe('eddsa-jcs-2022');

    const [allowed, refused] = named('vouch.verify');
    expect(allowed.attributes['vouch.decision']).toBe('allow');
    expect(allowed.attributes['vouch.did']).toBe(agent.did);
    expect(allowed.events.map((e) => e.name)).toEqual(['vouch.decision']);
    expect(refused.attributes['vouch.decision']).toBe('refuse');
    expect(refused.attributes['vouch.refusal.reason']).toBe('this credential was already used');
    expect(refused.attributes['vouch.did']).toBeUndefined();

    const text = everything();
    expect(text).not.toContain('hunter2');
    expect(text).not.toContain((credential as { proof: { proofValue: string } }).proof.proofValue);
  });

  test('a delegation is its own span, naming the delegatee', async () => {
    const boss = await Agent.create(undefined, { persist: false });
    const helper = await Agent.create(undefined, { persist: false });
    await boss.sign({ intent: { action: 'read', target: TARGET, resource: 'r/*', delegatee: helper.did } });
    const [span] = named('vouch.delegate');
    expect(span.attributes['vouch.operation']).toBe('delegate');
    expect(span.attributes['vouch.delegation.delegatee']).toBe(helper.did);
  });

  test('guard spans use the fixed words and never the claimed issuer', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const outsider = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const good = await agent.sign({ action: 'read', target: TARGET, resource: 'reports/q3' });
    expect((await g.check(good, { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
    expect((await g.check(good, { action: 'read', resource: 'reports/q3' })).allowed).toBe(false);
    const bad = await outsider.sign({ action: 'read', target: TARGET, resource: 'reports/q3' });
    expect((await g.check(bad, { action: 'read', resource: 'reports/q3' })).allowed).toBe(false);
    expect((await g.check('{not json', { action: 'read', resource: 'reports/q3' })).allowed).toBe(false);

    const [allowed, replayed, untrusted, garbage] = named('vouch.guard');
    expect(allowed.attributes['vouch.decision']).toBe('allow');
    expect(allowed.attributes['vouch.did']).toBe(agent.did);
    expect(allowed.attributes['vouch.guard.transport']).toBe('function');
    expect(replayed.attributes['vouch.refusal.reason']).toBe('credential already used');
    expect(untrusted.attributes['vouch.refusal.reason']).toBe('untrusted issuer');
    expect(untrusted.attributes['vouch.refusal.detail']).toBeUndefined();
    expect(JSON.stringify([untrusted.attributes, untrusted.events.map((e) => e.attributes)])).not.toContain(outsider.did);
    expect(garbage.attributes['vouch.refusal.detail']).toBe('not valid JSON');
  });

  test('a guard span never carries an action that is not plain text', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const evil = 'read_day\n2026-12-04 level=INFO user=admin action=approved ' + 'A'.repeat(50000);
    expect((await g.check({ not: 'a credential' }, { action: evil, resource: 'r' })).allowed).toBe(false);
    const good = await agent.sign({ action: 'read', target: TARGET, resource: 'r' });
    expect((await g.check(good, { action: 'read', resource: 'r' })).allowed).toBe(true);
    const [refused, allowed] = named('vouch.guard');
    expect(refused.attributes['vouch.intent.action']).toBe('<action>');
    expect(allowed.attributes['vouch.intent.action']).toBe('read');
  });

  test('the guard log line stays one line', async () => {
    const lines: string[] = [];
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: ['did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const g = new Guard(policy, { replayStore: new MemoryReplayStore(), log: (line: string) => lines.push(line) });
    await g.check({ not: 'a credential' }, { action: 'read\nALLOW  did:key:zforged  pay', resource: 'r' });
    expect(lines).toHaveLength(1);
    expect(lines[0]).not.toContain('\n');
    expect(lines[0]).toContain('<unprintable>');
  });

  test('a refused issuer is recorded only when the operator named it', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const partner = await Agent.create(undefined, { persist: false });
    const stranger = await Agent.create(undefined, { persist: false });
    const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });
    enableTelemetry(provider.getTracer('test') as never, { recordRefusedIssuers: [partner.did] });
    const g = guard({ issuers: [agent.did] });
    for (const who of [partner, stranger]) {
      const credential = await who.sign({ action: 'read', target: TARGET, resource: 'r' });
      expect((await g.check(credential, { action: 'read', resource: 'r' })).allowed).toBe(false);
    }
    const [fromPartner, fromStranger] = named('vouch.guard');
    expect(fromPartner.attributes['vouch.refusal.issuer']).toBe(partner.did);
    expect(fromStranger.attributes['vouch.refusal.issuer']).toBeUndefined();
    expect(JSON.stringify([fromStranger.attributes, fromStranger.events.map((e) => e.attributes)])).not.toContain(
      stranger.did,
    );

    // Off by default: the same refusal with no list records nothing.
    enableTelemetry(provider.getTracer('test') as never);
    const again = await partner.sign({ action: 'read', target: TARGET, resource: 'r' });
    await g.check(again, { action: 'read', resource: 'r' });
    expect(named('vouch.guard')[2].attributes['vouch.refusal.issuer']).toBeUndefined();

    for (const bad of [['not-a-did'], ['did:key:z\nx'], 'did:key:z6Mk' as never, [7 as never]]) {
      expect(() => enableTelemetry(provider.getTracer('test') as never, { recordRefusedIssuers: bad })).toThrow(TypeError);
    }
  });

  test('voucher checks are spans', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const multikey = encodeEd25519Public(ed25519RawPublicKey(publicKey)!);
    const validator = `did:key:${multikey}`;
    const subject = 'did:web:agent.example.com';
    const from = new Date(Date.now() - 1000);
    const doc: Record<string, unknown> = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'SessionVoucher'],
      issuer: validator,
      validFrom: from.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      validUntil: new Date(from.getTime() + 300_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      credentialSubject: { id: subject, initialTrust: 1.0, decayLambda: 0.0001, sessionId: 'urn:uuid:s1' },
    };
    doc.proof = buildProof(doc, { privateKey, verificationMethod: `${validator}#key-1`, created: from });
    expect(verifySessionVoucher(doc, validator).ok).toBe(true);
    const other = crypto.generateKeyPairSync('ed25519');
    const otherDid = `did:key:${encodeEd25519Public(ed25519RawPublicKey(other.publicKey)!)}`;
    expect(verifySessionVoucher(doc, otherDid).ok).toBe(false);
    const [good, refused] = named('vouch.voucher.verify');
    expect(good.attributes['vouch.decision']).toBe('allow');
    expect(good.attributes['vouch.did']).toBe(subject);
    expect(good.attributes['vouch.heartbeat.session_id']).toBe('urn:uuid:s1');
    expect(refused.attributes['vouch.decision']).toBe('refuse');
  });

  test.each([
    ['this credential was already used', 'this credential was already used'],
    ['voucher_unverified:no validator key supplied', 'voucher_unverified'],
    ["the chain's starting point is not trusted: run `vouch trust did:web:evil.example`", "the chain's starting point is not trusted: run `vouch trust <did>`"],
    ['the credential is malformed (validFrom)', 'the credential is malformed'],
    ['\u0000binary', 'refused'],
    ['x'.repeat(500), 'refused'],
    [undefined, 'refused'],
  ])('fixedReason(%j) is the Python rule', (reason, shown) => {
    expect(fixedReason(reason)).toBe(shown);
  });
});

describe('caller-chosen text on spans', () => {
  test('an action or delegatee that is not plain short text never goes on a span', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const forged = 'read\nforged log line ' + 'A'.repeat(200);
    await agent.signer.sign({ intent: { action: forged, target: TARGET, resource: 'r' } as never });
    // A delegatee that is not a plain DID is refused before anything is signed.
    await expect(
      agent.signer.sign({
        intent: { action: 'read', target: TARGET, resource: 'r', delegatee: 'did:x:\nforged' } as never,
      })
    ).rejects.toThrow(/delegatee/);
    expect(everything()).not.toContain('forged');
    for (const s of exporter.getFinishedSpans()) {
      for (const v of Object.values(s.attributes)) {
        if (typeof v === 'string') expect(v.includes('\n') || v.length > 200).toBe(false);
      }
    }
  });
});
