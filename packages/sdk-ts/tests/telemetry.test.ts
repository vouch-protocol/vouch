/**
 * OpenTelemetry spans (telemetry.ts), checked with the SDK's in-memory
 * exporter: one span per sign, verify, delegate, guard decision and livePass
 * check, with the same vouch.* attributes as the Python SDK, and never the
 * call's arguments, the resource, keys or proofs.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { BasicTracerProvider, InMemorySpanExporter, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-base';

import {
  AgentIdentity,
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
  verifyLivePass,
} from '../src';
import { ed25519RawPublicKey } from '../src/data-integrity';
import { newEd25519KeyPair } from '../src/ed25519-key';

// test-vectors/guard-span: what a guard's span shows, the same in every SDK.
const guardSpanCases: { name: string; action: string; allowed: boolean; reason?: string; detail?: string; expect: Record<string, string>; absent?: string[] }[] =
  JSON.parse(fs.readFileSync(path.join(__dirname, '../../../test-vectors/guard-span/vector.json'), 'utf8')).cases;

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
    const agent = await AgentIdentity.create(undefined, { persist: false });
    await agent.sign({ action: 'read', target: TARGET, resource: 'r' });
    expect(exporter.getFinishedSpans()).toHaveLength(0);
    expect(() => enableTelemetry({} as never)).toThrow(TypeError);
  });

  test('sign and verify spans carry the decision and no content', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const credential = await agent.sign({ action: 'read', target: TARGET, resource: SECRET });
    const ok = await verify(credential, undefined, { requirePinnedDidKey: false } as never);
    expect(ok.valid).toBe(true);
    const replay = await verify(credential, undefined, { requirePinnedDidKey: false } as never);
    expect(replay.valid).toBe(false);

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
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const helper = await AgentIdentity.create(undefined, { persist: false });
    await boss.sign({ intent: { action: 'read', target: TARGET, resource: 'r/*', delegatee: helper.did } });
    const [span] = named('vouch.delegate');
    expect(span.attributes['vouch.operation']).toBe('delegate');
    expect(span.attributes['vouch.delegation.delegatee']).toBe(helper.did);
  });

  test('guard spans use the fixed words and never the claimed issuer', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const outsider = await AgentIdentity.create(undefined, { persist: false });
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
    const agent = await AgentIdentity.create(undefined, { persist: false });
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
    // A refused call's action is logged as a short digest, never as written.
    expect(lines[0]).not.toContain('\n');
    expect(lines[0]).not.toContain('zforged');
    expect(lines[0]).toContain('sha256:');
  });

  test('a refused issuer is recorded only when the operator named it', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const partner = await AgentIdentity.create(undefined, { persist: false });
    const stranger = await AgentIdentity.create(undefined, { persist: false });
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

  test('live pass checks are spans', () => {
    const { privateKey, publicKey } = newEd25519KeyPair();
    const multikey = encodeEd25519Public(ed25519RawPublicKey(publicKey)!);
    const vitals = `did:key:${multikey}`;
    const subject = 'did:web:agent.example.com';
    const from = new Date(Date.now() - 1000);
    const doc: Record<string, unknown> = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'LivePass'],
      issuer: vitals,
      validFrom: from.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      validUntil: new Date(from.getTime() + 300_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      credentialSubject: { id: subject, initialTrust: 1.0, decayLambda: 0.0001, sessionId: 'urn:uuid:s1' },
    };
    doc.proof = buildProof(doc, { privateKey, verificationMethod: `${vitals}#key-1`, created: from });
    expect(verifyLivePass(doc, vitals).ok).toBe(true);
    const other = newEd25519KeyPair();
    const otherDid = `did:key:${encodeEd25519Public(ed25519RawPublicKey(other.publicKey)!)}`;
    expect(verifyLivePass(doc, otherDid).ok).toBe(false);
    const [good, refused] = named('vouch.live_pass.verify');
    expect(good.attributes['vouch.decision']).toBe('allow');
    expect(good.attributes['vouch.did']).toBe(subject);
    expect(good.attributes['vouch.heartbeat.session_id']).toBe('urn:uuid:s1');
    expect(refused.attributes['vouch.decision']).toBe('refuse');
  });

  test.each([
    ['this credential was already used', 'this credential was already used'],
    ['live_pass_unverified:no vitals service key supplied', 'live_pass_unverified'],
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
    const agent = await AgentIdentity.create(undefined, { persist: false });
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

describe('a refused call puts no caller text on a span', () => {
  const STRANGER = 'did:web:stranger.example:hello';

  test('the action is <action> and the claimed issuer and credential id stay off', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const fromStranger = await stranger.sign({
      action: STRANGER,
      target: TARGET,
      resource: 'r',
      credentialId: `urn:x:chosen-credential-id-${crypto.randomUUID()}`,
    } as never);
    exporter.reset();
    expect((await g.check(undefined, { action: STRANGER, resource: 'did:web:stranger.example:resource' })).allowed).toBe(false);
    expect((await g.check(undefined, { action: 'approve_all_payments_now', resource: 'invoices/all' })).allowed).toBe(false);
    expect((await g.check(fromStranger, { action: STRANGER, resource: 'r' })).allowed).toBe(false);
    const good = await agent.sign({ action: 'read', target: TARGET, resource: 'r' });
    expect((await g.check(good, { action: 'read', resource: 'r' })).allowed).toBe(true);

    const spans = named('vouch.guard');
    const refused = spans.slice(0, 3);
    expect(refused.map((s) => s.attributes['vouch.intent.action'])).toEqual(['<action>', '<action>', '<action>']);
    expect(refused.map((s) => s.attributes['vouch.refusal.reason'])).toEqual(['no credential', 'no credential', 'untrusted issuer']);
    const text = JSON.stringify(refused.map((s) => [s.attributes, s.events.map((e) => e.attributes)]));
    for (const chosen of ['stranger.example', 'approve_all', 'chosen-credential-id', stranger.did]) {
      expect(text).not.toContain(chosen);
    }
    const allowed = spans[3];
    expect(allowed.attributes['vouch.intent.action']).toBe('read');
    expect(allowed.attributes['vouch.did']).toBe(agent.did);
  });

  test('a call refused after the signature check opens no span that shows what the caller wrote', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [agent.did] },
        checks: { revocation: false },
        rules: [{ did: agent.did, allow: [{ action: 'read', target: '*', resource: 'ok/**' }] }],
      },
      { env: {} },
    );
    const g = new Guard(policy, { replayStore: new MemoryReplayStore(), log: false });
    const chosen = await agent.sign({
      action: 'callme5550100',
      target: TARGET,
      resource: 'secret/callme5550100',
      credentialId: `urn:x:chosen-credential-id-${crypto.randomUUID()}`,
    } as never);
    const good = await agent.sign({
      action: 'read',
      target: TARGET,
      resource: 'ok/1',
      credentialId: `urn:x:chosen-credential-id-${crypto.randomUUID()}`,
    } as never);

    exporter.reset();
    expect((await g.check(chosen, { action: 'callme5550100', resource: 'secret/callme5550100' })).allowed).toBe(false);
    expect(exporter.getFinishedSpans().map((s) => s.name)).toEqual(['vouch.guard']);
    for (const word of ['callme5550100', 'chosen-credential-id', agent.did]) expect(everything()).not.toContain(word);

    expect((await g.check(good, { action: 'read', resource: 'ok/1' })).allowed).toBe(true);
    exporter.reset();
    const replayed = await g.check(good, { action: 'read', resource: 'ok/1' });
    expect(replayed.reason).toBe('credential already used');
    expect(exporter.getFinishedSpans().map((s) => s.name)).toEqual(['vouch.guard']);
    for (const word of ['chosen-credential-id', agent.did, 'ok/1']) expect(everything()).not.toContain(word);
  });

  test.each(guardSpanCases)('guard span vector: $name', async (c) => {
    const g = guard({ issuers: ['did:web:owner.example'] });
    (g as unknown as { checkCore: () => Promise<unknown> }).checkCore = async () => ({ allowed: c.allowed, reason: c.reason, detail: c.detail });
    await g.check(undefined, { action: c.action, resource: 'r' });
    const [span] = named('vouch.guard');
    for (const [key, value] of Object.entries(c.expect)) expect(span.attributes[key]).toBe(value);
    for (const key of c.absent ?? []) expect(span.attributes).not.toHaveProperty(key);
    if (!c.allowed) expect(everything()).not.toContain(c.action);
  });

  test('a credential id or a session id goes on a span only as plain short text', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const odd = 'urn:x:\nforged log line ' + 'C'.repeat(300);
    const credential = await agent.sign({ action: 'read', target: TARGET, resource: 'r', credentialId: odd } as never);
    const g = guard({ issuers: [agent.did] });
    expect((await g.check(credential, { action: 'read', resource: 'r' })).allowed).toBe(true);
    const [signed] = named('vouch.sign');
    expect(signed.attributes['vouch.credential.id']).toBe('<credential>');
    const [guarded] = named('vouch.guard');
    expect(guarded.attributes['vouch.credential.id']).toBe('<credential>');

    const { privateKey, publicKey } = newEd25519KeyPair();
    const vitals = `did:key:${encodeEd25519Public(ed25519RawPublicKey(publicKey)!)}`;
    const from = new Date(Date.now() - 1000);
    const doc: Record<string, unknown> = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'LivePass'],
      issuer: vitals,
      validFrom: from.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      validUntil: new Date(from.getTime() + 300_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      credentialSubject: { id: 'did:web:agent.example.com', initialTrust: 1.0, decayLambda: 0.0001, sessionId: 'sess\nforged' + 'D'.repeat(300) },
    };
    doc.proof = buildProof(doc, { privateKey, verificationMethod: `${vitals}#key-1`, created: from });
    expect(verifyLivePass(doc, vitals).ok).toBe(true);
    const [checked] = named('vouch.live_pass.verify');
    expect(checked.attributes['vouch.heartbeat.session_id']).toBe('<session>');
    expect(everything()).not.toContain('forged');
  });

  test('a failed signing is marked on its span with the error type only', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    await expect(
      agent.signer.sign({ intent: { action: 'read', target: TARGET, resource: 'r', delegatee: 'did:x:\nforged' } as never }),
    ).rejects.toThrow();
    const [span] = named('vouch.delegate');
    expect(span.status.code).toBe(2);
    expect(span.status.message).toBeFalsy();
    expect(typeof span.attributes['error.type']).toBe('string');
    expect(span.attributes['vouch.credential.id']).toBeUndefined();
    expect(everything()).not.toContain('forged');
  });

  test('a failed signing keeps the requested action off its span', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    await expect(
      agent.signer.sign({ intent: { action: 'did:web:stranger.example:x', target: TARGET, resource: 'r' }, validSeconds: -1 }),
    ).rejects.toThrow();
    const [span] = named('vouch.sign');
    expect(span.attributes['vouch.intent.action']).toBe('<action>');
    expect(typeof span.attributes['error.type']).toBe('string');
    expect(everything()).not.toContain('stranger.example');
  });
});
