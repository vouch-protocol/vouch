/**
 * What goes on a trace, against the shared vectors at
 * test-vectors/telemetry-span, which the Python SDK made.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { afterEach, describe, expect, test } from 'vitest';

import { Guard, Signer, verify, verifySessionVoucher } from '../src';
import {
  disableTelemetry,
  enableTelemetry,
  fixedReason,
  proofSuite,
  showableAction,
  showableText,
} from '../src/telemetry';

type Obj = Record<string, any>;

const vector: Obj = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'telemetry-span', 'vector.json'), 'utf8'),
);

afterEach(() => disableTelemetry());

/** Every span the SDK makes while `run` runs, as plain values. */
async function spansOf(partners: string[] | undefined, run: () => unknown): Promise<Obj[]> {
  const spans: Obj[] = [];
  const tracer = {
    startActiveSpan(name: string, fn: (span: any) => unknown): unknown {
      const span: Obj = { name, attributes: {}, events: [] };
      spans.push(span);
      return fn({
        setAttribute: (key: string, value: unknown) => void (span.attributes[key] = value),
        addEvent: (event: string, attributes = {}) => void span.events.push({ name: event, attributes: { ...attributes } }),
        setStatus: () => {},
        end: () => {},
      });
    },
  };
  enableTelemetry(tracer as never, { recordRefusedIssuers: partners });
  await run();
  return spans;
}

const policy = {
  version: 1,
  target: 'files',
  trust: { allowAnyIssuer: true },
  rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
};

/** Runs what a case tells of. Its outcome is the case's. */
const RUN: Record<string, (given: Obj) => Promise<void>> = {
  async guard({ decision, call, transport }) {
    const guard = new Guard(policy, { log: false });
    const { passport } = decision;
    const said = Object.fromEntries(Object.entries(decision).map(([name, value]) => [name, value ?? undefined]));
    // The check itself is not what is tested here.
    Object.assign(guard, { checkCore: async () => ({ ...said, passport: passport ?? undefined }) });
    await guard.check('{}', { ...call, resource: 'reports/q3', transport });
  },
  async sign({ did, intent, credential }) {
    const privateKey = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
    const signer = new Signer({ privateKey: JSON.stringify(privateKey), did });
    Object.assign(signer, { signCore: async () => credential });
    await signer.sign({ intent });
  },
  async verify({ credential, trustedRoots, now, valid }) {
    const options = { trustedRoots, now, replayStore: false, allowDidResolution: false };
    const said = await verify(credential, undefined, options as never);
    expect(said.isValid).toBe(valid);
  },
  async 'voucher.verify'({ voucher, validatorKey, now, valid }) {
    expect(verifySessionVoucher(voucher, validatorKey, { now }).ok).toBe(valid);
  },
};
RUN.delegate = RUN.sign;

/** Where this SDK puts a text on the span as it is, by case: exactly this attribute, with exactly this text. */
const AS_IT_IS: Record<string, Record<string, string>> = {
  'a credential id with a new line': { 'vouch.credential.id': 'urn:x:1\nALLOW' },
  'a credential id of 161 letters': { 'vouch.credential.id': 'u'.repeat(161) },
  'signed, with an id that cannot be shown': { 'vouch.credential.id': 'urn:x:1\nALLOW' },
  'an id that cannot be shown': { 'vouch.credential.id': 'urn:x:\n' },
  'a session id with a new line': { 'vouch.heartbeat.session_id': 's\nx' },
};

/** The fixed details that this SDK leaves off its spans. */
const LEFT_OFF = [
  'the policy has no target, the name callers sign for',
  "the tool has a `credential` argument of its own, and the guard reads the caller's credential there: remove the " +
    "tool's argument or give it another name",
  'no SPIFFE ID from the mTLS peer',
  'the mTLS peer SPIFFE ID is malformed',
  'the mTLS peer trust domain is not accepted',
  'no SPIFFE binding for this issuer',
  'the SPIFFE binding did not verify',
  'the mTLS peer SPIFFE ID does not match the binding',
];

describe('the span of an operation', () => {
  for (const given of vector.spans as Obj[]) {
    test(given.name, async () => {
      const [first, ...more] = await spansOf(given.recordRefusedIssuers, () => RUN[given.kind](given));
      expect(more).toEqual([]);
      const { attributes, ...rest } = given.span;
      expect(first).toEqual({ ...rest, attributes: { ...attributes, ...AS_IT_IS[given.name] } });
    });
  }
});

describe('the words that may be shown', () => {
  test('a reason', () => {
    for (const { reason, shown } of vector.reasons) expect(fixedReason(reason), String(reason)).toBe(shown);
  });

  test('a detail', async () => {
    const others: string[] = [];
    for (const { detail, shown } of vector.details) {
      const decision = { allowed: false, reason: 'credential did not verify', detail };
      const [span] = await spansOf(undefined, () => RUN.guard({ decision, call: { action: 'read' } }));
      if (span.attributes['vouch.refusal.detail'] !== (shown ?? undefined)) others.push(detail);
    }
    expect(others).toEqual(LEFT_OFF);
  });

  test('a text that the caller chose', () => {
    for (const { text, action, other } of vector.texts) {
      expect(showableAction(text) ?? null, String(text)).toBe(action);
      expect(showableText(text, '<session>') ?? null, String(text)).toBe(other);
    }
  });

  test('the suites of a credential', () => {
    for (const { name, credential, shown } of vector.suites) expect(proofSuite(credential) ?? null, name).toBe(shown);
  });

  test('the partners to name', () => {
    for (const { dids, taken } of vector.partners) {
      const enable = () => enableTelemetry({ startActiveSpan: () => {} } as never, { recordRefusedIssuers: dids ?? undefined });
      if (taken) expect(enable, JSON.stringify(dids)).not.toThrow();
      else expect(enable, JSON.stringify(dids)).toThrow(TypeError);
    }
  });
});
