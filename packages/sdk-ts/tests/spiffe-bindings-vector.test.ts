/**
 * SPIFFE IDs and bindings against the shared vectors at
 * test-vectors/spiffe/bindings.json, which the Python SDK made.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterAll, beforeEach, describe, expect, test, vi } from 'vitest';

import { ed25519KeyFromDidKey } from '../src/did-resolve';
import { SpiffeBindings, SpiffeError, issueBinding, parseSpiffeId, verifyBinding } from '../src/spiffe';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, any>;

const vector: Obj = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'spiffe', 'bindings.json'), 'utf8'),
);
const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-bindings-'));
afterAll(() => fs.rmSync(folder, { recursive: true }));
beforeEach(() => void vi.spyOn(console, 'error').mockImplementation(() => {}));

/** Runs a case, or says why it is left out. */
function run(given: Obj, body: () => void): void {
  if (given.languages && !given.languages.includes('typescript')) test.skip(`${given.name} (${given.why})`, () => {});
  else test(given.name, body);
}

/** What `make` gives, or the code of its refusal. */
function orReason<T>(make: () => T): T | { reason: string } {
  try {
    return make();
  } catch (error) {
    if (error instanceof SpiffeError) return { reason: error.reason };
    throw error;
  }
}

/** A key as the SDK takes it. A text that holds none goes on as it is. */
function keyOf(multikey: string | null): crypto.KeyObject | undefined {
  if (multikey === null) return undefined;
  try {
    return ed25519KeyFromDidKey(`did:key:${multikey}`);
  } catch {
    return multikey as never;
  }
}

describe('SPIFFE IDs', () => {
  for (const given of vector.ids as Obj[]) {
    run(given, () => {
      const wanted =
        given.trustDomain === null
          ? { reason: 'spiffe_id_malformed' }
          : { trustDomain: given.trustDomain, path: given.path };
      expect(orReason(() => parseSpiffeId(given.id))).toEqual(wanted);
    });
  }
});

describe('a binding before it is signed', () => {
  const { privateKey } = newEd25519KeyPair();
  for (const given of vector.drafts as Obj[]) {
    run(given, () => {
      const { did, spiffeId, validSeconds, credentialId } = given;
      const make = () =>
        issueBinding({ did, verificationMethod: `${did}#key-1`, privateKey }, spiffeId, {
          now: new Date(given.now),
          validSeconds,
          credentialId,
        });
      if (given.draft === null && given.reason === null) {
        expect(make).toThrow(RangeError);
        return;
      }
      const made = orReason(make) as Obj;
      delete made.proof;
      expect(made).toEqual(given.draft ?? { reason: given.reason });
    });
  }
});

describe('a binding', () => {
  for (const given of vector.checks as Obj[]) {
    run(given, () => {
      const { reason, did, spiffeId, validUntil, valid } = verifyBinding(given.binding, {
        publicKey: keyOf(given.publicKey),
        trustDomains: given.trustDomains ?? undefined,
        now: new Date(given.now),
        clockSkewSeconds: given.clockSkewSeconds,
        maxLifetimeSeconds: given.maxLifetimeSeconds,
        checkWindow: given.checkWindow,
        mldsaPublicKey: given.mldsaPublicKey ?? undefined,
        requirePostQuantum: given.requirePostQuantum,
      });
      const got = { valid, reason, did, spiffeId, validUntil };
      const plain = Object.fromEntries(Object.entries(got).map(([name, value]) => [name, value ?? null]));
      expect(plain).toEqual(given.expect);
    });
  }
});

describe('a file of bindings', () => {
  for (const [number, given] of (vector.files as Obj[]).entries()) {
    run(given, () => {
      const file = path.join(folder, `${number}.json`);
      const options = { trustDomains: given.trustDomains ?? undefined };
      const { text, b64 } = given.file;
      const held = b64 === undefined ? Buffer.from(text, 'utf8') : Buffer.from(b64, 'base64');

      // A server does not start with a file that it cannot use as a whole.
      fs.writeFileSync(file, held);
      const start = () => new SpiffeBindings(file, options);
      if (!given.usable) expect(start).toThrow();
      else if (given.wrong.length > 0) expect(orReason(start)).toEqual({ reason: given.wrong[0].reason });
      else expect(start()).toBeInstanceOf(SpiffeBindings);

      // While it runs, the bindings that are fine go on counting.
      fs.writeFileSync(file, '[]');
      const running = start();
      fs.writeFileSync(file, held);
      const said = vi.mocked(console.error);
      said.mockClear();
      for (const [did, ids] of Object.entries(given.bound)) expect(running.spiffeIds(did)).toEqual(ids);
      expect(running.spiffeIds('did:web:nobody.example')).toEqual([]);
      if (given.usable) {
        const numbers = said.mock.calls.map(([line]) => /: (\w+) \(number (\d+) in /.exec(line)?.slice(1));
        expect(numbers).toEqual(given.wrong.map((one: Obj) => [one.reason, String(one.number)]));
      }
    });
  }
});
