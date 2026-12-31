/**
 * The shared ML-DSA key check (src/mldsa-check.ts, the rule of
 * vouch/crypto/mldsa_check.py): a private key passes only when it is exactly
 * the one key generation makes for its public key, at the level the public
 * key's length names. K, the signing seed, is not checked; everything else is.
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, test } from 'vitest';

import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';
import { decode as decodeMultikey } from '../src/multikey';
import { mldsaKeysMatch } from '../src/mldsa-check';

const REPO = path.resolve(__dirname, '..', '..', '..');
const fresh = generateMLDSAKeyPair();

const REGIONS: Record<string, [number, number]> = {
  rho: [0, 32],
  tr: [64, 128],
  s1: [128, 512],
  s2: [512, 896],
  t0: [896, 2560],
};

function flipped(bytes: Uint8Array, at: number, bit: number): Uint8Array {
  const out = new Uint8Array(bytes);
  out[at] ^= 1 << bit;
  return out;
}

/** Byte positions to change in [from, to): every byte of short regions, a spread of long ones. */
function positions(from: number, to: number): number[] {
  const step = to - from <= 64 ? 1 : Math.ceil((to - from) / 48);
  const out: number[] = [];
  for (let at = from; at < to; at += step) out.push(at);
  if (out[out.length - 1] !== to - 1) out.push(to - 1);
  return out;
}

describe('the shared ML-DSA key check', () => {
  test('accepts keys made by key generation', () => {
    for (let i = 0; i < 5; i++) {
      const { publicKey, secretKey } = generateMLDSAKeyPair();
      expect(mldsaKeysMatch(publicKey, secretKey)).toBe(true);
    }
    expect(mldsaKeysMatch(fresh.publicKey, fresh.secretKey)).toBe(true);
  });

  test('accepts the key of the shared hybrid vector and of the Python fixture', () => {
    const vector = JSON.parse(
      fs.readFileSync(path.join(REPO, 'test-vectors', 'hybrid-eddsa-mldsa44', 'vector.json'), 'utf8')
    ) as { mldsa: { public_key_b64: string; secret_key_b64: string } };
    expect(
      mldsaKeysMatch(
        new Uint8Array(Buffer.from(vector.mldsa.public_key_b64, 'base64')),
        new Uint8Array(Buffer.from(vector.mldsa.secret_key_b64, 'base64'))
      )
    ).toBe(true);
    const row = JSON.parse(
      fs.readFileSync(path.join(__dirname, 'fixtures', 'keystore', 'python-unlocked.json'), 'utf8')
    ).keys[0];
    expect(
      mldsaKeysMatch(decodeMultikey(row.public_key).rawKey, new Uint8Array(Buffer.from(row.private_key, 'base64')))
    ).toBe(true);
  });

  for (const [name, [from, to]] of Object.entries(REGIONS)) {
    test(`refuses one flipped bit in ${name}, every time`, () => {
      for (const at of positions(from, to)) {
        const bit = at % 8;
        expect([name, at, bit, mldsaKeysMatch(fresh.publicKey, flipped(fresh.secretKey, at, bit))]).toEqual([
          name,
          at,
          bit,
          false,
        ]);
      }
    });
  }

  test('refuses one flipped bit in the public key, every time', () => {
    for (const at of positions(0, 1312)) {
      expect([at, mldsaKeysMatch(flipped(fresh.publicKey, at, at % 8), fresh.secretKey)]).toEqual([at, false]);
    }
  });

  test('does not check K, which any value of works', () => {
    for (let at = 32; at < 64; at++) {
      expect(mldsaKeysMatch(fresh.publicKey, flipped(fresh.secretKey, at, at % 8))).toBe(true);
    }
  });

  test('refuses an s1 or s2 field out of range', () => {
    for (const [at, value] of [[128, 5], [128, 7], [512, 5], [512, 6], [895, 0xe0]] as const) {
      const changed = new Uint8Array(fresh.secretKey);
      // The first 3-bit field of the byte (or the top bits, for the last byte).
      changed[at] = at === 895 ? (changed[at] & 0x1f) | value : (changed[at] & ~7) | value;
      expect([at, value, mldsaKeysMatch(fresh.publicKey, changed)]).toEqual([at, value, false]);
    }
  });

  test('accepts an ML-DSA-65 pair, and refuses pairs of two levels', () => {
    const sixtyFive = generateMLDSAKeyPair(65);
    expect(sixtyFive.publicKey.length).toBe(1952);
    expect(sixtyFive.secretKey.length).toBe(4032);
    expect(mldsaKeysMatch(sixtyFive.publicKey, sixtyFive.secretKey)).toBe(true);
    expect(mldsaKeysMatch(sixtyFive.publicKey, fresh.secretKey)).toBe(false);
    expect(mldsaKeysMatch(fresh.publicKey, sixtyFive.secretKey)).toBe(false);
    expect(mldsaKeysMatch(sixtyFive.publicKey, flipped(sixtyFive.secretKey, 0, 0))).toBe(false);
  });

  test('refuses wrong lengths and types, never throwing', () => {
    expect(mldsaKeysMatch(fresh.publicKey.subarray(1), fresh.secretKey)).toBe(false);
    expect(mldsaKeysMatch(fresh.publicKey, fresh.secretKey.subarray(1))).toBe(false);
    expect(mldsaKeysMatch('x', fresh.secretKey)).toBe(false);
    expect(mldsaKeysMatch(fresh.publicKey, null)).toBe(false);
    expect(mldsaKeysMatch(fresh.secretKey, fresh.publicKey)).toBe(false);
  });
});

const python = process.env.VOUCH_PYTHON ?? 'python3';
const pythonEnv = { ...process.env, PYTHONPATH: REPO };
const pythonReady =
  spawnSync(python, ['-c', 'import vouch.crypto.mldsa_check'], { env: pythonEnv, stdio: 'ignore' }).status === 0;

describe.skipIf(!pythonReady)('the same answer as vouch/crypto/mldsa_check.py', () => {
  test('for genuine keys and for changes in every region', () => {
    const cases: { pk: string; sk: string; ts: boolean }[] = [];
    const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');
    const add = (pk: Uint8Array, sk: Uint8Array) => cases.push({ pk: b64(pk), sk: b64(sk), ts: mldsaKeysMatch(pk, sk) });
    add(fresh.publicKey, fresh.secretKey);
    for (const at of [0, 31, 33, 63, 64, 127, 128, 333, 511, 512, 700, 895, 896, 1500, 2559]) {
      add(fresh.publicKey, flipped(fresh.secretKey, at, (at * 3) % 8));
    }
    for (const at of [0, 31, 32, 700, 1311]) add(flipped(fresh.publicKey, at, at % 8), fresh.secretKey);
    const outOfRange = new Uint8Array(fresh.secretKey);
    outOfRange[600] = (outOfRange[600] & ~7) | 7;
    add(fresh.publicKey, outOfRange);
    const run = spawnSync(
      python,
      [
        '-c',
        'import base64, json, sys\n' +
          'from vouch.crypto.mldsa_check import mldsa_keys_match\n' +
          'cases = json.load(sys.stdin)\n' +
          'print(json.dumps([mldsa_keys_match(base64.b64decode(c["pk"]), base64.b64decode(c["sk"])) for c in cases]))',
      ],
      { env: pythonEnv, input: JSON.stringify(cases), encoding: 'utf8' }
    );
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toEqual(cases.map((c) => c.ts));
    // Both kinds of answer are in the set.
    expect(cases.filter((c) => c.ts).length).toBeGreaterThanOrEqual(3);
  }, 60_000);
});
