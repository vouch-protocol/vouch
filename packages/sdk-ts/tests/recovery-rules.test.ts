/**
 * The strict rules of identity recovery, one by one, as the Python reference
 * (vouch/recovery.py) applies them. The shared vector covers the common
 * cases; these cover the rest, adversarially.
 */

import * as crypto from 'crypto';

import { describe, expect, test } from 'vitest';

import { RECOVERY_SHARE_PREFIX } from '../src';
import { generateMLDSA44KeyPair } from '../src/data-integrity-hybrid';
import { canonicalize } from '../src/jcs';
import { encodeEd25519Public, encodeMLDSA44Public } from '../src/multikey';
import {
  combineShares,
  recoverIdentity,
  SHARE_PREFIX,
  splitIdentity,
  splitSecret,
  type RecoveryKey,
} from '../src/recovery';

const seed = crypto.randomBytes(32);
const seedText = seed.toString('base64');
const jwk = JSON.stringify(
  crypto
    .createPrivateKey({
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
      format: 'der',
      type: 'pkcs8',
    })
    .export({ format: 'jwk' })
);
const pq = generateMLDSA44KeyPair();
const pqKey: RecoveryKey = {
  id: '#key-2',
  alg: 'ML-DSA-44',
  publicKey: encodeMLDSA44Public(pq.publicKey),
  privateKey: pq.secretKey,
};

/** Shares over any body J with a valid check value, as a splitter would make them. */
function craft(body: string | Buffer, threshold = 2, count = 3, setId = Buffer.alloc(8, 0x11)): string[] {
  const bytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;
  const data = Buffer.concat([crypto.createHash('sha256').update(bytes).digest(), bytes]);
  return splitSecret(new Uint8Array(data), { threshold, shares: count }).map(
    (p) => SHARE_PREFIX + Buffer.concat([setId, Buffer.from([threshold]), Buffer.from(p)]).toString('base64')
  );
}

function backup(extra: Record<string, unknown> = {}, keys: unknown[] = []): string {
  return Buffer.from(canonicalize({ v: 2, seed: seedText, keys, ...extra })).toString('utf8');
}

function refusal(shares: string[], did?: string): string {
  try {
    recoverIdentity(shares, { did });
  } catch (e) {
    return (e as Error).message;
  }
  throw new Error('the shares were recovered');
}

const unreadable = (why: string) => `the recovered backup cannot be read: ${why}`;

describe('reading shares', () => {
  test('the prefix is exported', () => {
    expect(RECOVERY_SHARE_PREFIX).toBe('vouch-recovery-2:');
  });

  test('only spaces, tabs and line breaks around a share are trimmed', () => {
    const [a, b] = craft(backup());
    expect(recoverIdentity([` \t${a}\r\n`, `\n${b} `]).did).toMatch(/^did:key:z6Mk/);
    // Other white space is part of the share, which then does not start with
    // the prefix and is taken for a share of the earlier format.
    for (const odd of ['\u000b', '\u000c', ' ', ' ', '﻿']) {
      expect(refusal([odd + a, b])).toBe('these shares come from different backups; use shares from one backup');
      expect(refusal([a + odd, b])).toBe('a recovery share is damaged: it is not canonical base64');
    }
  });

  test('base64 must be standard, padded and canonical', () => {
    const [a, b] = craft(backup());
    const body = a.slice(SHARE_PREFIX.length);
    const urlSafe = Buffer.from(body, 'base64').toString('base64url');
    for (const bad of [urlSafe, body.replace(/=+$/, ''), body + '=', ` ${body}`.replace(' ', '\t').trim() + ' x']) {
      if (bad === body) continue;
      expect(refusal([SHARE_PREFIX + bad, b])).toBe('a recovery share is damaged: it is not canonical base64');
    }
  });

  test('earlier-format shares must be canonical base64 too', () => {
    const old = splitSecret(new Uint8Array(seed), { threshold: 2, shares: 3 }).map((p) =>
      Buffer.from(p).toString('base64')
    );
    const did = { did: 'did:web:old.example' };
    expect(Buffer.from(JSON.parse(recoverIdentity([old[0], old[2]], did).privateKeyJwk).d, 'base64url')).toEqual(seed);
    // They hold no DID, so the caller must give it.
    expect(refusal([old[0], old[2]])).toBe(
      'these shares come from an older backup that does not hold the DID; pass the DID to recover them'
    );
    expect(recoverIdentity([old[0], old[2]], did).did).toBe('did:web:old.example');
    // 33 bytes is 44 characters with no padding; a line break inside or a
    // URL-safe spelling is not canonical.
    const withBreak = old[0].slice(0, 20) + '\n' + old[0].slice(20);
    expect(refusal([withBreak, old[1]], 'did:web:old.example')).toBe('a recovery share is damaged: it is not canonical base64');
    expect(refusal([old[0] + '==', old[1]], 'did:web:old.example')).toBe('a recovery share is damaged: it is not canonical base64');
  });

  test('a share must hold its header and a body', () => {
    const short = SHARE_PREFIX + Buffer.alloc(10, 2).toString('base64');
    const [a] = craft(backup());
    expect(refusal([a, short])).toBe('a recovery share is damaged: it is too short');
  });

  test('a threshold below 2 or an index of 0 is refused', () => {
    const [a, b] = craft(backup());
    const header = (share: string, offset: number, value: number) => {
      const raw = Buffer.from(share.slice(SHARE_PREFIX.length), 'base64');
      raw[offset] = value;
      return SHARE_PREFIX + raw.toString('base64');
    };
    expect(refusal([header(a, 8, 0), header(b, 8, 0)])).toBe('a recovery share is damaged: its threshold is below 2');
    expect(refusal([a, header(b, 9, 0)])).toBe('a recovery share is damaged: index 0 is not a share');
    expect(() => combineShares([new Uint8Array([0, 1, 2]), new Uint8Array([1, 3, 4])])).toThrow(
      'malformed share: index 0 is not a share'
    );
  });

  test('shares of different backups, or with a changed threshold, are told apart', () => {
    const one = craft(backup());
    const other = craft(backup(), 2, 3, Buffer.alloc(8, 0x22));
    const message = 'these shares come from different backups, or one of them is damaged; use shares from one backup';
    expect(refusal([one[0], other[1]])).toBe(message);
    const three = craft(backup(), 3, 3);
    expect(refusal([one[0], three[1], three[2]])).toBe(message);
  });

  test('the caller DID must match the shares, and names an identity that has none', () => {
    const shares = splitIdentity({ privateKeyJwk: jwk, did: 'did:web:root.example' }, { threshold: 2, shares: 2 });
    expect(refusal(shares, 'did:web:other.example')).toBe('these shares are for did:web:root.example, not did:web:other.example');
    expect(recoverIdentity(shares, { did: '' }).did).toBe('did:web:root.example');
    const unnamed = splitIdentity(jwk, { threshold: 2, shares: 2 });
    expect(recoverIdentity(unnamed, { did: 'did:web:named.example' }).did).toBe('did:web:named.example');
  });

  test('a missing or non-text share is refused', () => {
    expect(refusal([])).toBe('no recovery shares were given');
    expect(refusal([123 as unknown as string])).toBe('each recovery share must be text');
  });
});

describe('reading the backup', () => {
  test('a backup with no DID is named by the did:key of its Ed25519 key', () => {
    const x = JSON.parse(recoverIdentity(craft(backup())).publicKeyJwk).x as string;
    const did = recoverIdentity(craft(backup())).did;
    const raw = Buffer.from(x, 'base64url');
    expect(did).toBe('did:key:' + encodeEd25519Public(new Uint8Array(raw)));
  });

  test('it must be exactly its own canonical JSON', () => {
    expect(refusal(craft(`{"keys":[],"seed":"${seedText}","v":2} `))).toBe(unreadable('it is not in canonical form'));
    expect(refusal(craft(`{"keys":[],"seed":"${seedText}","v":2e0}`))).toBe(unreadable('it is not in canonical form'));
    expect(refusal(craft(`{"keys":[],"seed":"${seedText}","v":2,"v":2}`))).toBe(unreadable('it is not in canonical form'));
    // The seed's first character written as a \u escape: the same text, not
    // the canonical spelling of it.
    const escaped = '\\u' + seedText.charCodeAt(0).toString(16).padStart(4, '0') + seedText.slice(1);
    expect(refusal(craft(`{"keys":[],"seed":"${escaped}","v":2}`))).toBe(unreadable('it is not in canonical form'));
    expect(refusal(craft('[]'))).toBe(unreadable('it has unexpected members'));
    expect(refusal(craft('"text"'))).toBe(unreadable('it has unexpected members'));
    expect(refusal(craft('{"keys"'))).toBe(unreadable('it is not valid JSON text'));
  });

  test('broken text gets fixed reasons, never the words of a parser', () => {
    const notJson = unreadable('it is not valid JSON text');
    // Depth first, whatever else is wrong, by the scan every reader shares.
    expect(refusal(craft('['.repeat(20000)))).toBe(unreadable('it is nested too deeply (more than 64 levels)'));
    expect(refusal(craft(Buffer.concat([Buffer.from('{"x":' + '['.repeat(70)), Buffer.from([0xff])])))).toBe(
      unreadable('it is nested too deeply (more than 64 levels)')
    );
    for (const body of [
      `{"keys":[],"seed":"${seedText}","v":NaN}`,
      `{"keys":[],"seed":"${seedText}","v":-Infinity}`,
      `{"keys":[],"seed":"${seedText}","v":${'9'.repeat(4301)}}`,
      `{"keys":[],"seed":"\\ud800","v":2}`,
      `{"keys":[],"seed":"${seedText}","v":2,"\\udfff":1}`,
      `{"keys":[],"seed":"${seedText}","v":1e400}`,
      '{"keys":[],"seed":"abc',
      `{"keys":[],"seed":"${seedText}","v":2}}`,
      '{"keys":[' + '['.repeat(60) + ']'.repeat(60) + '],"v":2,,}',
    ]) {
      expect([body.slice(0, 40), refusal(craft(body))]).toEqual([body.slice(0, 40), notJson]);
    }
    expect(refusal(craft(Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])))).toBe(notJson);
  });

  test('it must be valid UTF-8 with no lone surrogate anywhere', () => {
    const notUtf8 = Buffer.concat([Buffer.from(`{"did":"did:web:`), Buffer.from([0xc3, 0x28]), Buffer.from(`","keys":[],"seed":"${seedText}","v":2}`)]);
    expect(refusal(craft(notUtf8))).toBe(unreadable('it is not valid JSON text'));
    // An encoded surrogate (CESU-8) is not UTF-8 either.
    const cesu = Buffer.concat([Buffer.from(`{"did":"did:web:`), Buffer.from([0xed, 0xa0, 0x80]), Buffer.from(`","keys":[],"seed":"${seedText}","v":2}`)]);
    expect(refusal(craft(cesu))).toBe(unreadable('it is not valid JSON text'));
    const loneInRow = backup({}, [{ alg: 'X-1', id: '#key-3\\udc00', private_key: 'AAAA', public_key: 'z1' }]).replace('\\\\udc00', '\\udc00');
    expect(refusal(craft(loneInRow))).toBe(unreadable('it is not valid JSON text'));
    // A pair is fine.
    const pair = backup({ did: 'did:web:x\u{1f600}' });
    expect(recoverIdentity(craft(pair)).did).toBe('did:web:x\u{1f600}');
  });

  test('its members are exactly v (the integer 2), seed, keys and an optional DID', () => {
    expect(refusal(craft(backup({ v: 3 })))).toBe(unreadable('unknown backup version'));
    expect(refusal(craft(backup({ v: true })))).toBe(unreadable('unknown backup version'));
    expect(refusal(craft(backup({ v: [2] })))).toBe(unreadable('unknown backup version'));
    expect(refusal(craft(Buffer.from(canonicalize({ seed: seedText, keys: [] })).toString())))
      .toBe(unreadable('it has unexpected members'));
    expect(refusal(craft(backup({ did: 7 })))).toBe(unreadable('its DID is not a DID'));
    expect(refusal(craft(backup({ did: ['did:web:x'] })))).toBe(unreadable('its DID is not a DID'));
    expect(refusal(craft(backup({ seed: seed.subarray(0, 31).toString('base64') })))).toBe(unreadable('the seed is not 32 bytes'));
    expect(refusal(craft(backup({ seed: seed.toString('base64url') })))).toBe(unreadable('the seed is not canonical base64'));
    expect(refusal(craft(backup({ seed: 5 })))).toBe(unreadable('the seed is not canonical base64'));
    expect(refusal(craft(backup({ keys: {} })))).toBe(unreadable('its key list is not a list'));
  });

  test('each key row is exactly id, alg, public_key and private_key, as text', () => {
    const row = { alg: 'X-1', id: '#key-3', private_key: 'AAAA', public_key: 'z1' };
    expect(recoverIdentity(craft(backup({}, [row]))).additionalKeys).toEqual([
      { id: '#key-3', alg: 'X-1', publicKey: 'z1', privateKey: new Uint8Array(3) },
    ]);
    const malformed = unreadable('a key entry is malformed');
    for (const bad of [
      { ...row, note: 'x' },
      { alg: 'X-1', id: '#key-3', private_key: 'AAAA' },
      { ...row, id: 3 },
      { ...row, private_key: 'AAA' },
      { ...row, private_key: 'AB==' },
      { ...row, private_key: '' },
      { ...row, id: '' },
      { ...row, id: '#key-2' },
      { ...row, alg: 'ML-DSA-44' },
      'row',
      [row],
    ]) {
      expect(refusal(craft(backup({}, [bad])))).toBe(malformed);
    }
    expect(refusal(craft(backup({}, [row, { ...row, id: '#key-4' }])))).toBe(
      unreadable('it repeats a key: one key per slot and per algorithm')
    );
    expect(refusal(craft(backup({}, [row, { ...row, alg: 'X-2' }])))).toBe(
      unreadable('it repeats a key: one key per slot and per algorithm')
    );
  });

  test('an ML-DSA-44 row must hold a matching key', () => {
    const row = (privateKey: Uint8Array, publicKey = pqKey.publicKey) => ({
      alg: 'ML-DSA-44',
      id: '#key-2',
      private_key: Buffer.from(privateKey).toString('base64'),
      public_key: publicKey,
    });
    expect(recoverIdentity(craft(backup({}, [row(pq.secretKey)]))).additionalKeys[0].publicKey).toBe(pqKey.publicKey);
    const mismatch = unreadable('saved ML-DSA-44 public key does not match its private key');
    for (const at of [0, 31, 64, 127]) {
      // rho (bytes 0-31) and tr (bytes 64-127).
      const changed = new Uint8Array(pq.secretKey);
      changed[at] ^= 0x01;
      expect([at, refusal(craft(backup({}, [row(changed)])))]).toEqual([at, mismatch]);
    }
    const other = generateMLDSA44KeyPair();
    expect(refusal(craft(backup({}, [row(pq.secretKey, encodeMLDSA44Public(other.publicKey))])))).toBe(mismatch);
    expect(refusal(craft(backup({}, [row(pq.secretKey.subarray(0, 2559))])))).toBe(
      unreadable('saved ML-DSA-44 private key is the wrong size')
    );
    expect(refusal(craft(backup({}, [row(pq.secretKey, 'abc')])))).toBe(
      unreadable('saved ML-DSA-44 public key is not a Multikey')
    );
  });
});

describe('making a backup', () => {
  test('a round trip keeps the DID and every key', () => {
    const shares = splitIdentity({ privateKeyJwk: jwk, did: 'did:web:root.example', additionalKeys: [pqKey] }, { threshold: 3, shares: 5 });
    const back = recoverIdentity([shares[4], shares[0], shares[2]]);
    expect(back.did).toBe('did:web:root.example');
    expect(Buffer.from(back.additionalKeys[0].privateKey)).toEqual(Buffer.from(pq.secretKey));
    expect(JSON.parse(back.privateKeyJwk).d).toBe(seed.toString('base64url'));
  });

  test('the same row checks apply before splitting', () => {
    const split = (keys: RecoveryKey[]) => () => splitIdentity({ privateKeyJwk: jwk, additionalKeys: keys }, { threshold: 2, shares: 2 });
    expect(split([pqKey, { ...pqKey }])).toThrow('it repeats a key: one key per slot and per algorithm');
    expect(split([{ id: '#key-3', alg: 'X', publicKey: 'z', privateKey: new Uint8Array(1) }, { id: '#key-3', alg: 'Y', publicKey: 'z', privateKey: new Uint8Array(1) }]))
      .toThrow('it repeats a key');
    expect(split([{ ...pqKey, id: '#key-3' }])).toThrow('a key entry is malformed');
    expect(split([{ id: '#key-3', alg: 'X', publicKey: '', privateKey: new Uint8Array(1) }])).toThrow('a key entry is malformed');
    expect(split([{ id: '#key-3', alg: 'X', publicKey: 'z', privateKey: new Uint8Array(0) }])).toThrow('a key entry is malformed');
    const changed = new Uint8Array(pq.secretKey);
    changed[70] ^= 0x80;
    expect(split([{ ...pqKey, privateKey: changed }])).toThrow('saved ML-DSA-44 public key does not match its private key');
  });

  test('threshold and share count must be whole numbers in range', () => {
    for (const [threshold, shares] of [[2.5, 3], [2, 3.5], ['2', 3], [NaN, 3], [2, Infinity], [1, 3], [4, 3], [2, 256]] as const) {
      expect(() => splitIdentity(jwk, { threshold: threshold as number, shares: shares as number })).toThrow(
        /threshold and shares must be whole numbers|require 2 <= threshold <= shares <= 255/
      );
    }
    expect(() => splitSecret(new Uint8Array([1]), { threshold: 2.5, shares: 3 })).toThrow('threshold and shares must be whole numbers');
    expect(splitIdentity(jwk, { threshold: 255, shares: 255 })).toHaveLength(255);
  });

  test('an identity with a key type this release does not know is not backed up', () => {
    expect(() =>
      splitIdentity({ privateKeyJwk: jwk, otherKeys: [{ id: '#key-9', alg: 'Future' }] }, { threshold: 2, shares: 2 })
    ).toThrow('which a backup would leave out');
  });

  test('a key that is not an Ed25519 private JWK is refused', () => {
    expect(() => splitIdentity(JSON.stringify({ kty: 'OKP', crv: 'X25519', d: 'AA' }), { threshold: 2, shares: 2 })).toThrow(
      "expected an Ed25519 private JWK with a 'd' seed"
    );
    expect(() => splitIdentity(JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: 'AAAA' }), { threshold: 2, shares: 2 })).toThrow(
      'expected a 32-byte Ed25519 seed'
    );
  });
});
