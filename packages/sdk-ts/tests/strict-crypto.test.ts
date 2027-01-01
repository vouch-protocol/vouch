/**
 * Strict decoding of keys, signatures and proof values:
 *
 * - Ed25519 keys and signature R values that are not canonical or have small
 *   order are refused (the Rust core's verify_strict). The small-order
 *   encodings are computed here from the curve, not copied from a list.
 * - Multikey decodes public-key codecs only, at their exact lengths, and base58
 *   input over 8192 characters is refused before decoding.
 * - Ed25519 proofValues decode to exactly 64 bytes; ML-DSA-44 proofValues are
 *   strict unpadded base64url (or the legacy base58btc) of exactly 2420 bytes,
 *   and the ML-DSA proof's type and cryptosuite are checked exactly.
 */
import * as crypto from 'crypto';

import { Point, utils as edUtils, hashes as edHashes } from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { describe, expect, it } from 'vitest';

import { buildProof, hashData, verifyProof } from '../src/data-integrity';
import {
  buildDualProof,
  decodeBase64UrlStrict,
  generateMLDSAKeyPair,
  verifyDualProof,
} from '../src/data-integrity-hybrid';
import { verifyProofPortable } from '../src/data-integrity-portable';
import { isStrictEd25519Signature, isWeakEd25519Point } from '../src/ed25519-strict';
import {
  b58decode,
  b58encode,
  decode,
  ED25519_PRIV_PREFIX,
  ED25519_PUB_PREFIX,
  encodeEd25519Public,
  MAX_BASE58_LEN,
  MLDSA44_PRIV_PREFIX,
  MLDSA44_PUB_PREFIX,
  REASON_PQ_KEY_NOT_BASE64URL,
} from '../src/multikey';
import { newEd25519KeyPair } from '../src/ed25519-key';

(edHashes as { sha512?: (m: Uint8Array) => Uint8Array }).sha512 ??= sha512;

const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;

function le(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}
function leToBig(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
  return n;
}

/** The eight torsion points, found as [L]Q for curve points Q with a torsion part. */
function torsionEncodings(): Uint8Array[] {
  const seen = new Map<string, Uint8Array>();
  for (let tries = 0; seen.size < 8 && tries < 5000; tries++) {
    let q: Point;
    try {
      q = Point.fromBytes(crypto.randomBytes(32), false);
    } catch {
      continue;
    }
    const t = q.multiplyUnsafe(L - 1n).add(q); // [L]Q, the torsion component of Q
    const enc = t.toBytes();
    seen.set(Buffer.from(enc).toString('hex'), enc);
  }
  return [...seen.values()];
}

/** Every encoding of a small-order point: canonical, sign bit flipped, and y + p. */
function smallOrderVariants(): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (const enc of torsionEncodings()) {
    out.push(enc);
    const flipped = new Uint8Array(enc);
    flipped[31] ^= 0x80;
    out.push(flipped);
    const y = leToBig(enc) & ((1n << 255n) - 1n);
    if (y + P < 1n << 255n) {
      const nc = le(y + P);
      nc[31] |= enc[31] & 0x80;
      out.push(nc);
    }
  }
  return out;
}

function realKey(): { priv: crypto.KeyObject; pub: crypto.KeyObject; raw: Uint8Array; seed: Uint8Array } {
  const { privateKey, publicKey } = newEd25519KeyPair();
  // The raw key and seed are the last 32 bytes of the DER forms. A JWK export
  // of an Ed25519 key now and then never returns (Node 18 and 20 with OpenSSL
  // 3.0 here, about once in tens of thousands), and this file makes hundreds.
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  return {
    priv: privateKey,
    pub: publicKey,
    raw: new Uint8Array(spki.subarray(spki.length - 32)),
    seed: new Uint8Array(pkcs8.subarray(pkcs8.length - 32)),
  };
}

function rawKeyObject(raw: Uint8Array): crypto.KeyObject {
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') } as crypto.JsonWebKey,
    format: 'jwk',
  });
}

const DOC = {
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  type: ['VerifiableCredential'],
  issuer: 'did:example:issuer',
  credentialSubject: { id: 'did:example:subject' },
};

function signed(priv: crypto.KeyObject): Record<string, unknown> {
  const proof = buildProof(DOC, { privateKey: priv, verificationMethod: 'did:example:issuer#key-1' });
  return { ...DOC, proof };
}

describe('Ed25519 small-order and non-canonical points', () => {
  const variants = smallOrderVariants();

  it('finds all eight torsion points', () => {
    expect(torsionEncodings().length).toBe(8);
    expect(variants.length).toBeGreaterThan(16);
  });

  it('refuses every small-order encoding', () => {
    for (const v of variants) expect(isWeakEd25519Point(v)).toBe(true);
  });

  it('refuses a y coordinate that is not reduced, for a full-order point too', () => {
    // A full-order point with y < 19 (so y + p still fits in 255 bits).
    for (let y = 0n; y < 19n; y++) {
      const enc = le(y);
      let ok = true;
      try {
        const pt = Point.fromBytes(enc, false);
        ok = !pt.isSmallOrder();
      } catch {
        ok = false;
      }
      if (!ok) continue;
      expect(isWeakEd25519Point(enc)).toBe(false);
      expect(isWeakEd25519Point(le(y + P))).toBe(true);
    }
  });

  it('accepts real keys and agrees with a reference decoder on random bytes', () => {
    for (let i = 0; i < 100; i++) expect(isWeakEd25519Point(realKey().raw)).toBe(false);
    for (let i = 0; i < 1500; i++) {
      const b = new Uint8Array(crypto.randomBytes(32));
      let ref: boolean;
      try {
        ref = Point.fromBytes(b, false).isSmallOrder();
      } catch {
        ref = true;
      }
      expect(isWeakEd25519Point(b)).toBe(ref);
    }
  });

  it('multikey decode refuses a small-order or non-canonical Ed25519 key', () => {
    for (const v of variants) {
      const mk = 'z' + b58encode(new Uint8Array([...ED25519_PUB_PREFIX, ...v]));
      expect(() => decode(mk)).toThrow();
    }
  });

  it('a weak key never verifies, even when the equation holds for it', () => {
    // Identity key with identity R and S = 0 satisfies [S]B = R + [k]A for any
    // message: Node's own verify accepts it.
    const identity = le(1n);
    const sig = new Uint8Array(64);
    sig.set(identity, 0);
    const cred = signed(realKey().priv);
    const forged = { ...cred, proof: { ...(cred.proof as object), proofValue: 'z' + b58encode(sig) } };
    const key = rawKeyObject(identity);
    const proof = forged.proof as Record<string, unknown>;
    const unsigned = { ...proof };
    delete unsigned.proofValue;
    expect(crypto.verify(null, hashData(forged, unsigned), key, Buffer.from(sig))).toBe(true);
    expect(verifyProof(forged, key)).toBe(false);
    expect(verifyProofPortable(forged, identity)).toBe(false);
  });

  it('an honest key signing with a small-order R is refused', () => {
    // The key holder can make R = identity (r = 0, S = k*a). OpenSSL accepts
    // that; the strict check does not.
    const k = realKey();
    const cred = signed(k.priv);
    const proof = cred.proof as Record<string, unknown>;
    const unsigned = { ...proof };
    delete unsigned.proofValue;
    const msg = hashData(cred, unsigned);
    const { scalar } = edUtils.getExtendedPublicKey(k.seed);
    const R = le(1n);
    const h = sha512(new Uint8Array([...R, ...k.raw, ...msg]));
    const kk = leToBig(h) % L;
    const S = (kk * scalar) % L;
    const sig = new Uint8Array([...R, ...le(S)]);
    expect(crypto.verify(null, msg, k.pub, Buffer.from(sig))).toBe(true);
    const forged = { ...cred, proof: { ...proof, proofValue: 'z' + b58encode(sig) } };
    expect(verifyProof(forged, k.pub)).toBe(false);
    expect(verifyProofPortable(forged, k.raw)).toBe(false);
  });

  it('refuses S >= L', () => {
    const k = realKey();
    const cred = signed(k.priv);
    const proof = cred.proof as Record<string, unknown>;
    const sig = b58decode((proof.proofValue as string).slice(1));
    const s = leToBig(sig.subarray(32)) + L;
    const bad = new Uint8Array([...sig.subarray(0, 32), ...le(s)]);
    expect(isStrictEd25519Signature(bad)).toBe(false);
    expect(verifyProof({ ...cred, proof: { ...proof, proofValue: 'z' + b58encode(bad) } }, k.pub)).toBe(false);
  });

  it('still verifies an honest signature', () => {
    const k = realKey();
    const cred = signed(k.priv);
    expect(verifyProof(cred, k.pub)).toBe(true);
    expect(verifyProofPortable(cred, k.raw)).toBe(true);
  });
});

describe('multikey decoding', () => {
  it('reads public-key codecs only', () => {
    const k = realKey();
    expect(decode(encodeEd25519Public(k.raw)).algorithm).toBe('Ed25519');
    const priv = 'z' + b58encode(new Uint8Array([...ED25519_PRIV_PREFIX, ...k.raw]));
    expect(() => decode(priv)).toThrow(/is a private key, not a public key/);
    const mlPriv = 'z' + b58encode(new Uint8Array([...MLDSA44_PRIV_PREFIX, ...new Uint8Array(1312)]));
    expect(() => decode(mlPriv)).toThrow(/is a private key, not a public key/);
  });

  it('requires the exact key length', () => {
    const k = realKey();
    for (const n of [0, 1, 31, 33, 64]) {
      const raw = new Uint8Array(n);
      raw.set(k.raw.subarray(0, Math.min(n, 32)));
      const mk = 'z' + b58encode(new Uint8Array([...ED25519_PUB_PREFIX, ...raw]));
      expect(() => decode(mk)).toThrow();
    }
    for (const n of [1311, 1313]) {
      const body = new Uint8Array([...MLDSA44_PUB_PREFIX, ...new Uint8Array(n).fill(7)]);
      expect(() => decode('u' + Buffer.from(body).toString('base64url'))).toThrow(/1312 bytes/);
      // The same key in base58btc is refused for its spelling.
      expect(() => decode('z' + b58encode(body))).toThrow(REASON_PQ_KEY_NOT_BASE64URL);
    }
  });

  it('refuses base58 input over the limit before decoding', () => {
    const t = performance.now();
    expect(() => b58decode('2'.repeat(MAX_BASE58_LEN + 1))).toThrow(/longer than 8192 characters/);
    expect(() => decode('z' + '2'.repeat(500_000))).toThrow(/longer than 8192 characters/);
    expect(performance.now() - t).toBeLessThan(200);
    expect(() => b58decode('1'.repeat(MAX_BASE58_LEN))).not.toThrow();
  });
});

describe('proofValue decoding', () => {
  it('Ed25519 proofValue must decode to exactly 64 bytes', () => {
    const k = realKey();
    const cred = signed(k.priv);
    const proof = cred.proof as Record<string, unknown>;
    const sig = b58decode((proof.proofValue as string).slice(1));
    for (const bad of [
      new Uint8Array([0, ...sig]),
      sig.subarray(0, 63),
      new Uint8Array([...sig, 0]),
    ]) {
      expect(() => verifyProof({ ...cred, proof: { ...proof, proofValue: 'z' + b58encode(bad) } }, k.pub)).toThrow(
        /expected 64/
      );
    }
    expect(() => verifyProof({ ...cred, proof: { ...proof, proofValue: 'u' + Buffer.from(sig).toString('base64url') } }, k.pub)).toThrow();
  });

  it('a proof @context that differs from the document is refused', () => {
    const k = realKey();
    const cred = signed(k.priv);
    const proof = cred.proof as Record<string, unknown>;
    expect(() => verifyProof({ ...cred, proof: { ...proof, '@context': ['https://evil.example'] } }, k.pub)).toThrow(
      /@context/
    );
    expect(() =>
      verifyProofPortable({ ...cred, proof: { ...proof, '@context': ['https://evil.example'] } }, k.raw)
    ).toThrow(/@context/);
  });

  it('strict base64url refuses every lenient spelling', () => {
    const bytes = new Uint8Array(crypto.randomBytes(2420));
    const good = Buffer.from(bytes).toString('base64url');
    expect(Buffer.from(decodeBase64UrlStrict(good)).equals(Buffer.from(bytes))).toBe(true);
    const last = good[good.length - 1];
    const idx = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.indexOf(last);
    // 2420 bytes leave 2 unused bits in the last character.
    const nonCanonical = good.slice(0, -1) + 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'[idx | 1];
    for (const bad of [
      good + '==',
      good.slice(0, 100) + '\n' + good.slice(100),
      good.slice(0, 100) + ' ' + good.slice(100),
      good.slice(0, 100) + '!' + good.slice(100),
      Buffer.from(bytes).toString('base64').replace(/=+$/, ''),
      nonCanonical,
      good + 'AB',
    ]) {
      if (bad === good) continue;
      expect(() => decodeBase64UrlStrict(bad)).toThrow();
    }
  });
});

describe('ML-DSA-44 proof in a set', () => {
  const ed = realKey();
  const ml = generateMLDSAKeyPair();
  const proofs = buildDualProof(DOC, {
    ed25519PrivateKey: ed.priv,
    mldsaSecretKey: ml.secretKey,
    ed25519VerificationMethod: 'did:example:issuer#key-1',
  });
  const cred = { ...DOC, proof: proofs };
  const mlProof = proofs[1] as unknown as Record<string, unknown>;
  const withMl = (over: Record<string, unknown>) => ({ ...DOC, proof: [proofs[0], { ...mlProof, ...over }] });

  it('verifies the honest set', () => {
    expect(verifyDualProof(cred, ed.pub, ml.publicKey)).toBe(true);
  });

  it('checks the ML-DSA proof type exactly', () => {
    expect(() => verifyDualProof(withMl({ type: 'BogusProof' }), ed.pub, ml.publicKey)).toThrow(/proof type/);
  });

  it('refuses padded, wrapped and non-canonical ML-DSA proofValues', () => {
    const pv = mlProof.proofValue as string;
    for (const bad of [pv + '==', pv.slice(0, 50) + '\n' + pv.slice(50), pv.slice(0, -4), pv + 'AAAA']) {
      expect(() => verifyDualProof(withMl({ proofValue: bad }), ed.pub, ml.publicKey)).toThrow();
    }
  });

  it('refuses a base58btc ML-DSA proofValue outside the composite profile', () => {
    const raw = decodeBase64UrlStrict((mlProof.proofValue as string).slice(1));
    expect(() => verifyDualProof(withMl({ proofValue: 'z' + b58encode(raw) }), ed.pub, ml.publicKey)).toThrow(
      /base64url/
    );
  });

  it('refuses a set with a member that is not an object', () => {
    // Not a proof set (the reference's rule): refused before any signature.
    expect(verifyDualProof({ ...DOC, proof: [...proofs, 'junk'] }, ed.pub, ml.publicKey)).toBe(false);
  });

  it('an unknown cryptosuite member never stands in for the ML-DSA proof, and is refused beside it', () => {
    const unknown = { ...mlProof, cryptosuite: 'future-suite-2030' };
    expect(verifyDualProof({ ...DOC, proof: [proofs[0], unknown] }, ed.pub, ml.publicKey)).toBe(false);
    expect(verifyDualProof({ ...DOC, proof: [...proofs, unknown] }, ed.pub, ml.publicKey)).toBe(false);
  });

  it('refuses an ML-DSA key of the wrong length', () => {
    expect(() => verifyDualProof(cred, ed.pub, ml.publicKey.subarray(0, 1311))).toThrow(/1312/);
  });
});
