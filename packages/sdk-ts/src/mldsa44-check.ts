/**
 * Check that an ML-DSA-44 private key belongs to a public key (FIPS 204).
 *
 * A line-for-line port of `vouch/mldsa_check.py`, which the Rust core and the
 * Go sidecar follow too, so all four readers give the same answer for every
 * key pair.
 *
 * A saved ML-DSA-44 key pair is two byte strings: a 1312-byte public key and a
 * 2560-byte private key. This answers one question about them, the same way
 * every time: is this exactly the private key that key generation makes for
 * this public key?
 *
 * It recomputes what key generation would have made from the private key's own
 * parts and compares byte for byte:
 *
 * 1. The private key starts with rho, K and tr, then holds s1, s2 and t0.
 * 2. Every s1 and s2 coefficient must be in range (a 3-bit field of at most 4).
 * 3. t = A·s1 + s2, with A expanded from rho (FIPS 204 Algorithms 30, 32, 41, 42).
 * 4. t splits into t1 and t0 (Power2Round, Algorithm 35).
 * 5. rho and t1 must give the public key exactly, tr must be SHAKE256 of that
 *    public key, and the computed t0 must be the saved t0.
 *
 * K is the private key's signing seed. Any K makes a working key, so it is not
 * checked. No signature is made, so the answer never changes between runs, and
 * no post-quantum package is needed.
 *
 * Every product below is at most (q - 1)^2, about 7e13, well inside the range
 * a double holds exactly, so plain numbers are used.
 */

import { shake128, shake256 } from '@noble/hashes/sha3';

const Q = 8380417;
const N = 256;
const K_ROWS = 4; // k
const L_COLS = 4; // l
const ETA = 2;
const D = 13;

export const MLDSA44_PUBLIC_KEY_BYTES = 32 + K_ROWS * 320;
export const MLDSA44_SECRET_KEY_BYTES = 32 + 32 + 64 + (L_COLS + K_ROWS) * 96 + K_ROWS * 416;

/** a mod Q, never negative (Python's % for a positive modulus). */
function mod(a: number): number {
  const r = a % Q;
  return r < 0 ? r + Q : r;
}

/** (a * b) mod Q for a, b in [0, Q), exact in doubles. */
function mulMod(a: number, b: number): number {
  return (a * b) % Q;
}

function powMod(base: number, exponent: number): number {
  let result = 1;
  let b = base % Q;
  let e = exponent;
  while (e > 0) {
    if (e & 1) result = mulMod(result, b);
    b = mulMod(b, b);
    e >>= 1;
  }
  return result;
}

function bitReverse8(m: number): number {
  let out = 0;
  let v = m;
  for (let i = 0; i < 8; i++) {
    out = (out << 1) | (v & 1);
    v >>= 1;
  }
  return out;
}

// zetas[m] = 1753^brv8(m) mod q, where 1753 is the 512th root of unity FIPS 204 uses.
const ZETAS: number[] = Array.from({ length: N }, (_, m) => powMod(1753, bitReverse8(m)));
const N_INVERSE = powMod(N, Q - 2);

function ntt(input: number[]): number[] {
  const w = [...input];
  let m = 0;
  let length = 128;
  while (length >= 1) {
    let start = 0;
    while (start < N) {
      m += 1;
      const z = ZETAS[m];
      for (let j = start; j < start + length; j++) {
        const t = mulMod(z, w[j + length]);
        w[j + length] = mod(w[j] - t);
        w[j] = mod(w[j] + t);
      }
      start += 2 * length;
    }
    length = Math.floor(length / 2);
  }
  return w;
}

function nttInverse(input: number[]): number[] {
  const w = [...input];
  let m = N;
  let length = 1;
  while (length < N) {
    let start = 0;
    while (start < N) {
      m -= 1;
      const z = mod(-ZETAS[m]);
      for (let j = start; j < start + length; j++) {
        const t = w[j];
        w[j] = mod(t + w[j + length]);
        w[j + length] = mulMod(z, mod(t - w[j + length]));
      }
      start += 2 * length;
    }
    length *= 2;
  }
  return w.map((x) => mulMod(N_INVERSE, x));
}

/** RejNTTPoly: 256 coefficients below q, read 3 bytes at a time from SHAKE128. */
function rejNttPoly(seed: Uint8Array): number[] {
  let size = 3 * 320;
  for (;;) {
    const stream = shake128(seed, { dkLen: size });
    const out: number[] = [];
    for (let i = 0; i < size - 2; i += 3) {
      const z = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7f) << 16);
      if (z < Q) {
        out.push(z);
        if (out.length === N) return out;
      }
    }
    size *= 2;
  }
}

/** `count` fields of `bits` bits each, read little-endian from `data`. */
function unpack(data: Uint8Array, bits: number, count: number): number[] {
  const out: number[] = [];
  let acc = 0;
  let accBits = 0;
  let at = 0;
  const mask = (1 << bits) - 1;
  for (let i = 0; i < count; i++) {
    while (accBits < bits) {
      acc |= (data[at++] ?? 0) << accBits;
      accBits += 8;
    }
    out.push(acc & mask);
    acc >>>= bits;
    accBits -= bits;
  }
  return out;
}

/** The inverse of `unpack`: fields of `bits` bits each, written little-endian. */
function pack(values: number[], bits: number): Uint8Array {
  const out = new Uint8Array((values.length * bits) / 8);
  let acc = 0;
  let accBits = 0;
  let at = 0;
  for (const v of values) {
    acc |= v << accBits;
    accBits += bits;
    while (accBits >= 8) {
      out[at++] = acc & 0xff;
      acc >>>= 8;
      accBits -= 8;
    }
  }
  return out;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/**
 * Whether `secretKey` is the ML-DSA-44 private key of `publicKey`.
 *
 * Both are the raw FIPS 204 encodings. Returns false for any length, range or
 * value that key generation could not have produced; never throws for bad
 * bytes.
 */
export function mldsa44KeysMatch(publicKey: unknown, secretKey: unknown): boolean {
  if (!(publicKey instanceof Uint8Array) || !(secretKey instanceof Uint8Array)) return false;
  if (publicKey.length !== MLDSA44_PUBLIC_KEY_BYTES || secretKey.length !== MLDSA44_SECRET_KEY_BYTES) {
    return false;
  }

  const rho = secretKey.subarray(0, 32);
  const tr = secretKey.subarray(64, 128);
  let offset = 128;
  const sPolys: number[][] = [];
  for (let p = 0; p < L_COLS + K_ROWS; p++) {
    const fields = unpack(secretKey.subarray(offset, offset + 96), 3, N);
    if (fields.some((f) => f > 2 * ETA)) return false;
    sPolys.push(fields.map((f) => mod(ETA - f)));
    offset += 96;
  }
  const s1 = sPolys.slice(0, L_COLS);
  const s2 = sPolys.slice(L_COLS);
  const savedT0 = secretKey.subarray(offset);

  const s1Hat = s1.map(ntt);
  const t1Parts: Uint8Array[] = [];
  const t0Parts: Uint8Array[] = [];
  for (let r = 0; r < K_ROWS; r++) {
    const acc = new Array<number>(N).fill(0);
    for (let s = 0; s < L_COLS; s++) {
      const aHat = rejNttPoly(concat([rho, Uint8Array.of(s, r)]));
      const bHat = s1Hat[s];
      for (let i = 0; i < N; i++) acc[i] = mod(acc[i] + mulMod(aHat[i], bHat[i]));
    }
    const t = nttInverse(acc);
    const t1: number[] = [];
    const t0Fields: number[] = [];
    for (let i = 0; i < N; i++) {
      const value = mod(t[i] + s2[r][i]);
      let low = value % (1 << D);
      if (low > 1 << (D - 1)) low -= 1 << D;
      t1.push((value - low) >> D);
      t0Fields.push((1 << (D - 1)) - low);
    }
    t1Parts.push(pack(t1, 10));
    t0Parts.push(pack(t0Fields, 13));
  }

  if (!sameBytes(concat([rho, ...t1Parts]), publicKey)) return false;
  if (!sameBytes(shake256(publicKey, { dkLen: 64 }), tr)) return false;
  return sameBytes(concat(t0Parts), savedT0);
}
