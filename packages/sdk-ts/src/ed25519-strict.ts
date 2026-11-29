/**
 * Strict Ed25519 checks, matching the Rust core's `verify_strict`.
 *
 * Ed25519 has a few encodings that decode but mean nothing safe:
 *
 * - A point whose y coordinate is not reduced (y >= p). The same point then has
 *   two encodings, so one key can hide behind two different strings.
 * - A point of small order (the eight points in the curve's torsion subgroup).
 *   A public key like that can "verify" signatures nobody made, and a
 *   signature whose R is one of them is malleable.
 *
 * This module refuses both, for public keys when they are decoded and for the
 * R half of every signature, and checks S < L. The small-order test is
 * computed (multiply the point by the cofactor 8 and look for the identity),
 * not read from a list.
 *
 * Plain BigInt arithmetic with no dependency, so the CommonJS and ESM builds,
 * browsers and React Native all load it the same way.
 */

const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;

function mod(a: bigint): bigint {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function pow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}

// d = -121665 / 121666 mod p, and sqrt(-1) = 2^((p-1)/4) mod p.
const D = mod(-121665n * pow(121666n, P - 2n));
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

interface Ext {
  x: bigint;
  y: bigint;
  z: bigint;
}

/** Strict RFC 8032 decoding. Null when the encoding is not a canonical point. */
function decodePoint(bytes: Uint8Array): Ext | null {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? bytes[i] & 0x7f : bytes[i]);
  const sign = (bytes[31] & 0x80) !== 0;
  if (y >= P) return null; // not reduced: a second encoding of some point
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  // x = u v^3 (u v^7)^((p-5)/8), then fix up by sqrt(-1) if needed.
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  let x = mod(u * v3 * pow(u * v7, (P - 5n) / 8n));
  const vx2 = mod(v * x * x);
  if (vx2 === u) {
    // x is a root
  } else if (vx2 === mod(-u)) {
    x = mod(x * SQRT_M1);
  } else {
    return null; // not on the curve
  }
  if (x === 0n && sign) return null; // "-0": the second encoding of x = 0
  if ((x & 1n) === 1n !== sign) x = mod(-x);
  return { x, y, z: 1n };
}

/** Projective doubling on -x^2 + y^2 = 1 + d x^2 y^2 (dbl-2008-hwcd, a = -1). */
function double(p: Ext): Ext {
  const a = mod(p.x * p.x);
  const b = mod(p.y * p.y);
  const c = mod(2n * p.z * p.z);
  const dd = mod(-a);
  const e = mod((p.x + p.y) * (p.x + p.y) - a - b);
  const g = mod(dd + b);
  const f = mod(g - c);
  const h = mod(dd - b);
  return { x: mod(e * f), y: mod(g * h), z: mod(f * g) };
}

function isSmallOrder(p: Ext): boolean {
  const q = double(double(double(p)));
  return q.x === 0n && q.y === q.z;
}

/**
 * True when `bytes` is not a safe Ed25519 point encoding: the wrong length, a
 * y coordinate that is not reduced (y >= p), the x = 0 encoding with the sign
 * bit set, a value that is not on the curve, or a point of small order.
 */
export function isWeakEd25519Point(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return true;
  const point = decodePoint(bytes);
  return point === null || isSmallOrder(point);
}

/**
 * Throw unless `raw` is a 32-byte Ed25519 public key that is canonical and not
 * of small order.
 */
export function checkEd25519PublicKey(raw: Uint8Array): void {
  if (!(raw instanceof Uint8Array) || raw.length !== 32) {
    throw new Error(`Ed25519 public key must be 32 bytes, got ${raw?.length ?? 'none'}`);
  }
  if (isWeakEd25519Point(raw)) {
    throw new Error('Ed25519 public key is not canonical or has small order');
  }
}

/**
 * True when a 64-byte Ed25519 signature has a canonical R that is not of small
 * order and an S below the group order L.
 */
export function isStrictEd25519Signature(sig: Uint8Array): boolean {
  if (!(sig instanceof Uint8Array) || sig.length !== 64) return false;
  if (isWeakEd25519Point(sig.subarray(0, 32))) return false;
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]);
  return s < L;
}
