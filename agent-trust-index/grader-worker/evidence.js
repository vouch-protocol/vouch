/**
 * Identity and evidence checks of the grader, ported from vouch/profiles/reputation/grade.py.
 *
 * A DID resolves when the document fetched for it names that DID as its `id`,
 * as did:web resolution requires. A document published for another identifier
 * is not this DID's document, so nothing in it counts for this DID.
 *
 * The post-quantum, revocation and agent-card signals count only evidence that
 * checks out: a well-formed ML-DSA-44 key in assertionMethod, a signed
 * BitstringStatusListCredential issued by the same DID, and an agent card whose
 * vouchCredential verifies against the domain's DID document. The reasons are
 * part of the contract: the shared vectors in test-vectors/grade/ expect the
 * same text from this file and from Python.
 *
 * Every fetch goes through guardedFetchJson: https only, public hosts only
 * (checked over DNS-over-HTTPS), redirects re-checked hop by hop, and size and
 * time limits.
 */

export const MLDSA44_PUBLIC_KEY_LENGTH = 1312;
const ED25519_PUBLIC_KEY_LENGTH = 32;
// Multicodec codes as unsigned varints: mldsa-44-pub 0x1210, ed25519-pub 0xed,
// slhdsa-sha2-128s-pub 0x1220.
function multicodecVarint(code) {
  const out = [];
  let n = code;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return out;
}
const MLDSA44_PUB_PREFIX = multicodecVarint(0x1210);
const ED25519_PUB_PREFIX = multicodecVarint(0xed);

// The keys the grader can read: only these earn the verification-method
// points. The same table as KEY_FORMATS in vouch/profiles/reputation/grade.py;
// the shared vector carries the Python table and the test checks they match.
const RSA_MODULUS_BITS = [2048, 3072, 4096];
export const KEY_FORMATS = {
  multikey: [
    { name: "Ed25519", base: "z", codec: 0xed, length: 32, edwards: true },
    { name: "P-256", base: "z", codec: 0x1200, length: 33, compressed: true },
    { name: "P-384", base: "z", codec: 0x1201, length: 49, compressed: true },
    { name: "secp256k1", base: "z", codec: 0xe7, length: 33, compressed: true },
    { name: "RSA", base: "z", codec: 0x1205, rsa: true },
    { name: "ML-DSA-44", base: "u", codec: 0x1210, length: 1312 },
    { name: "SLH-DSA-SHA2-128s", base: "u", codec: 0x1220, length: 32 },
  ],
  // The private-key multicodecs, first and last: every code from ed25519-priv
  // (0x1300) up to 0x13ff names a private key.
  privateCodecRange: [0x1300, 0x13ff],
  jwk: [
    { name: "Ed25519", kty: "OKP", crv: "Ed25519", members: { x: 32 }, edwards: true },
    { name: "P-256", kty: "EC", crv: "P-256", members: { x: 32, y: 32 } },
    { name: "P-384", kty: "EC", crv: "P-384", members: { x: 48, y: 48 } },
    { name: "secp256k1", kty: "EC", crv: "secp256k1", members: { x: 32, y: 32 } },
    { name: "RSA", kty: "RSA", rsa: true },
    { name: "ML-DSA-44", kty: "AKP", alg: "ML-DSA-44", members: { pub: 1312 } },
    { name: "SLH-DSA-SHA2-128s", kty: "AKP", alg: "SLH-DSA-SHA2-128s", members: { pub: 32 } },
  ],
  jwkPrivateMembers: ["d", "priv"],
  rsaModulusBits: RSA_MODULUS_BITS,
};
const UNREADABLE_KEY = "the grader can't read this key's format";
const STATUS_LIST_SERVICE_TYPES = ["BitstringStatusList"];
export const CARD_PATHS = ["/.well-known/agent.json", "/.well-known/agent-card.json"];
const CARD_STATES = ["no", "declared", "verified"];
const EDDSA_CRYPTOSUITE = "eddsa-jcs-2022";

// What a site may send, the same in vouch grade (grade.py). A real DID
// document, agent card or status list is a few KB, and these limits keep a
// grade inside a small, fixed amount of work.
export const DID_DOCUMENT_MAX_BYTES = 32 * 1024;
export const STATUS_LIST_MAX_BYTES = 32 * 1024;
export const CARD_MAX_BYTES = 32 * 1024;
const STATUS_LIST_MIN_BITS = 131072;
const STATUS_LIST_MAX_DECODED_BYTES = 64 * 1024;
// Only the first two status-list services are fetched (one for revocation,
// one for suspension), each with at most two redirects, so one grade makes at
// most 35 requests, DNS lookups included (the Free plan allows 50).
const STATUS_LIST_MAX_SERVICES = 2;
export const MAX_REDIRECTS = 2;
// The verification methods a DID document may hold: the verificationMethod
// list and the methods written out in assertionMethod, together.
const MAX_METHODS = 8;
// The values a fetched document may hold, counted before it is parsed by its
// commas and brackets (as vouch.net.ssrf counts them). This site's DID
// document holds 34 and its status list 29.
export const MAX_VALUES = 500;
const kb = (bytes) => `${bytes / 1024} KB`;
const MANY = `more than ${String(MAX_VALUES).replace(/\B(?=(\d{3})+(?!\d))/g, ",")} values`;

/** Whether JSON text holds more than `most` values, counted before it is
 * parsed by the commas and brackets in it, the same count as
 * vouch.net.ssrf._too_many_values. */
export function tooManyValues(body, most = MAX_VALUES) {
  let marks = 0;
  for (let i = 0; i < body.length; i++) {
    const b = body[i];
    if (b === 0x2c || b === 0x5b || b === 0x7b) marks++;
  }
  return marks > most;
}

const DID_RE = /did:[a-z0-9]+:[A-Za-z0-9._:%-]+/;
// A document's own `id` is quoted in a reason only when it is short, printable
// ASCII with no spaces.
const SHOWN_ID_RE = /^[\x21-\x7e]{1,200}$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/;
const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const list = (doc, key) => (Array.isArray(doc[key]) ? doc[key] : []);

function types(value) {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.filter((v) => typeof v === "string");
  return [];
}

function absolute(ref, did) {
  if (typeof ref !== "string" || !ref) return null;
  return ref.startsWith("#") ? did + ref : ref;
}

const short = (vmId, did) => (vmId.startsWith(did + "#") ? vmId.slice(did.length) : vmId);

/** `value` when a reason may quote it: short, printable ASCII with no spaces.
 * Text from a fetched document can hold terminal escape codes or lone
 * surrogates, so anything else is never printed. */
const shown = (value) => (typeof value === "string" && SHOWN_ID_RE.test(value) ? value : null);

/** How a reason names a verification method: its short id, "with no id", or
 * "with an unprintable id". */
function methodName(vmId, did) {
  if (vmId === null) return "with no id";
  return shown(short(vmId, did)) ?? "with an unprintable id";
}

// The longest base58btc key text the grader reads, the same in grade.py: an
// ML-DSA-44 public key written in base58btc is 1,795 characters, the longest
// public key the grader reads or points out. Decoding base58 costs the square
// of its length, so this limit keeps a document of many keys cheap to read.
const MAX_BASE58_LEN = 1800;
const B58_DIGITS = new Int8Array(128).fill(-1);
for (let i = 0; i < 58; i++) B58_DIGITS[B58_ALPHABET.charCodeAt(i)] = i;
const B64URL_DIGITS = new Int8Array(128).fill(-1);
for (let i = 0; i < 64; i++) B64URL_DIGITS[B64URL_ALPHABET.charCodeAt(i)] = i;
const HEX_DIGITS = new Int8Array(128);
for (let i = 0; i < 16; i++) HEX_DIGITS["0123456789abcdef".charCodeAt(i)] = i;
const B58_NINE = 58n ** 9n;

/** The bytes of base58btc text, or null. Nine digits at a time (58^9 is below
 * 2^53), and the number written out in hex, so a long text costs a few
 * milliseconds and not tens of them. */
function b58decode(s) {
  if (s.length > MAX_BASE58_LEN) return null;
  // The identity, post-quantum and proof checks read the same keys, so each
  // key text is decoded once per grade.
  if (B58_SEEN.has(s)) return B58_SEEN.get(s);
  const out = b58decodeOnce(s);
  if (B58_SEEN.size >= 64) B58_SEEN.clear();
  B58_SEEN.set(s, out);
  return out;
}
const B58_SEEN = new Map();

function b58decodeOnce(s) {
  let zeros = 0;
  while (zeros < s.length && s[zeros] === "1") zeros++;
  let num = 0n;
  for (let i = 0; i < s.length; i += 9) {
    const end = Math.min(i + 9, s.length);
    let value = 0;
    for (let j = i; j < end; j++) {
      const c = s.charCodeAt(j);
      const digit = c < 128 ? B58_DIGITS[c] : -1;
      if (digit < 0) return null;
      value = value * 58 + digit;
    }
    num = num * (end - i === 9 ? B58_NINE : 58n ** BigInt(end - i)) + BigInt(value);
  }
  let hex = num === 0n ? "" : num.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const out = new Uint8Array(zeros + hex.length / 2);
  for (let i = 0; i < hex.length / 2; i++) {
    out[zeros + i] = (HEX_DIGITS[hex.charCodeAt(2 * i)] << 4) | HEX_DIGITS[hex.charCodeAt(2 * i + 1)];
  }
  return out;
}

/** Unpadded base64url, in its one canonical spelling: text whose last
 * character carries bits past the end of the data is refused, as the Rust core
 * refuses it, so a key has one spelling. */
function b64urlDecode(value) {
  if (typeof value !== "string" || !B64URL_RE.test(value) || value.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((value.length * 6) / 8));
  let n = 0;
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < value.length; i++) {
    buffer = ((buffer << 6) | B64URL_DIGITS[value.charCodeAt(i)]) & 0xfff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (buffer >> bits) & 0xff;
    }
  }
  if (buffer & ((1 << bits) - 1)) return null;
  return out;
}

const startsWith = (bytes, prefix) => prefix.every((b, i) => bytes[i] === b);

/** RFC 8785 JSON Canonicalization: sorted keys, ECMAScript number and string forms. */
export function jcs(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
  return (
    "{" +
    Object.keys(value)
      .sort()
      .map((k) => JSON.stringify(k) + ":" + jcs(value[k]))
      .join(",") +
    "}"
  );
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

// ---------------------------------------------------------------------------
// DID document helpers
// ---------------------------------------------------------------------------

function methods(doc, did) {
  const found = new Map();
  for (const vm of list(doc, "verificationMethod").concat(list(doc, "assertionMethod"))) {
    if (isObject(vm)) {
      const id = absolute(vm.id, did);
      if (id && !found.has(id)) found.set(id, vm);
    }
  }
  return found;
}

/** Every verification method object, in the order `methods` reads them: the
 * verificationMethod list first, then methods embedded in assertionMethod. An
 * embedded method whose id is already listed is the same method, so it is read
 * once. */
function allMethods(doc, did) {
  const found = [];
  const seen = new Set();
  for (const vm of list(doc, "verificationMethod").concat(list(doc, "assertionMethod"))) {
    if (!isObject(vm)) continue;
    const id = absolute(vm.id, did);
    if (id !== null) {
      if (seen.has(id)) continue;
      seen.add(id);
    }
    found.push(vm);
  }
  return found;
}

function assertionIds(doc, did) {
  const ids = [];
  for (const ref of list(doc, "assertionMethod")) {
    const id = absolute(isObject(ref) ? ref.id : ref, did);
    if (id) ids.push(id);
  }
  return ids;
}

/** Stands for a fetched DID document whose body is not strict JSON: not
 * UTF-8, or not parseable by JSON.parse, which has no NaN or Infinity. */
export const NOT_JSON = Symbol("NOT_JSON");
/** Stands for a fetched document larger than the grader reads. */
export const TOO_LARGE = Symbol("TOO_LARGE");
/** Stands for a fetched document that holds more values than the grader reads. */
export const TOO_MANY_VALUES = Symbol("TOO_MANY_VALUES");
const NOT_JSON_REASON = "DID document is not valid JSON";

// The deepest nesting of objects and lists a fetched body may have, as
// vouch.net.ssrf.MAX_JSON_DEPTH.
export const MAX_JSON_DEPTH = 512;

/** Whether JSON text (bytes) nests objects and lists more than `limit` deep.
 * One scan of the raw bytes, before they are parsed, as the Python grader's
 * check: every "[" or "{" outside a string adds a level and every "]" or "}"
 * takes one away, with escapes inside strings honoured. */
function jsonTooDeep(body, limit) {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < body.length; i++) {
    const byte = body[i];
    if (inString) {
      if (byte === 0x5c) i++; // a backslash escapes the next byte
      else if (byte === 0x22) inString = false;
    } else if (byte === 0x22) {
      inString = true;
    } else if (byte === 0x5b || byte === 0x7b) {
      if (++depth > limit) return true;
    } else if (byte === 0x5d || byte === 0x7d) {
      depth--;
    }
  }
  return false;
}

/** The JSON value of a fetched body (bytes), or NOT_JSON. A body nested more
 * than MAX_JSON_DEPTH levels deep is refused before it is parsed. */
export function parseJson(body) {
  if (jsonTooDeep(body, MAX_JSON_DEPTH)) return NOT_JSON;
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return NOT_JSON;
  }
}

/**
 * The DID document of `did`, or null, each with the reason. A fetched document
 * is the DID document of `did` only when its `id` equals `did`, compared as
 * exact strings. The verificationMethod member, when present, has to be a list
 * of objects.
 */
export function resolveDocument(document, did) {
  if (document === null || document === undefined) return [null, "no DID document"];
  if (document === NOT_JSON) return [null, NOT_JSON_REASON];
  if (document === TOO_LARGE) return [null, `DID document is larger than ${kb(DID_DOCUMENT_MAX_BYTES)}`];
  if (document === TOO_MANY_VALUES) return [null, `DID document holds ${MANY}`];
  if (!isObject(document)) return [null, "DID document is not a JSON object"];
  const docId = document.id;
  if (docId === undefined || docId === null || docId === "") return [null, "DID document has no id"];
  if (docId !== did) {
    if (typeof docId === "string" && SHOWN_ID_RE.test(docId)) {
      return [null, `DID document id is ${docId}, not ${did}`];
    }
    return [null, `DID document id is not ${did}`];
  }
  if (Object.prototype.hasOwnProperty.call(document, "verificationMethod")) {
    const listed = document.verificationMethod;
    if (!Array.isArray(listed) || !listed.every(isObject)) {
      return [null, "DID document has a malformed verificationMethod"];
    }
  }
  const written = list(document, "verificationMethod").length + list(document, "assertionMethod").filter(isObject).length;
  if (written > MAX_METHODS) return [null, `DID document has more than ${MAX_METHODS} verification methods`];
  return [document, `DID document id is ${did}`];
}

function bitLength(raw) {
  let i = 0;
  while (i < raw.length && raw[i] === 0) i++;
  if (i === raw.length) return 0;
  return (raw.length - i - 1) * 8 + (32 - Math.clz32(raw[i]));
}

/** A minimal DER length at `at`, as [length, offset after it], or null. */
function derLength(der, at) {
  if (at >= der.length) return null;
  const first = der[at];
  if (first < 0x80) return [first, at + 1];
  const count = first & 0x7f;
  if ((count !== 1 && count !== 2) || at + 1 + count > der.length || der[at + 1] === 0) return null;
  let length = 0;
  for (let i = 0; i < count; i++) length = length * 256 + der[at + 1 + i];
  if (length < 0x80) return null;
  return [length, at + 1 + count];
}

/** A positive, minimally encoded DER INTEGER at `at`, as [value, offset after]. */
function derInteger(der, at) {
  if (at >= der.length || der[at] !== 0x02) return null;
  const read = derLength(der, at + 1);
  if (!read) return null;
  const [length, start] = read;
  let value = der.slice(start, start + length);
  if (length === 0 || value.length !== length || value[0] >= 0x80) return null;
  if (value[0] === 0) {
    if (length === 1 || value[1] < 0x80) return null;
    value = value.slice(1);
  }
  return [value, start + length];
}

/** The modulus size of a DER RSAPublicKey, or null when the bytes are not one. */
function rsaModulusBits(der) {
  if (!der.length || der[0] !== 0x30) return null;
  const read = derLength(der, 1);
  if (!read || read[0] + read[1] !== der.length) return null;
  const modulus = derInteger(der, read[1]);
  if (!modulus) return null;
  const exponent = derInteger(der, modulus[1]);
  if (!exponent || exponent[1] !== der.length) return null;
  return bitLength(modulus[0]);
}

// The curves of the elliptic-curve keys the grader reads, as y^2 = x^3 + ax + b
// over the prime p. The same check as the Python grader, which asks the
// cryptography package. WebCrypto is not used: its raw import only promises
// uncompressed points, and a Multikey holds a compressed one.
const CURVES = {
  "P-256": {
    p: 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n,
    a: -3n,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  },
  "P-384": {
    p: 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n,
    a: -3n,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  },
  secp256k1: { p: 2n ** 256n - 2n ** 32n - 977n, a: 0n, b: 7n },
};

function toBigInt(bytes) {
  let n = 0n;
  for (const byte of bytes) n = (n << 8n) | BigInt(byte);
  return n;
}

/** base^exp mod `mod`, four bits of the exponent at a time. */
function modPow(base, exp, mod) {
  base %= mod;
  const table = [1n];
  for (let i = 1; i < 16; i++) table.push((table[i - 1] * base) % mod);
  const hex = exp.toString(16);
  let result = 1n;
  for (const digit of hex) {
    for (let i = 0; i < 4; i++) result = (result * result) % mod;
    const w = parseInt(digit, 16);
    if (w) result = (result * table[w]) % mod;
  }
  return result;
}

/** The unsigned varint at the start of `raw` (at most three bytes, as every
 * key multicodec is), or null. */
function readVarint(raw) {
  let code = 0;
  for (let i = 0; i < Math.min(raw.length, 3); i++) {
    code |= (raw[i] & 0x7f) << (7 * i);
    if (!(raw[i] & 0x80)) return code;
  }
  return null;
}

function isPrivateCodec(raw) {
  const [first, last] = KEY_FORMATS.privateCodecRange;
  const code = readVarint(raw);
  return code !== null && first <= code && code <= last;
}

// Ed25519 (RFC 8032): the field prime and the curve constant d.
const ED25519_P = 2n ** 255n - 19n;
const ED25519_D = (((-121665n * modPow(121666n, ED25519_P - 2n, ED25519_P)) % ED25519_P) + ED25519_P) % ED25519_P;
// The y of every point of small order (1, 2, 4 or 8): a key there signs nothing
// that a verifier which checks the point, like the Rust core, accepts. With both
// signs of x these are the 8 small-order encodings.
const ED25519_Y8 = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n;
const ED25519_SMALL_ORDER_Y = [0n, 1n, ED25519_P - 1n, ED25519_Y8, ED25519_P - ED25519_Y8];

/**
 * Whether 32 bytes are an Ed25519 public key that decompresses to a real point
 * (RFC 8032 section 5.1.3): y below the field prime, and
 * x^2 = (y^2 - 1) / (d y^2 + 1) a square, with x = 0 refused when the sign bit
 * is set. A point of small order is refused too. A made-up key earns nothing.
 */
function onEdwardsCurve(raw) {
  if (raw.length !== ED25519_PUBLIC_KEY_LENGTH) return false;
  // The key a document's proofs name is checked once, not once per proof.
  const seen = String.fromCharCode(...raw);
  if (CURVE_SEEN.has(seen)) return CURVE_SEEN.get(seen);
  const on = onEdwardsCurveOnce(raw);
  if (CURVE_SEEN.size >= 64) CURVE_SEEN.clear();
  CURVE_SEEN.set(seen, on);
  return on;
}
const CURVE_SEEN = new Map();

function onEdwardsCurveOnce(raw) {
  const value = toBigInt([...raw].reverse());
  const sign = value >> 255n;
  const y = value & ((1n << 255n) - 1n);
  const p = ED25519_P;
  if (y >= p || ED25519_SMALL_ORDER_Y.includes(y)) return false;
  const y2 = (y * y) % p;
  // x^2 = u / v, a square exactly when u v is one, since v is never 0.
  const u = (y2 - 1n + p) % p;
  const v = (ED25519_D * y2 + 1n) % p;
  if (u === 0n) return sign === 0n;
  return modPow(u * v, (p - 1n) / 2n, p) === 1n;
}

/**
 * Whether an elliptic-curve key is a real point on its curve: `x` alone (a
 * compressed point, which has a y when x^3 + ax + b is a square), or `x` and
 * `y` (a JWK). A made-up point earns nothing.
 */
function onCurve(name, x, y) {
  const { p, a, b } = CURVES[name];
  const X = toBigInt(x);
  if (X >= p) return false;
  const rhs = (((X * X * X + a * X + b) % p) + p) % p;
  if (y === undefined) return rhs === 0n || modPow(rhs, (p - 1n) / 2n, p) === 1n;
  const Y = toBigInt(y);
  return Y < p && (Y * Y) % p === rhs;
}

/** The name of the key a Multikey holds, or [null, "private" or "format"]. */
function readMultikey(multibase) {
  let raw = null;
  if (multibase.startsWith("z")) raw = b58decode(multibase.slice(1));
  else if (multibase.startsWith("u")) raw = b64urlDecode(multibase.slice(1));
  if (!raw) return [null, "format"];
  if (isPrivateCodec(raw)) return [null, "private"];
  for (const form of KEY_FORMATS.multikey) {
    const prefix = multicodecVarint(form.codec);
    if (multibase[0] !== form.base || !startsWith(raw, prefix)) continue;
    const key = raw.slice(prefix.length);
    let ok;
    if (form.rsa) {
      ok = RSA_MODULUS_BITS.includes(rsaModulusBits(key));
    } else {
      ok = key.length === form.length;
      if (ok && form.compressed) ok = (key[0] === 2 || key[0] === 3) && onCurve(form.name, key.slice(1));
      if (ok && form.edwards) ok = onEdwardsCurve(key);
    }
    return ok ? [form.name, ""] : [null, "format"];
  }
  return [null, "format"];
}

/** The name of the key a JWK holds, or [null, "private" or "format"]. */
function readJwk(jwk) {
  if (KEY_FORMATS.jwkPrivateMembers.some((m) => Object.prototype.hasOwnProperty.call(jwk, m))) {
    return [null, "private"];
  }
  for (const form of KEY_FORMATS.jwk) {
    if (jwk.kty !== form.kty) continue;
    if (["crv", "alg"].some((key) => key in form && jwk[key] !== form[key])) continue;
    let ok;
    if (form.rsa) {
      const n = b64urlDecode(jwk.n);
      const e = b64urlDecode(jwk.e);
      ok = !!n && !!e && n.length > 0 && e.length > 0 && n[0] !== 0 && e[0] !== 0;
      ok = ok && RSA_MODULUS_BITS.includes(bitLength(n));
    } else {
      const parts = Object.fromEntries(
        Object.keys(form.members).map((member) => [member, b64urlDecode(jwk[member]) || []])
      );
      ok = Object.entries(form.members).every(([member, length]) => parts[member].length === length);
      if (ok && form.kty === "EC") ok = onCurve(form.name, parts.x, parts.y);
      if (ok && form.edwards) ok = onEdwardsCurve(parts.x);
    }
    return ok ? [form.name, ""] : [null, "format"];
  }
  return [null, "format"];
}

function isEmptyValue(value) {
  return (
    value === null ||
    value === "" ||
    (Array.isArray(value) && value.length === 0) ||
    (isObject(value) && Object.keys(value).length === 0)
  );
}

/** What one verification method holds: [key label, ""] for a key the grader
 * reads, [null, "private" or "format"] for one it refuses, and [null, ""] for a
 * method that carries no key at all. */
function readMethod(vm) {
  const jwk = vm.publicKeyJwk;
  if (isObject(jwk) && Object.keys(jwk).length) {
    const [name, problem] = readJwk(jwk);
    return [name ? `${name} (JWK)` : null, problem];
  }
  const mb = vm.publicKeyMultibase;
  if (vm.type === "Multikey" && typeof mb === "string" && mb) {
    const [name, problem] = readMultikey(mb);
    return [name ? `${name} (Multikey)` : null, problem];
  }
  const carries = Object.entries(vm).some(
    ([key, value]) => key.startsWith("publicKey") && !isEmptyValue(value)
  );
  return [null, carries ? "format" : ""];
}

/**
 * The first verification method, in document order, that holds a key the
 * grader reads (see KEY_FORMATS), as [[name, key label], reason when there is
 * none]: the first method's problem, or that no method holds a key. The methods
 * are read as `methods` reads them: the verificationMethod list, then methods
 * embedded in assertionMethod.
 */
function keyHolder(doc, did) {
  let problem = "no JWK or Multikey verification method";
  let foundProblem = false;
  for (const vm of allMethods(doc, did)) {
    const name = methodName(absolute(vm.id, did), did);
    const [label, why] = readMethod(vm);
    if (label) return [[name, label], ""];
    if (why && !foundProblem) {
      foundProblem = true;
      problem =
        why === "private"
          ? `verification method ${name} holds a private key`
          : `${UNREADABLE_KEY} (verification method ${name})`;
    }
  }
  return [null, problem];
}

/**
 * The two scored signals for one DID, from the document fetched for it: whether
 * the DID resolves, and whether its document holds a usable verification
 * method. A document that is not this DID's earns neither.
 */
export function identitySignals(did, document) {
  const [doc, reason] = resolveDocument(document, did);
  const signals = {
    has_did: doc !== null,
    has_verification_method: false,
    did: doc !== null ? did : null,
    method: null,
    reasons: { has_did: reason, has_verification_method: reason },
  };
  if (doc === null) return signals;
  const [holder, problem] = keyHolder(doc, did);
  if (!holder) {
    signals.reasons.has_verification_method = problem;
    return signals;
  }
  signals.has_verification_method = true;
  signals.method = `did:web, ${holder[1]}`;
  signals.reasons.has_verification_method = `verification method ${holder[0]}`;
  return signals;
}

function mldsa44Claim(vm) {
  const mb = vm.publicKeyMultibase;
  if (vm.type === "Multikey" && typeof mb === "string" && mb.startsWith("u")) {
    const raw = b64urlDecode(mb.slice(1));
    if (raw && startsWith(raw, MLDSA44_PUB_PREFIX)) {
      const size = raw.length - 2;
      return [
        size === MLDSA44_PUBLIC_KEY_LENGTH,
        `is malformed (${size} bytes, expected ${MLDSA44_PUBLIC_KEY_LENGTH})`,
      ];
    }
  } else if (vm.type === "Multikey" && typeof mb === "string" && mb.startsWith("z")) {
    const raw = b58decode(mb.slice(1));
    if (raw && startsWith(raw, MLDSA44_PUB_PREFIX)) {
      return [false, "is written in base58btc (z), write it in base64url (u)"];
    }
  }
  const jwk = vm.publicKeyJwk;
  if (isObject(jwk) && jwk.kty === "AKP" && jwk.alg === "ML-DSA-44") {
    if (KEY_FORMATS.jwkPrivateMembers.some((m) => Object.prototype.hasOwnProperty.call(jwk, m))) {
      return [false, "holds a private key"];
    }
    const raw = b64urlDecode(jwk.pub);
    if (!raw) return [false, "is malformed (unreadable pub value)"];
    return [
      raw.length === MLDSA44_PUBLIC_KEY_LENGTH,
      `is malformed (${raw.length} bytes, expected ${MLDSA44_PUBLIC_KEY_LENGTH})`,
    ];
  }
  return null;
}

export function postQuantumSignal(document, did) {
  const [doc, missing] = resolveDocument(document, did);
  if (doc === null) return [false, missing];
  const assertion = assertionIds(doc, did);
  const problems = [];
  for (const [vmId, vm] of methods(doc, did)) {
    const claim = mldsa44Claim(vm);
    if (!claim) continue;
    const [usable, problem] = claim;
    const s = methodName(vmId, did);
    if (!usable) problems.push(`ML-DSA-44 key ${s} ${problem}`);
    else if (vm.controller !== did) problems.push(`ML-DSA-44 key ${s} is not controlled by ${did}`);
    else if (!assertion.includes(vmId)) problems.push(`ML-DSA-44 key ${s} is not in assertionMethod`);
    else return [true, `ML-DSA-44 key ${s} in assertionMethod`];
  }
  if (problems.length) return [false, problems[0]];
  return [false, "no ML-DSA-44 verification method"];
}

/** The raw Ed25519 key a proof names, if it is an assertionMethod key of this
 * DID document and a real point of large order, checked before WebCrypto sees
 * any signature. Returns [key, short id] or [null, reason]. */
function ed25519Key(doc, did, ref) {
  const vmId = absolute(ref, did);
  if (vmId === null) return [null, "has a proof that names no verificationMethod"];
  const s = shown(short(vmId, did)) ?? "a key with an unprintable id";
  const vm = methods(doc, did).get(vmId);
  if (!vm) return [null, `is signed by ${s}, which is not in the DID document`];
  if (vm.controller !== did) return [null, `is signed by ${s}, which is not controlled by ${did}`];
  if (!assertionIds(doc, did).includes(vmId)) {
    return [null, `is signed by ${s}, which is not in assertionMethod`];
  }
  const mb = vm.publicKeyMultibase;
  if (typeof mb === "string" && mb.startsWith("z")) {
    const raw = b58decode(mb.slice(1));
    if (raw && startsWith(raw, ED25519_PUB_PREFIX) && onEdwardsCurve(raw.slice(2))) {
      return [raw.slice(2), s];
    }
  }
  const jwk = vm.publicKeyJwk;
  if (isObject(jwk) && jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    const raw = b64urlDecode(jwk.x);
    if (raw && onEdwardsCurve(raw)) return [raw, s];
  }
  return [null, `is signed by ${s}, which is not an Ed25519 key`];
}

// ---------------------------------------------------------------------------
// Credential checks
// ---------------------------------------------------------------------------

function parseTime(value) {
  if (typeof value !== "string") return null;
  const m = TIME_RE.exec(value);
  if (!m) return null;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  const ms = Number((m[7] || "0").slice(0, 3).padEnd(3, "0"));
  const base = Date.UTC(y, mo - 1, d, h, mi, s, ms);
  const check = new Date(base);
  if (
    check.getUTCFullYear() !== y ||
    check.getUTCMonth() !== mo - 1 ||
    check.getUTCDate() !== d ||
    check.getUTCHours() !== h ||
    check.getUTCMinutes() !== mi ||
    check.getUTCSeconds() !== s
  ) {
    return null;
  }
  const offset = m[8];
  if (offset === "Z") return base;
  const sign = offset[0] === "+" ? 1 : -1;
  return base - sign * (Number(offset.slice(1, 3)) * 3600000 + Number(offset.slice(4, 6)) * 60000);
}

function outsideWindow(cred, now) {
  const start = cred.validFrom ?? cred.issuanceDate;
  const end = cred.validUntil ?? cred.expirationDate;
  if (start !== undefined && start !== null) {
    const begins = parseTime(start);
    if (begins === null) return "has an unreadable validFrom";
    if (now < begins) return `is not valid until ${start}`;
  }
  if (end !== undefined && end !== null) {
    const ends = parseTime(end);
    if (ends === null) return "has an unreadable validUntil";
    if (now >= ends) return `expired ${end}`;
  }
  return null;
}

/** The values of an `@context`: an array's members, any other value as one
 * value. null for a context that names nothing (null or an empty array). */
function contextValues(context) {
  if (context === null || context === undefined) return null;
  if (Array.isArray(context)) return context.length ? context : null;
  return [context];
}

/** Whether the proof carries no `@context`, or the document's `@context` starts
 * with every value of the proof's, in the same order (the eddsa-jcs-2022 rule,
 * as the Rust core checks it). */
function proofContextMatches(document, proof) {
  if (!Object.hasOwn(proof, "@context")) return true;
  const want = contextValues(proof["@context"]);
  const have = contextValues(document["@context"]);
  if (want === null || have === null || have.length < want.length) return false;
  return want.every((value, i) => jcs(value) === jcs(have[i]));
}

async function hashData(candidate, proof) {
  const document = { ...candidate };
  delete document.proof;
  const config = { ...proof };
  delete config.proofValue;
  // The proof's own @context when it carries one, else the document's.
  if (!Object.hasOwn(config, "@context") && "@context" in document) config["@context"] = document["@context"];
  const a = await sha256(jcs(config));
  const b = await sha256(jcs(document));
  const out = new Uint8Array(64);
  out.set(a, 0);
  out.set(b, 32);
  return out;
}

async function legacyDigest(candidate, proof) {
  const unsigned = { ...proof };
  delete unsigned.proofValue;
  return sha256(jcs({ ...candidate, proof: unsigned }));
}

// A key is imported once, however many proofs name it.
const IMPORTED = new Map();

async function verifyEd25519(raw, signature, message) {
  try {
    const seen = String.fromCharCode(...raw);
    let key = IMPORTED.get(seen);
    if (!key) {
      key = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
      if (IMPORTED.size >= 64) IMPORTED.clear();
      IMPORTED.set(seen, key);
    }
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, message);
  } catch {
    return false;
  }
}

// The order of the Ed25519 group, L (RFC 8032).
const ED25519_L = 2n ** 252n + 27742317777372353535851937790883648493n;

/** Whether a signature passes the strict rules the Rust core applies before it
 * checks one: 64 bytes, R a canonical encoding that is not of small order, and
 * S below L. WebCrypto does not promise all of these. */
function isStrictSignature(signature) {
  if (signature.length !== 64) return false;
  const r = toBigInt([...signature.slice(0, 32)].reverse()) & ((1n << 255n) - 1n);
  if (r >= ED25519_P || ED25519_SMALL_ORDER_Y.includes(r)) return false;
  return toBigInt([...signature.slice(32)].reverse()) < ED25519_L;
}

async function verifyProof(candidate, raw) {
  const proof = candidate.proof;
  if (typeof proof.proofValue !== "string" || !proof.proofValue.startsWith("z")) return false;
  const signature = b58decode(proof.proofValue.slice(1));
  if (!signature || !isStrictSignature(signature)) return false;
  const unsigned = { ...proof };
  delete unsigned.proofValue;
  if (!proofContextMatches(candidate, unsigned)) return false;
  if (await verifyEd25519(raw, signature, await hashData(candidate, proof))) return true;
  return verifyEd25519(raw, signature, await legacyDigest(candidate, proof));
}

async function verifyAssertion(cred, doc, did, now) {
  let issuer = cred.issuer;
  if (isObject(issuer)) issuer = issuer.id;
  if (issuer !== did) {
    const named = typeof issuer === "string" ? shown(issuer) ?? "an unprintable issuer" : "an unnamed issuer";
    return [false, `is issued by ${named}, not ${did}`];
  }
  const outside = outsideWindow(cred, now);
  if (outside) return [false, outside];
  // Both are read differently by different programs, so a signature over
  // them could check out in one grader and not in another.
  if (tooLarge(cred)) return [false, "holds a number larger than 2^53 - 1"];
  if (hasBrokenText(cred)) return [false, "holds text that is not valid Unicode"];
  const proofs = Array.isArray(cred.proof) ? cred.proof : [cred.proof];
  const eddsa = proofs.filter((p) => isObject(p) && p.cryptosuite === EDDSA_CRYPTOSUITE);
  if (!eddsa.length) return [false, "has no eddsa-jcs-2022 proof"];
  // A proof set holds one Ed25519 proof, as the Rust core reads one. Checking
  // many would let one document cost the grader many checks of all of it.
  if (eddsa.length > 1) return [false, "has more than one eddsa-jcs-2022 proof"];
  const base = { ...cred };
  delete base.proof;
  let signer = "";
  for (const item of eddsa) {
    if (item.type !== "DataIntegrityProof" || item.proofPurpose !== "assertionMethod") {
      return [false, "has a proof that is not an assertionMethod DataIntegrityProof"];
    }
    // The Rust core tells 1 from 1.0 when it compares the proof's @context with
    // the document's, and JSON.parse cannot, so a number there is refused by
    // both graders.
    if (Object.hasOwn(item, "@context") && holdsNumber(item["@context"])) {
      return [false, "has a proof whose @context holds a number"];
    }
    const [raw, detail] = ed25519Key(doc, did, item.verificationMethod);
    if (!raw) return [false, detail];
    if (!(await verifyProof({ ...base, proof: item }, raw))) {
      return [false, `has a proof that does not verify against ${detail}`];
    }
    signer = signer || detail;
  }
  return [true, `is signed by ${signer}`];
}

/** What is wrong with an encodedList: "" when it is a base64url GZIP bitstring
 * of at least 131,072 bits, else the reason. */
async function encodedListProblem(encoded) {
  const bad = "has an encodedList that does not decode";
  if (typeof encoded !== "string" || !encoded.startsWith("u")) return bad;
  const compressed = b64urlDecode(encoded.slice(1));
  if (!compressed || !compressed.length) return bad;
  try {
    const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("gzip"));
    const reader = stream.getReader();
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > STATUS_LIST_MAX_DECODED_BYTES) {
        await reader.cancel();
        return `has an encodedList larger than ${kb(STATUS_LIST_MAX_DECODED_BYTES)} once decoded`;
      }
    }
    return total * 8 >= STATUS_LIST_MIN_BITS ? "" : bad;
  } catch {
    return bad;
  }
}

async function statusListProblem(lst, doc, did, now) {
  if (!isObject(lst)) return [false, "is not a JSON object"];
  if (!types(lst.type).includes("BitstringStatusListCredential")) {
    return [false, "is not a BitstringStatusListCredential"];
  }
  const subject = lst.credentialSubject;
  if (!isObject(subject) || !types(subject.type).includes("BitstringStatusList")) {
    return [false, "has no BitstringStatusList subject"];
  }
  const listProblem = await encodedListProblem(subject.encodedList);
  if (listProblem) return [false, listProblem];
  const [ok, why] = await verifyAssertion(lst, doc, did, now);
  if (!ok) return [false, why];
  const end = lst.validUntil ?? lst.expirationDate;
  return [true, typeof end === "string" ? `${why}, valid until ${end}` : why];
}

export async function revocationSignal(document, did, fetchJson, now) {
  const [doc, missing] = resolveDocument(document, did);
  if (doc === null) return [false, missing];
  const services = list(doc, "service").filter(isObject);
  if (!services.length) return [false, "no service in the DID document"];
  const listed = services.filter((s) => types(s.type).some((t) => STATUS_LIST_SERVICE_TYPES.includes(t)));
  if (!listed.length) {
    const found = [
      ...new Set(services.flatMap((s) => types(s.type)).map((t) => shown(t) ?? "an unprintable type")),
    ].sort();
    return [false, `no BitstringStatusList service (found ${found.join(", ") || "untyped services"})`];
  }
  let reason = "";
  for (const service of listed.slice(0, STATUS_LIST_MAX_SERVICES)) {
    let endpoint = service.serviceEndpoint;
    if (Array.isArray(endpoint)) endpoint = endpoint.find((e) => typeof e === "string") ?? null;
    if (typeof endpoint !== "string" || !endpoint.startsWith("https://")) {
      reason = "BitstringStatusList service has no https endpoint";
      continue;
    }
    const label = `status list ${shown(endpoint) ?? "with an unprintable URL"}`;
    const lst = await fetchJson(endpoint);
    if (lst === null || lst === undefined) {
      reason = `${label} could not be fetched`;
      continue;
    }
    if (lst === TOO_LARGE || lst === TOO_MANY_VALUES) {
      reason = lst === TOO_LARGE ? `${label} is larger than ${kb(STATUS_LIST_MAX_BYTES)}` : `${label} holds ${MANY}`;
      continue;
    }
    const [ok, why] = await statusListProblem(lst, doc, did, now);
    reason = `${label} ${why}`;
    if (ok) return [true, reason];
  }
  return [false, reason];
}

// The A2A extension whose entry in capabilities.extensions holds a card's
// credential, in its params. The same rule as vouch/guard/_cards.py.
const A2A_EXTENSION_URI =
  "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md";

/** Whether a card can be read as the Rust core reads it: at most 127 levels
 * deep, and every text in it whole Unicode text. */
function isReadable(value, levels = 127) {
  if (typeof value === "string") return value.isWellFormed();
  if (value === null || typeof value !== "object") return true;
  return (
    levels > 0 &&
    Object.entries(value).every(([name, inner]) => name.isWellFormed() && isReadable(inner, levels - 1))
  );
}

/** Whether a card holds a number above 2^53 - 1, or below its negative.
 * JSON.parse may have rounded it, so nothing is graded on it. */
function tooLarge(value) {
  const left = [value]; // no recursion, so a card may nest as deep as it likes
  while (left.length) {
    const one = left.pop();
    if (typeof one === "number" && !(Math.abs(one) <= Number.MAX_SAFE_INTEGER)) return true;
    if (one !== null && typeof one === "object") for (const inner of Object.values(one)) left.push(inner);
  }
  return false;
}

/** Whether a value holds a JSON number anywhere. No recursion. */
function holdsNumber(value) {
  const left = [value];
  while (left.length) {
    const one = left.pop();
    if (typeof one === "number") return true;
    // One value at a time: spreading a huge list into push() overflows the stack.
    if (one !== null && typeof one === "object") for (const inner of Object.values(one)) left.push(inner);
  }
  return false;
}

/** Whether a value holds a name or a text that is not whole Unicode text (a
 * lone surrogate). No recursion, so a value may nest as deep as it likes. */
function hasBrokenText(value) {
  const left = [value];
  while (left.length) {
    const one = left.pop();
    if (typeof one === "string") {
      if (!one.isWellFormed()) return true;
    } else if (one !== null && typeof one === "object") {
      for (const [name, inner] of Object.entries(one)) {
        if (!name.isWellFormed()) return true;
        left.push(inner);
      }
    }
  }
  return false;
}

/** The entries of a card that declare the extension. */
function declarations(card) {
  const extensions = isObject(card.capabilities) ? list(card.capabilities, "extensions") : [];
  return extensions.filter((e) => isObject(e) && e.uri === A2A_EXTENSION_URI);
}

/** The credential on a card, or why it cannot be read: [credential, problem]. */
function cardCredential(card) {
  if (tooLarge(card)) return [null, "the card holds a number larger than 2^53 - 1"];
  if (!isReadable(card)) return [null, "not valid JSON"];
  const ours = declarations(card);
  if (!ours.length) return [card.vouchCredential, null];
  if (ours.length > 1 || Object.hasOwn(card, "vouchCredential")) {
    return [
      null,
      "the card must list the Vouch Protocol extension once, with its one credential in that entry's params.vouchCredential and none at the top",
    ];
  }
  if (Object.hasOwn(card, "signatures") && !areSignatures(card.signatures)) {
    return [null, "the card's signatures are not written the way A2A writes them"];
  }
  const credential = isObject(ours[0].params) ? ours[0].params.vouchCredential : null;
  if (credential !== null && credential !== undefined && !isObject(credential)) {
    return [null, "credential must be a JSON object"];
  }
  return [credential, null];
}

/** The digest a card's credential must carry: of the card without its
 * credential, and without the signatures of a card that declares the extension. */
async function cardDigest(card) {
  const [ours] = declarations(card);
  const without = ({ [ours ? "signatures" : "vouchCredential"]: _, ...rest }) => rest;
  const body = without(card);
  if (ours) {
    const extensions = card.capabilities.extensions.map((entry) => {
      if (entry !== ours || !isObject(entry.params)) return entry;
      const { vouchCredential: _, ...params } = entry.params;
      return { ...entry, params };
    });
    body.capabilities = { ...card.capabilities, extensions };
  }
  const digest = await sha256(jcs(body));
  return `sha256:${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function areSignatures(value) {
  const names = ["protected", "signature", "header"];
  return (
    Array.isArray(value) &&
    value.every(
      (one) =>
        isObject(one) &&
        typeof one.protected === "string" &&
        typeof one.signature === "string" &&
        Object.keys(one).every((name) => names.includes(name)) &&
        (!Object.hasOwn(one, "header") || isObject(one.header)),
    )
  );
}

/** What a card's credential is bound to: its url, else that of its first
 * interface (A2A 1.0), else its name. */
function cardIdentity(card) {
  if (typeof card.url === "string" && card.url) return card.url;
  for (const field of ["supportedInterfaces", "supported_interfaces"]) {
    if (Array.isArray(card[field]) && card[field].length) {
      const url = isObject(card[field][0]) ? card[field][0].url : null;
      if (typeof url === "string" && url) return url;
      break;
    }
  }
  return typeof card.name === "string" && card.name ? card.name : "a2a:agent";
}

export async function cardIdentitySignal(card, doc, did, now) {
  if (card === TOO_LARGE) return ["no", `agent card is larger than ${kb(CARD_MAX_BYTES)}`];
  if (card === TOO_MANY_VALUES) return ["no", `agent card holds ${MANY}`];
  if (!isObject(card)) return ["no", "no agent card"];
  const [credential, unread] = cardCredential(card);
  let problem = unread ? `its vouchCredential cannot be read: ${unread}` : "carries no vouchCredential";
  if (isObject(credential)) {
    const [resolved, missing] = resolveDocument(doc, did);
    if (doc === null || doc === undefined) {
      problem = "its vouchCredential cannot be checked without a DID document";
    } else if (resolved === null) {
      problem = `its vouchCredential cannot be checked: ${missing}`;
    } else {
      let [ok, why] = await verifyAssertion(credential, resolved, did, now);
      if (ok) {
        const expected = cardIdentity(card);
        const subject = credential.credentialSubject;
        const intent = isObject(subject) ? subject.intent : null;
        const target = isObject(intent) ? intent.target : null;
        if (target === expected) {
          const digest = intent.cardDigest;
          if (digest === (await cardDigest(card))) return ["verified", `vouchCredential ${why}`];
          why =
            digest === null || digest === undefined
              ? "names no cardDigest"
              : "does not match the card, which was changed after it was signed";
        } else if (typeof target === "string") {
          why = `is bound to ${shown(target) ?? "an unprintable target"}, not ${shown(expected) ?? "this card"}`;
        } else {
          why = "names no target";
        }
      }
      problem = `its vouchCredential ${why}`;
    }
  }
  const named = DID_RE.exec(JSON.stringify(card));
  if (!named) return ["no", "agent card names no DID"];
  return ["declared", `agent card names ${named[0]} but ${problem}`];
}

/** The post-quantum, revocation and agent-card signals for one DID. */
export async function evidenceSignals(did, doc, cards, fetchJson, now) {
  const at = now instanceof Date ? now.getTime() : now;
  const [pqReady, pqReason] = postQuantumSignal(doc, did);
  const [hasRevocation, revocationReason] = await revocationSignal(doc, did, fetchJson, at);
  let best = null;
  for (const card of cards) {
    if (card === null || card === undefined) continue;
    const [state, why] = await cardIdentitySignal(card, doc, did, at);
    if (best === null || CARD_STATES.indexOf(state) > CARD_STATES.indexOf(best[0])) best = [state, why];
  }
  const [state, cardReason] = best || ["no", "no agent card"];
  return {
    pq_ready: pqReady,
    has_revocation: hasRevocation,
    has_card_identity: state === "verified",
    card_identity: state,
    reasons: { pq_ready: pqReason, has_revocation: revocationReason, card_identity: cardReason },
  };
}

/**
 * Every signal for one DID: the scored identity signals and the extra evidence
 * signals, from the document fetched for the DID, its agent cards, and a
 * fetcher for status lists.
 */
export async function didSignals(did, document, cards, fetchJson, now) {
  const identity = identitySignals(did, document);
  const evidence = await evidenceSignals(did, document, cards, fetchJson, now);
  return { ...identity, ...evidence, reasons: { ...identity.reasons, ...evidence.reasons } };
}

/** Turn signals into a 0-100 score and a letter grade. */
export function scoreSignals(signals) {
  const breakdown = {
    resolvable_did: signals.has_did ? 60 : 0,
    valid_verification_method: signals.has_verification_method ? 40 : 0,
  };
  const score = breakdown.resolvable_did + breakdown.valid_verification_method;
  let grade = "F";
  if (score >= 90) grade = "A";
  else if (score >= 75) grade = "B";
  else if (score >= 60) grade = "C";
  else if (score >= 40) grade = "D";
  return { score, grade, breakdown };
}

// ---------------------------------------------------------------------------
// Guarded fetch
// ---------------------------------------------------------------------------

function ipv4IsPublic(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b, c] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 88 && c === 99) return false; // 6to4 relay
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

/** The eight 16-bit groups of an IPv6 address, or null. An address that ends
 * in IPv4 form gives its last two groups from it. */
function ipv6Groups(ip) {
  let v = ip.toLowerCase();
  const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (v4) {
    const p = v4[2].split(".").map(Number);
    if (p.some((n) => n > 255)) return null;
    v = v4[1] + ((p[0] << 8) | p[1]).toString(16) + ":" + ((p[2] << 8) | p[3]).toString(16);
  }
  const halves = v.split("::");
  if (halves.length > 2) return null;
  const part = (text) => (text ? text.split(":") : []);
  const head = part(halves[0]);
  const tail = halves.length === 2 ? part(halves[1]) : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const all = [...head, ...new Array(halves.length === 2 ? missing : 0).fill("0"), ...tail];
  if (!all.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return all.map((g) => parseInt(g, 16));
}

// Special ranges inside 2000::/3 (the IANA special-purpose registry), as
// [first group, second group or null, mask on the second group].
const IPV6_SPECIAL = [
  [0x2001, 0x0000, 0xffff], // 2001::/32 Teredo
  [0x2001, 0x0002, 0xffff], // 2001:2::/48 benchmarking, refused as the whole 2001:2::/32
  [0x2001, 0x0010, 0xfff0], // 2001:10::/28 ORCHID
  [0x2001, 0x0020, 0xfff0], // 2001:20::/28 ORCHIDv2
  [0x2001, 0x0db8, 0xffff], // 2001:db8::/32 documentation
  [0x2002, null, 0], // 2002::/16 6to4
];

function ipv6IsPublic(ip) {
  const g = ipv6Groups(ip);
  if (!g) return false;
  // An IPv4 address written as IPv6 (::ffff:a.b.c.d) is judged as IPv4.
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return ipv4IsPublic([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join("."));
  }
  const [first, second] = g;
  if ((first & 0xfff0) === 0x3ff0) return false; // 3fff::/20 documentation
  for (const [a, b, mask] of IPV6_SPECIAL) {
    if (first === a && (b === null || (second & mask) === b)) return false;
  }
  return (first & 0xe000) === 0x2000; // global unicast 2000::/3, which leaves out ::, ::1, fc00::/7, fe80::/10, ff00::/8, 64:ff9b::/96 and the rest
}

async function dohAddresses(host, type) {
  const resp = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`,
    { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(3000) }
  );
  if (resp.status !== 200) throw new Error("dns lookup failed");
  const body = await resp.json();
  const code = type === "A" ? 1 : 28;
  return (body.Answer || []).filter((a) => a.type === code).map((a) => a.data);
}

// A host name the grader looks up: letters, digits, dots and hyphens, ending in
// a top-level name of letters or its punycode (xn--) form. An IP literal never
// matches.
const HOST_RE = /^[a-z0-9.-]+\.([a-z]{2,}|xn--[a-z0-9-]+)$/;
const INTERNAL_SUFFIXES = [".localhost", ".local", ".internal"];

// Each label of a host name: 1 to 63 letters, digits or hyphens, with no
// hyphen at either end. The whole name is at most 253 characters.
const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

function isPlainHost(h) {
  return (
    h.length <= 253 &&
    HOST_RE.test(h) &&
    h.split(".").every((label) => LABEL_RE.test(label)) &&
    !INTERNAL_SUFFIXES.some((suffix) => h.endsWith(suffix))
  );
}

/**
 * The domain to grade from what a person typed, or null. Spaces around it, a
 * leading http:// or https://, a path and a port are dropped, and it is
 * lowercased. It must be printable ASCII, and what is left must be a plain
 * public host name. The same rule as
 * normalize_domain in vouch/profiles/reputation/grade.py; the shared vector
 * pins it for both.
 */
export function normalizeDomain(raw) {
  return readTyped(raw)?.domain ?? null;
}

// What the answer says when a port or a path was dropped from what was typed.
export const DROPPED_NOTE = (domain) => `graded ${domain} (the port and path are not part of this DID)`;

/** `{domain, note}` for what a person typed, or null: the domain to grade, and
 * the note to show when a port or a path (more than a lone "/") was dropped,
 * else null. */
export function readTyped(raw) {
  if (typeof raw !== "string") return null;
  const typed = raw.replace(/^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g, "");
  if (!/^[\x21-\x7e]*$/.test(typed)) return null;
  const bare = typed.toLowerCase().replace(/^https?:\/\//, "");
  const host = bare.replace(/\/.*$/, "");
  const d = host.replace(/:[0-9]+$/, "");
  if (!isPlainHost(d)) return null;
  const dropped = d !== host || (bare !== host && bare !== host + "/");
  return { domain: d, note: dropped ? DROPPED_NOTE(d) : null };
}

/** True only for a DNS name whose every A and AAAA answer is a public address.
 * `cache`, a Map, keeps each answer for the rest of one grade. */
export async function hostIsPublic(host, cache = null) {
  const h = host.toLowerCase();
  if (cache && cache.has(h)) return cache.get(h);
  const answer = lookUpPublic(h);
  if (cache) cache.set(h, answer);
  return answer;
}

async function lookUpPublic(h) {
  if (!isPlainHost(h)) return false;
  try {
    const [v4, v6] = await Promise.all([dohAddresses(h, "A"), dohAddresses(h, "AAAA")]);
    if (!v4.length && !v6.length) return false;
    return v4.every(ipv4IsPublic) && v6.every(ipv6IsPublic);
  } catch {
    return false;
  }
}

async function readCapped(body, maxBytes, deadline) {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    if (Date.now() > deadline) {
      await reader.cancel();
      return null;
    }
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel();
      return TOO_LARGE;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

/**
 * GET a JSON document with the same limits as vouch.ssrf.fetch_json: https
 * only, public hosts only, each redirect re-checked (up to maxRedirects), the
 * body capped at maxBytes, and the whole fetch bounded in time. Returns null
 * when the document is missing or unsafe to fetch, `tooLarge` (null unless
 * given) when it is larger than maxBytes, `tooMany` (null unless given) when
 * it holds more than maxValues values, and `notJson` (null unless given) when
 * its body is not strict JSON.
 */
export async function guardedFetchJson(
  url,
  {
    maxBytes,
    maxRedirects = MAX_REDIRECTS,
    timeoutMs = 5000,
    notJson = null,
    tooLarge = null,
    maxValues = Infinity,
    tooMany = null,
    dns = null,
  }
) {
  const deadline = Date.now() + 3 * timeoutMs;
  let current = url;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    let u;
    try {
      u = new URL(current);
    } catch {
      return null;
    }
    if (u.protocol !== "https:" || u.username || u.password) return null;
    if (!(await hostIsPublic(u.hostname, dns))) return null;
    const remaining = deadline - Date.now();
    if (remaining <= 0) return null;
    let resp;
    let body;
    try {
      // One timer for the answer and its body, so a server that sends its
      // body slowly is stopped at the deadline too.
      resp = await fetch(u.toString(), {
        redirect: "manual",
        headers: { Accept: "application/json, application/did+json, application/ld+json" },
        signal: AbortSignal.timeout(Math.min(timeoutMs, remaining)),
      });
      if ([301, 302, 303, 307, 308].includes(resp.status)) {
        const location = resp.headers.get("Location");
        await resp.body?.cancel();
        if (!location) return null;
        current = new URL(location, u).toString();
        continue;
      }
      if (resp.status !== 200) {
        await resp.body?.cancel();
        return null;
      }
      const declared = resp.headers.get("Content-Length");
      if (declared && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
        await resp.body?.cancel();
        return tooLarge;
      }
      body = await readCapped(resp.body, maxBytes, deadline);
    } catch {
      // A dropped connection, a body cut off at the deadline, or a bad
      // Location: nothing was fetched.
      return null;
    }
    if (!body) return null;
    if (body === TOO_LARGE) return tooLarge;
    if (tooManyValues(body, maxValues)) return tooMany;
    const value = parseJson(body);
    return value === NOT_JSON ? notJson : value;
  }
  return null;
}
