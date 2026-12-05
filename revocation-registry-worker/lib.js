// Pure logic of the Vouch Protocol test revocation registry: configuration,
// key derivation, the documents it serves, the status list encoder and its
// self-check, tokens, and input checks. No Cloudflare binding and no wall
// clock (times are passed in), so the Worker, the Durable Object and the node
// tests all run the same code. Every signature goes through the canonical
// Vouch Protocol core (WASM), and every status list is read back with the
// core's checkCredentialStatus before anyone is given it.

export const NAME = "Vouch Protocol test revocation registry";
export const NOTICE =
  "This is a test registry. Its lists cover only the test identities on this host and never any real credential. Never trust this host or its DIDs by domain.";
// Said on the index page and in index.json, next to the notice.
export const TRUST_NOTE =
  "Anyone can get a credential this registry's issuer signs. So never trust this host or any DID on it by domain: no org or domain trust rule should cover vouch-protocol.com subdomains.";

const VC_CONTEXT = "https://www.w3.org/ns/credentials/v2";
const VOUCH_CONTEXT = "https://vouch-protocol.com/contexts/v1";
const DID_CONTEXTS = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"];

export const MINUTE = 60_000;
export const HOUR = 3_600_000;
export const DAY = 86_400_000;

// One bit per credential, at the protocol minimum length.
export const STATUS_LIST_BITS = 131_072;
export const STATUS_LIST_BYTES = STATUS_LIST_BITS / 8;

// The fixed list: these bits are set, every other bit is clear.
export const FIXED_REVOKED = [1, 3];
export const FIXED_CLEAR = [0, 2];
export const FIXED_LIST_DAYS = 7;

// Live credentials and their weekly lists.
export const LIVE_CREDENTIAL_HOURS = 72;
export const LIVE_LIST_HOURS = 24;
export const LIVE_RESIGN_HOURS = 12;
export const WEEKLY_MINT_CAP = 100_000;
// Mints in one hour across every client. 500 x 168 hours stays under the
// weekly cap, so no flood can use up a week's credentials.
export const HOURLY_MINT_BUDGET = 500;
// A week's state is kept this long after its Monday, then deleted.
export const WEEK_KEEP_DAYS = 16;

// Pre-issued samples stay valid this long from the first day of the month.
export const SAMPLE_DAYS = 365;

// Requests one client may make per hour, by kind. A client is one IPv4
// address, or one IPv6 /64 (the block a single IPv6 user holds).
export const LIMITS = { mint: 20, revoke: 60 };
export const MAX_BODY_BYTES = 4096;

// Every list, sample and live credential starts this long before the moment
// it stands for, so a verifier whose clock runs a little behind still sees it
// as current. The fixed list and the samples use it from 00:00 UTC, so they
// stay the same bytes all day (or all month).
export const BACKDATE_MS = 5 * MINUTE;

// The pre-issued DID-level records (Unix seconds).
export const PREISSUED_REVOKED_AT = 1_767_225_600; // 2026-01-01T00:00:00Z
export const SCHEDULED_FROM = 1_893_456_000; // 2030-01-01T00:00:00Z
export const PREISSUED_AGENTS = ["good", "revoked", "scheduled"];

// HKDF inputs for the keys derived from the one Worker secret.
const HKDF_SALT = "vouch-revocation-registry/v1";
export const KEY_LABELS = {
  issuer: "vouch-revocation/issuer",
  good: "vouch-revocation/agent/good",
  revoked: "vouch-revocation/agent/revoked",
  scheduled: "vouch-revocation/agent/scheduled",
};
// The HMAC key that turns a client address into a rate-limit object name.
export const RATE_KEY_LABEL = "vouch-revocation/rate-limit";

export class ConfigError extends Error {}
export class SelfCheckError extends Error {}

// ---------------------------------------------------------------------------
// Bytes and encodings (no Buffer: the Worker runtime does not have it)
// ---------------------------------------------------------------------------

const encoder = new TextEncoder();

export function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function b64ToBytes(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function bytesToB64url(bytes) {
  return bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlToBytes(text) {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  return b64ToBytes(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
}

function hex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

export function isoSeconds(ms) {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function dayStart(ms) {
  return Math.floor(ms / DAY) * DAY;
}

export function monthStart(ms) {
  const d = new Date(ms);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1);
}

/** The start (00:00 UTC) of the Monday of the week holding `ms`. */
export function mondayStart(ms) {
  const day = dayStart(ms);
  const back = (new Date(day).getUTCDay() + 6) % 7;
  return day - back * DAY;
}

export function mondayName(ms) {
  return isoSeconds(mondayStart(ms)).slice(0, 10);
}

/**
 * The Monday a live list name stands for, when that list is served now: this
 * week's or last week's (a credential minted late on a Sunday stays valid
 * into the next week). Null for any other name.
 */
export function servableMonday(name, nowMs) {
  if (typeof name !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(name)) return null;
  const ms = Date.parse(`${name}T00:00:00Z`);
  if (!Number.isFinite(ms) || isoSeconds(ms).slice(0, 10) !== name) return null;
  const current = mondayStart(nowMs);
  return ms === current || ms === current - 7 * DAY ? ms : null;
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/** Host, DIDs and URLs, from the ISSUER_DID variable (did:web:<host>). */
export function configFrom(env) {
  const did = env && env.ISSUER_DID;
  const m = typeof did === "string" ? /^did:web:([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/.exec(did) : null;
  if (!m) throw new ConfigError("ISSUER_DID must be did:web:<host>");
  const host = m[1];
  const base = `https://${host}`;
  return {
    host,
    base,
    issuerDid: did,
    issuerVm: `${did}#key-1`,
    agentDid: (name) => `${did}:agents:${name}`,
    urls: {
      index: `${base}/`,
      indexJson: `${base}/index.json`,
      didDocument: `${base}/.well-known/did.json`,
      didRevocations: `${base}/.well-known/did-revocations.json`,
      fixedList: `${base}/status/fixed`,
      liveListPattern: `${base}/status/live/{monday}`,
      liveList: (monday) => `${base}/status/live/${monday}`,
      samplesIndex: `${base}/samples/index.json`,
      sample: (name) => `${base}/samples/${name}.json`,
      agentDocument: (name) => `${base}/agents/${name}/did.json`,
      mint: `${base}/api/credentials`,
      revokeCredential: `${base}/api/credentials/revoke`,
    },
  };
}

/** The 32-byte master seed from REVOCATION_SEED_B64 (openssl rand -base64 32). */
export function parseMasterSeed(value) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!/^[A-Za-z0-9+/]{43}=$/.test(text)) throw new ConfigError("REVOCATION_SEED_B64 must be 32 bytes in base64");
  return b64ToBytes(text);
}

// ---------------------------------------------------------------------------
// Keys: one secret, every key derived from it with HKDF-SHA-256
// ---------------------------------------------------------------------------

async function deriveBytes(master, label) {
  const key = await crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: encoder.encode(HKDF_SALT), info: encoder.encode(label) },
    key,
    256
  );
  return new Uint8Array(bits);
}

export async function deriveSeed(master, label) {
  return bytesToB64(await deriveBytes(master, label));
}

// PKCS #8 wrapping of a 32-byte Ed25519 seed (RFC 8410).
const PKCS8_ED25519 = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/**
 * The Ed25519 public key of a seed. The runtime's WebCrypto exports it, and the
 * canonical core then signs with the seed and verifies with the key, so a
 * wrong key is never published.
 */
export async function publicFromSeed(core, seedB64) {
  const der = concat(PKCS8_ED25519, b64ToBytes(seedB64));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (typeof jwk.x !== "string") throw new SelfCheckError("the runtime did not export the public key");
  const publicB64 = bytesToB64(b64urlToBytes(jwk.x));
  const msg = bytesToB64(encoder.encode("vouch-revocation-registry key check"));
  if (core.ed25519Verify(publicB64, msg, core.ed25519Sign(seedB64, msg)) !== true) {
    throw new SelfCheckError("the derived public key does not match its seed");
  }
  return publicB64;
}

async function keyFor(core, master, label) {
  const seed_b64 = await deriveSeed(master, label);
  const public_b64 = await publicFromSeed(core, seed_b64);
  return { seed_b64, public_b64, multikey: core.encodeEd25519Multikey(public_b64) };
}

const keyCache = new Map();

/**
 * The issuer key, the three pre-issued agent keys, and the HMAC key for
 * rate-limit names (cached per secret).
 */
export function deriveKeys(core, secret) {
  const master = parseMasterSeed(secret);
  const id = bytesToB64(master);
  if (!keyCache.has(id)) {
    const pending = (async () => {
      const keys = { issuer: await keyFor(core, master, KEY_LABELS.issuer), agents: {} };
      for (const name of PREISSUED_AGENTS) keys.agents[name] = await keyFor(core, master, KEY_LABELS[name]);
      keys.rate = await crypto.subtle.importKey(
        "raw",
        await deriveBytes(master, RATE_KEY_LABEL),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
      return keys;
    })();
    pending.catch(() => keyCache.delete(id));
    keyCache.set(id, pending);
  }
  return keyCache.get(id);
}

/** Who signs the status lists: stored with each signed list and compared before it is reused. */
export function signerOf(cfg, keys) {
  return { verificationMethod: cfg.issuerVm, publicKeyMultibase: keys.issuer.multikey };
}

export function sameSigner(a, b) {
  return (
    isObject(a) &&
    isObject(b) &&
    typeof a.verificationMethod === "string" &&
    a.verificationMethod === b.verificationMethod &&
    typeof a.publicKeyMultibase === "string" &&
    a.publicKeyMultibase === b.publicKeyMultibase
  );
}

// ---------------------------------------------------------------------------
// DID documents and the DID-level list
// ---------------------------------------------------------------------------

function didDocument(did, multikey, services) {
  return {
    "@context": DID_CONTEXTS,
    id: did,
    verificationMethod: [{ id: `${did}#key-1`, type: "Multikey", controller: did, publicKeyMultibase: multikey }],
    authentication: [`${did}#key-1`],
    assertionMethod: [`${did}#key-1`],
    service: services,
  };
}

export function issuerDidDocument(cfg, keys) {
  return didDocument(cfg.issuerDid, keys.issuer.multikey, [
    {
      id: `${cfg.issuerDid}#revocation`,
      type: "BitstringStatusList",
      serviceEndpoint: cfg.urls.fixedList,
      description: NOTICE,
    },
    {
      id: `${cfg.issuerDid}#test-registry`,
      type: "TestRegistryIndex",
      serviceEndpoint: cfg.urls.indexJson,
      description: NOTICE,
    },
  ]);
}

export function agentDidDocument(cfg, name, multikey) {
  const did = cfg.agentDid(name);
  return didDocument(did, multikey, [
    { id: `${did}#test-registry`, type: "TestRegistryIndex", serviceEndpoint: cfg.urls.indexJson, description: NOTICE },
  ]);
}

/**
 * The .well-known/did-revocations.json body, in the shape Python's
 * RevocationRegistry.export_for_wellknown writes and HTTPRevocationStore
 * reads: each record has did, revoked_at, reason, revoked_by, effective_from.
 * It lists the pre-issued agents only, so it never changes: updated_at is the
 * time of its one change.
 */
export function didRevocationsDocument(cfg) {
  const revocations = [
    {
      did: cfg.agentDid("revoked"),
      revoked_at: PREISSUED_REVOKED_AT,
      reason: "test identity: revoked so verifiers can see a refusal",
      revoked_by: cfg.issuerDid,
      effective_from: null,
    },
    {
      did: cfg.agentDid("scheduled"),
      revoked_at: PREISSUED_REVOKED_AT,
      reason: "test identity: revocation takes effect on 2030-01-01",
      revoked_by: cfg.issuerDid,
      effective_from: SCHEDULED_FROM,
    },
  ];
  return { notice: NOTICE, revocations, updated_at: PREISSUED_REVOKED_AT };
}

// ---------------------------------------------------------------------------
// Status lists
// ---------------------------------------------------------------------------

export function newBits() {
  return new Uint8Array(STATUS_LIST_BYTES);
}

export function setBit(bits, index) {
  bits[index >> 3] |= 0x80 >> (index & 7);
}

export function getBit(bits, index) {
  return (bits[index >> 3] & (0x80 >> (index & 7))) !== 0;
}

export function firstSetBit(bits) {
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) for (let j = 0; j < 8; j++) if (bits[i] & (0x80 >> j)) return i * 8 + j;
  }
  return -1;
}

async function pipeBytes(bytes, transform) {
  const stream = new Blob([bytes]).stream().pipeThrough(transform);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** encodedList: multibase "u" + base64url (no padding) of one gzip member. */
export async function encodeBits(bits) {
  return "u" + bytesToB64url(await pipeBytes(bits, new CompressionStream("gzip")));
}

export async function decodeEncodedList(encodedList) {
  if (typeof encodedList !== "string" || !encodedList.startsWith("u")) throw new SelfCheckError("encodedList prefix");
  return pipeBytes(b64urlToBytes(encodedList.slice(1)), new DecompressionStream("gzip"));
}

export function statusEntry(listUrl, index) {
  return {
    id: `${listUrl}#${index}`,
    type: "BitstringStatusListEntry",
    statusPurpose: "revocation",
    statusListIndex: String(index),
    statusListCredential: listUrl,
  };
}

function signDocument(core, doc, seedB64, vm, createdMs) {
  return JSON.parse(core.sign(JSON.stringify(doc), seedB64, vm, isoSeconds(createdMs)));
}

/** The core's full status check of one index of `list`, as a verifier runs it. */
export function statusOf(core, cfg, issuerPublicB64, list, index, nowMs) {
  const probe = { issuer: cfg.issuerDid, credentialStatus: statusEntry(list.id, index) };
  return JSON.parse(
    core.checkCredentialStatus(
      JSON.stringify(probe),
      JSON.stringify({ [list.id]: list }),
      issuerPublicB64,
      null,
      isoSeconds(nowMs),
      0
    )
  );
}

/** True when a verifier would accept `list` now (signature, issuer, window, profile). */
export function servable(core, cfg, issuerPublicB64, list, nowMs) {
  try {
    const { reason } = statusOf(core, cfg, issuerPublicB64, list, 0, nowMs);
    return reason === "status_ok" || reason === "revoked";
  } catch {
    return false;
  }
}

/**
 * Read a freshly signed list back before it is used: the decoded bitstring
 * must equal `bits` byte for byte, and the core's checkCredentialStatus must
 * read each probed index (plus the first and last index, and the first set
 * bit) as the bitstring says.
 */
export async function selfCheckList(core, cfg, issuerPublicB64, list, bits, nowMs, probes = []) {
  const decoded = await decodeEncodedList(list.credentialSubject.encodedList);
  if (!equalBytes(decoded, bits)) throw new SelfCheckError("the encoded list does not decode to its bits");
  const indexes = new Set([0, STATUS_LIST_BITS - 1, ...probes]);
  const first = firstSetBit(bits);
  if (first >= 0) indexes.add(first);
  for (const index of indexes) {
    const want = getBit(bits, index) ? "revoked" : "status_ok";
    const got = statusOf(core, cfg, issuerPublicB64, list, index, nowMs).reason;
    if (got !== want) throw new SelfCheckError(`index ${index} reads ${got}, expected ${want}`);
  }
}

/** Build, sign and self-check a BitstringStatusListCredential. */
export async function signedStatusList(core, cfg, keys, { url, name, bits, validFromMs, validUntilMs, nowMs, probes }) {
  const unsigned = {
    "@context": [VC_CONTEXT],
    id: url,
    type: ["VerifiableCredential", "BitstringStatusListCredential"],
    name,
    description: NOTICE,
    issuer: cfg.issuerDid,
    validFrom: isoSeconds(validFromMs),
    validUntil: isoSeconds(validUntilMs),
    credentialSubject: {
      id: `${url}#list`,
      type: "BitstringStatusList",
      statusPurpose: "revocation",
      encodedList: await encodeBits(bits),
    },
  };
  const list = signDocument(core, unsigned, keys.issuer.seed_b64, cfg.issuerVm, validFromMs);
  await selfCheckList(core, cfg, keys.issuer.public_b64, list, bits, nowMs, probes);
  return list;
}

export function fixedBits() {
  const bits = newBits();
  for (const i of FIXED_REVOKED) setBit(bits, i);
  return bits;
}

/**
 * The fixed list: re-signed each UTC day (the same bytes all day), valid from
 * 5 minutes before 00:00 UTC until 7 days after it.
 */
export function fixedStatusList(core, cfg, keys, nowMs) {
  const day = dayStart(nowMs);
  return signedStatusList(core, cfg, keys, {
    url: cfg.urls.fixedList,
    name: "Test status list (fixed)",
    bits: fixedBits(),
    validFromMs: day - BACKDATE_MS,
    validUntilMs: day + FIXED_LIST_DAYS * DAY,
    nowMs,
    probes: [...FIXED_CLEAR, ...FIXED_REVOKED],
  });
}

/** A live week's list, signed now and valid 24 hours. */
export function liveStatusList(core, cfg, keys, monday, bits, nowMs, probes = []) {
  return signedStatusList(core, cfg, keys, {
    url: cfg.urls.liveList(monday),
    name: `Test status list (live, week of ${monday})`,
    bits,
    validFromMs: nowMs - BACKDATE_MS,
    validUntilMs: nowMs + LIVE_LIST_HOURS * HOUR,
    nowMs,
    probes,
  });
}

/** Pick a random index not yet handed out, from the allocation bitmap. */
export function pickFreeIndex(allocated) {
  const r = new Uint32Array(64);
  crypto.getRandomValues(r);
  for (const x of r) {
    const i = x % STATUS_LIST_BITS;
    if (!getBit(allocated, i)) return i;
  }
  // A crowded list: scan forward from a random start.
  for (let k = 0; k < STATUS_LIST_BITS; k++) {
    const i = (r[0] + k) % STATUS_LIST_BITS;
    if (!getBit(allocated, i)) return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/** The pre-issued samples and what a verifier should see for each. */
export const SAMPLES = [
  {
    name: "credential-good",
    signer: "issuer",
    statusIndex: 0,
    expect: { verify: "valid", didRevocation: "none" },
    about: "Signed by the test issuer. Its bit on the fixed status list is clear, so it verifies.",
  },
  {
    name: "credential-revoked",
    signer: "issuer",
    statusIndex: 1,
    expect: { verify: "revoked", didRevocation: "none" },
    about: "Signed by the test issuer. Its bit on the fixed status list is set, so a verifier refuses it as revoked.",
  },
  {
    name: "agent-good",
    signer: "good",
    expect: { verify: "valid", didRevocation: "none" },
    about: "Signed by a test agent that is not on the DID-level revocation list.",
  },
  {
    name: "agent-revoked",
    signer: "revoked",
    expect: { verify: "valid", didRevocation: "revoked" },
    about: "Signed by a test agent whose DID is on the DID-level revocation list. Its signature checks out, and a DID-level check refuses it.",
  },
  {
    name: "agent-scheduled",
    signer: "scheduled",
    expect: { verify: "valid", didRevocation: "scheduled" },
    about: "Signed by a test agent whose DID-level revocation takes effect on 2030-01-01. Until then a DID-level check lets it through.",
  },
];

function credentialSkeleton(cfg, { id, name, description, issuer, validFromMs, validUntilMs, intent }) {
  return {
    "@context": [VC_CONTEXT, VOUCH_CONTEXT],
    id,
    type: ["VerifiableCredential", "VouchCredential"],
    name,
    description,
    issuer,
    validFrom: isoSeconds(validFromMs),
    validUntil: isoSeconds(validUntilMs),
    credentialSubject: { id: issuer, vouchVersion: "1.0", intent },
  };
}

function sampleSigner(cfg, keys, sample) {
  return sample.signer === "issuer"
    ? { did: cfg.issuerDid, key: keys.issuer }
    : { did: cfg.agentDid(sample.signer), key: keys.agents[sample.signer] };
}

/**
 * The pre-issued samples, signed for the month holding `nowMs` (valid from 5
 * minutes before the first of the month until a year after it, the same bytes
 * all month). Each is verified with the core before it is returned, and each
 * credential sample's status is read from `fixedList` and must give its
 * expected answer.
 */
export function buildSamples(core, cfg, keys, fixedList, nowMs) {
  const month = monthStart(nowMs);
  const from = month - BACKDATE_MS;
  const until = month + SAMPLE_DAYS * DAY;
  const out = {};
  for (const sample of SAMPLES) {
    const { did, key } = sampleSigner(cfg, keys, sample);
    const unsigned = credentialSkeleton(cfg, {
      id: cfg.urls.sample(sample.name),
      name: `Test sample: ${sample.name}`,
      description: `${NOTICE} ${sample.about}`,
      issuer: did,
      validFromMs: from,
      validUntilMs: until,
      intent: { action: "test", target: sample.name, resource: cfg.urls.sample(sample.name) },
    });
    if (sample.statusIndex !== undefined) unsigned.credentialStatus = statusEntry(cfg.urls.fixedList, sample.statusIndex);
    const signed = signDocument(core, unsigned, key.seed_b64, `${did}#key-1`, from);
    const verdict = JSON.parse(core.verify(JSON.stringify(signed), key.public_b64, isoSeconds(nowMs), 0));
    if (verdict.valid !== true) throw new SelfCheckError(`sample ${sample.name} does not verify`);
    if (sample.statusIndex !== undefined) {
      const status = JSON.parse(
        core.checkCredentialStatus(
          JSON.stringify(signed),
          JSON.stringify({ [fixedList.id]: fixedList }),
          keys.issuer.public_b64,
          null,
          isoSeconds(nowMs),
          0
        )
      );
      const want = sample.expect.verify === "revoked" ? "revoked" : "status_ok";
      if (status.reason !== want) throw new SelfCheckError(`sample ${sample.name} reads ${status.reason}`);
    }
    out[sample.name] = signed;
  }
  return out;
}

/** A live 72-hour credential naming one index of this week's list. */
export function liveCredential(core, cfg, keys, { id, monday, index, nowMs }) {
  const from = nowMs - BACKDATE_MS;
  const unsigned = credentialSkeleton(cfg, {
    id: `urn:uuid:${id}`,
    name: "Test live credential",
    description: `${NOTICE} Revoke it with the token handed out when it was minted.`,
    issuer: cfg.issuerDid,
    validFromMs: from,
    validUntilMs: nowMs + LIVE_CREDENTIAL_HOURS * HOUR,
    intent: { action: "test", target: "live-credential", resource: cfg.urls.mint },
  });
  unsigned.credentialStatus = statusEntry(cfg.urls.liveList(monday), index);
  return signDocument(core, unsigned, keys.issuer.seed_b64, cfg.issuerVm, from);
}

/** A freshly minted credential must verify, and `list` must read its index as clear. */
export function checkMinted(core, keys, credential, list, nowMs) {
  const verdict = JSON.parse(core.verify(JSON.stringify(credential), keys.issuer.public_b64, isoSeconds(nowMs), 0));
  const status = JSON.parse(
    core.checkCredentialStatus(
      JSON.stringify(credential),
      JSON.stringify({ [list.id]: list }),
      keys.issuer.public_b64,
      null,
      isoSeconds(nowMs),
      0
    )
  );
  if (verdict.valid !== true || status.reason !== "status_ok") {
    throw new SelfCheckError("a minted credential failed its check");
  }
}

// ---------------------------------------------------------------------------
// The index, for programs (index.json) and for people (HTML)
// ---------------------------------------------------------------------------

export function sampleCatalog(cfg) {
  return SAMPLES.map((s) => ({
    name: s.name,
    url: cfg.urls.sample(s.name),
    issuer: s.signer === "issuer" ? cfg.issuerDid : cfg.agentDid(s.signer),
    statusList: s.statusIndex !== undefined ? { url: cfg.urls.fixedList, index: String(s.statusIndex) } : null,
    expect: s.expect,
    about: s.about,
  }));
}

export function samplesIndexDocument(cfg) {
  return { notice: NOTICE, samples: sampleCatalog(cfg) };
}

export const PYTHON_SNIPPET = (cfg) => `import asyncio, json, urllib.request
import vouch
from vouch.status.registry import HTTPRevocationStore

def get(url):
    return json.load(urllib.request.urlopen(url))

base = "${cfg.base}"
good = vouch.verify(get(base + "/samples/credential-good.json"))
revoked = vouch.verify(get(base + "/samples/credential-revoked.json"))
print(good.valid, revoked.valid, revoked.reason)  # True False revoked

agent = "${cfg.agentDid("revoked")}"
print(asyncio.run(HTTPRevocationStore().is_revoked(agent)))  # True`;

export const CLI_STEPS = (cfg) => [
  "pip install vouch-protocol",
  `curl -sO ${cfg.urls.sample("credential-good")}`,
  "vouch verify credential-good.json",
  `curl -sO ${cfg.urls.sample("credential-revoked")}`,
  "vouch verify credential-revoked.json",
  `curl -s -X POST ${cfg.urls.mint}`,
];

export function indexDocument(cfg, keys, nowMs) {
  const monday = mondayName(nowMs);
  return {
    name: NAME,
    testRegistry: true,
    notice: NOTICE,
    trustByDomain: false,
    trustNote: TRUST_NOTE,
    host: cfg.host,
    issuer: {
      did: cfg.issuerDid,
      didDocument: cfg.urls.didDocument,
      verificationMethod: cfg.issuerVm,
      publicKeyMultibase: keys.issuer.multikey,
    },
    statusLists: {
      fixed: {
        url: cfg.urls.fixedList,
        revokedIndexes: FIXED_REVOKED.map(String),
        clearIndexes: FIXED_CLEAR.map(String),
        validDays: FIXED_LIST_DAYS,
        resigned: "every day at 00:00 UTC",
      },
      live: {
        pattern: cfg.urls.liveListPattern,
        current: cfg.urls.liveList(monday),
        validHours: LIVE_LIST_HOURS,
        resigned: `on every revocation and at least every ${LIVE_RESIGN_HOURS} hours`,
        servedWeeks: "this week and last week (weeks start on Monday, UTC)",
      },
    },
    didRevocations: {
      url: cfg.urls.didRevocations,
      revoked: [cfg.agentDid("revoked")],
      scheduled: [{ did: cfg.agentDid("scheduled"), effectiveFrom: isoSeconds(SCHEDULED_FROM * 1000) }],
      notRevoked: [cfg.agentDid("good")],
    },
    agents: Object.fromEntries(PREISSUED_AGENTS.map((n) => [n, { did: cfg.agentDid(n), didDocument: cfg.urls.agentDocument(n) }])),
    samples: sampleCatalog(cfg),
    api: [
      {
        method: "POST",
        url: cfg.urls.mint,
        body: "none",
        returns: `a ${LIVE_CREDENTIAL_HOURS}-hour credential on this week's live list, its index, and a revokeToken`,
        limit: `${LIMITS.mint} per hour per address (per /64 for IPv6); ${HOURLY_MINT_BUDGET} per hour and ${WEEKLY_MINT_CAP} per week in all`,
      },
      {
        method: "POST",
        url: cfg.urls.revokeCredential,
        body: { statusListCredential: "string", statusListIndex: "string", revokeToken: "string" },
        returns: "the credential's bit is set and the live list is signed again",
        limit: `${LIMITS.revoke} revocations per hour per address (per /64 for IPv6)`,
      },
    ],
    bodyLimitBytes: MAX_BODY_BYTES,
    tryIt: {
      python: PYTHON_SNIPPET(cfg),
      pythonExample: "python examples/04_enterprise/04_revocation_registry.py",
      cli: CLI_STEPS(cfg),
    },
  };
}

function esc(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const EXPECT_TEXT = {
  valid: "valid",
  revoked: "refused: revoked",
  none: "not listed",
  scheduled: "listed from 2030-01-01",
};

export function indexHtml(doc) {
  const rows = doc.samples
    .map(
      (s) => `<tr><td><a href="${esc(s.url)}">${esc(s.name)}</a></td><td>${esc(EXPECT_TEXT[s.expect.verify])}</td><td>${esc(
        EXPECT_TEXT[s.expect.didRevocation]
      )}</td><td>${esc(s.about)}</td></tr>`
    )
    .join("\n");
  const api = doc.api
    .map(
      (a) =>
        `<li><code>${esc(a.method)} ${esc(a.url)}</code><br>Body: <code>${esc(
          typeof a.body === "string" ? a.body : JSON.stringify(a.body)
        )}</code><br>${esc(a.returns)}. Limit: ${esc(a.limit)}.</li>`
    )
    .join("\n");
  const live = doc.statusLists.live;
  const fixed = doc.statusLists.fixed;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Test revocation registry</title>
<meta name="description" content="${esc(doc.notice)}">
<style>
:root { --bg: #fbfaf8; --fg: #1d1d1f; --muted: #5b5b60; --line: #e2ded8; --accent: #7c2d3a; --note: #fff4e2; --note-line: #e8c48a; --code: #f1eee9; }
@media (prefers-color-scheme: dark) { :root { --bg: #141416; --fg: #ececef; --muted: #a4a4ac; --line: #2d2d33; --accent: #e3929f; --note: #2a2116; --note-line: #6e5226; --code: #1f1f23; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 820px; margin: 0 auto; padding: 32px 16px 64px; }
h1 { font-size: 1.7rem; line-height: 1.25; margin: 16px 0 8px; }
h2 { font-size: 1.15rem; margin: 32px 0 8px; border-bottom: 1px solid var(--line); padding-bottom: 4px; }
a { color: var(--accent); }
p, li { color: var(--fg); }
.note { background: var(--note); border: 1px solid var(--note-line); border-radius: 8px; padding: 12px 14px; margin: 0; }
.muted { color: var(--muted); }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; overflow-wrap: anywhere; }
pre { background: var(--code); border-radius: 8px; padding: 12px; overflow-x: auto; white-space: pre; overflow-wrap: normal; }
.table { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 0.92rem; }
th, td { text-align: left; vertical-align: top; border-bottom: 1px solid var(--line); padding: 8px 6px; }
th { color: var(--muted); font-weight: 600; }
ul { padding-left: 20px; }
li { margin: 6px 0; }
</style>
</head>
<body>
<main>
<p class="note"><strong>Test registry.</strong> Its lists cover only the test identities on this host and never any real credential. ${esc(
    doc.trustNote
  )}</p>
<h1>${esc(doc.name)}</h1>
<p>A live place to try revocation with Vouch Protocol. Fetch a credential that is good and one that is revoked, and watch a verifier tell them apart. Mint your own credential, revoke it, and check it again.</p>
<p class="muted">The same information for programs: <a href="/index.json">/index.json</a>.</p>

<h2>Issuer</h2>
<ul>
<li>DID: <code>${esc(doc.issuer.did)}</code></li>
<li>DID document: <a href="${esc(doc.issuer.didDocument)}">${esc(doc.issuer.didDocument)}</a></li>
<li>Key: <code>${esc(doc.issuer.publicKeyMultibase)}</code></li>
</ul>

<h2>Ready-made samples</h2>
<div class="table"><table>
<thead><tr><th>Sample</th><th>vouch.verify</th><th>DID-level list</th><th>What it shows</th></tr></thead>
<tbody>
${rows}
</tbody>
</table></div>

<h2>Status lists</h2>
<ul>
<li>Fixed: <a href="${esc(fixed.url)}">${esc(fixed.url)}</a>. Indexes ${esc(fixed.revokedIndexes.join(" and "))} are revoked, indexes ${esc(
    fixed.clearIndexes.join(" and ")
  )} are clear. Signed again every day, valid ${esc(fixed.validDays)} days.</li>
<li>Live: <a href="${esc(live.current)}">${esc(live.current)}</a> holds the credentials minted this week. Signed again ${esc(
    live.resigned
  )}, valid ${esc(live.validHours)} hours. This week's and last week's lists are served.</li>
</ul>

<h2>DID-level revocation list</h2>
<p><a href="${esc(doc.didRevocations.url)}">${esc(doc.didRevocations.url)}</a> lists <code>${esc(
    doc.didRevocations.revoked[0]
  )}</code> as revoked and <code>${esc(doc.didRevocations.scheduled[0].did)}</code> as revoked from ${esc(
    doc.didRevocations.scheduled[0].effectiveFrom
  )}. <code>${esc(doc.didRevocations.notRevoked[0])}</code> is not listed. These three test agents are the only ones on this host.</p>

<h2>API</h2>
<ul>
${api}
</ul>
<p class="muted">Request bodies are JSON, at most ${esc(doc.bodyLimitBytes)} bytes. A revokeToken is shown once, when you mint, and the registry keeps only its hash.</p>

<h2>Try it from the command line</h2>
<pre>${esc(doc.tryIt.cli.join("\n"))}</pre>
<p>The first <code>vouch verify</code> prints VALID. The second prints INVALID with the reason <code>revoked</code>.</p>

<h2>Try it in Python</h2>
<pre>${esc(doc.tryIt.python)}</pre>
<p>The full walk-through, with a live credential you mint and revoke yourself, is <code>${esc(
    doc.tryIt.pythonExample
  )}</code> in the Vouch Protocol repository. It also runs offline with <code>--offline</code>.</p>
</main>
</body>
</html>
`;
}

// ---------------------------------------------------------------------------
// Tokens and input checks
// ---------------------------------------------------------------------------

/** A 128-bit revoke token, base64url. */
export function newToken() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return bytesToB64url(b);
}

export async function sha256Hex(text) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text))));
}

export function hashToken(token) {
  return sha256Hex(token);
}

/** Compare two token hashes without stopping at the first difference. */
export function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function isToken(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{22}$/.test(value);
}

/** A statusListIndex as the protocol writes it: a plain decimal string inside the list. */
export function parseIndex(value) {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,5})$/.test(value)) return null;
  const n = Number(value);
  return n < STATUS_LIST_BITS ? n : null;
}

// ---------------------------------------------------------------------------
// Clients, for the rate limits
// ---------------------------------------------------------------------------

function parseIPv4(text) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((n) => n <= 255) ? parts : null;
}

/** The eight 16-bit groups of an IPv6 address in any standard spelling, or null. */
function parseIPv6(text) {
  if (text.length > 45 || !/^[0-9a-f:.]+$/.test(text) || !text.includes(":")) return null;
  let head = text;
  let tail = [];
  if (text.includes(".")) {
    // An IPv4 address in the last 32 bits, as in ::ffff:192.0.2.1.
    const at = text.lastIndexOf(":");
    const v4 = parseIPv4(text.slice(at + 1));
    if (!v4) return null;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    head = text.slice(0, at + 1);
    if (!head.endsWith("::")) head = head.slice(0, -1);
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const groups = (part) => (part === "" ? [] : part.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)));
  const left = groups(halves[0]);
  const right = halves.length === 2 ? groups(halves[1]) : [];
  if ([...left, ...right].some(Number.isNaN)) return null;
  const known = left.length + right.length + tail.length;
  if (halves.length === 1) return known === 8 ? [...left, ...tail] : null;
  if (known > 7) return null;
  return [...left, ...new Array(8 - known).fill(0), ...right, ...tail];
}

/**
 * The client a request counts against: one IPv4 address, or one IPv6 /64
 * (an IPv4-mapped IPv6 address counts as its IPv4 address). Anything else,
 * including a missing address, shares one "unknown" client.
 */
export function clientKey(ip) {
  const text = typeof ip === "string" ? ip.trim().toLowerCase() : "";
  const v4 = parseIPv4(text);
  if (v4) return `ipv4:${v4.join(".")}`;
  const v6 = parseIPv6(text);
  if (!v6) return "unknown";
  if (v6.slice(0, 5).every((g) => g === 0) && v6[5] === 0xffff) {
    return `ipv4:${v6[6] >> 8}.${v6[6] & 255}.${v6[7] >> 8}.${v6[7] & 255}`;
  }
  return `ipv6:${v6
    .slice(0, 4)
    .map((g) => g.toString(16))
    .join(":")}::/64`;
}

/**
 * The name of the Durable Object that counts one client's requests: an HMAC
 * of the client keyed from the Worker secret, so the address cannot be read
 * back from it (the IPv4 space is small enough to try every address against a
 * plain hash).
 */
export async function rateObjectName(keys, ip) {
  const mac = await crypto.subtle.sign("HMAC", keys.rate, encoder.encode(clientKey(ip)));
  return `rate:${hex(new Uint8Array(mac)).slice(0, 32)}`;
}
