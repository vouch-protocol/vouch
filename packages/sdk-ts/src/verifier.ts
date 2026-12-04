/**
 * Vouch Protocol Verifier (TypeScript).
 *
 * Verifies W3C Verifiable Credentials with Data Integrity proofs
 * (eddsa-jcs-2022, and the post-quantum proof set) via
 * `Verifier.verify(credential, ...)`, the one-line `verify(credential)` and
 * `verifier.checkVouchCredential(credential)` (Specification §8). Mirrors
 * `vouch/verifier.py`, the Python reference, check for check.
 *
 * A verdict of "valid" always means a signature was checked. When no key is
 * handed over, the verifier finds the issuer's key itself: a did:key carries
 * it in the identifier, and a did:web or did:webvh issuer's key is read from
 * its DID document (for did:webvh, the latest state of its verified log),
 * where it must be listed for assertions. When the key cannot be
 * found the answer is "not valid" ("no key to check the signature with").
 * Checking only the structure and dates of a credential is a separate, plainly
 * named call: {@link Verifier.checkStructureOnly}.
 *
 * The order of the checks, the same on every path:
 *
 *   1. the credential's shape: contexts, types, issuer, vouchVersion, intent
 *      and its resource, the validity window, and every proof's type,
 *      cryptosuite, purpose and verificationMethod;
 *   2. for a delegation chain, the encoded-size guard (1 MiB), the trusted
 *      starting points (trusted roots), and that every grant is bound to the
 *      grant before it, before any signature is checked;
 *   3. the delegation chain's grants, from the trusted root down: each DID in
 *      the chain is resolved only after the grant that names it has verified;
 *   4. the issuer's keys, then the proof (or both proofs of a proof set);
 *   5. the credential's status (credentialStatus), on by default;
 *   6. replay, when a replay store is given.
 */

import * as crypto from 'crypto';

import { capabilityView, chainBudgetExceeded, firstBroaderStep } from './attenuation';
import { PARENT_GRANT_DIGEST, bindingFieldsProblem, chainBindingProblem } from './grant-chain';
import {
  CRYPTOSUITE_ID,
  ed25519PublicKeyFromRaw,
  ed25519RawPublicKey,
  isStrictEd25519PublicKeyObject,
  PROOF_TYPE,
  verifyProof,
} from './data-integrity';
import {
  HYBRID_CRYPTOSUITE_ID,
  hybridVerificationMethodPair,
  MLDSA44_CRYPTOSUITE_ID,
  MLDSA44_LEGACY_CRYPTOSUITE_ID,
  verifyDualProof,
  verifyHybridProof,
} from './data-integrity-hybrid';
import {
  ed25519KeyFromDidKey,
  ed25519KeyFromDocument,
  mldsa44KeyFromDocument,
  publishesMlDsa44Key,
  resolveDidWebDocument,
} from './did-resolve';
import {
  DEFAULT_WEBVH_RECORD,
  DID_WEBVH_ACCEPT,
  isDidWebvh,
  resolveDidWebvhForVerifier,
  type DidLogFetcher,
  type VersionRecord,
} from './did-webvh';
import { decode as decodeMultikey } from './multikey';
import { nestingTooDeep, pyPrefix } from './pycompat';
import { MemoryReplayStore, replayExpiryMs, replayKey, type ReplayStore } from './replay';
import type { JsonFetcher } from './safe-fetch';
import { MAX_JSON_DEPTH, safeFetchBytes, safeFetchJson, DEFAULT_FETCH_MAX_BYTES } from './safe-fetch';
import { checkCredentialStatus, MAX_STATUS_LIST_BYTES, type StatusKeyResolver } from './status-list';
import {
  checkClockSkew,
  isProtocolTime,
  ProtocolTimeError,
  resolveNowNs,
  tryParseProtocolTimeNs,
  windowState,
} from './timefmt';
import { normalizeRoot } from './trusted-roots';
import type { CredentialPassport, CredentialVerificationResult, JWKKey, VerifierConfig } from './types';
import type { DelegationLink, Intent, VouchCredential } from './vc';

/** A public key in any form `Verifier.verify` accepts. */
export type PublicKeyInput = crypto.KeyObject | string | Record<string, unknown>;

/** Every vouchVersion this codebase has issued. */
export const SUPPORTED_VOUCH_VERSIONS: readonly string[] = ['1.0'];
/** The Verifiable Credentials 2.0 context, which comes first in @context. */
const VC_CONTEXT_V2 = 'https://www.w3.org/ns/credentials/v2';
/** The types every Vouch Credential carries. */
const REQUIRED_TYPES = ['VerifiableCredential', 'VouchCredential'];
/** Largest encoded delegation chain (compact JSON, UTF-8) a verifier looks at. */
export const MAX_CHAIN_BYTES = 1024 * 1024;

/** The refusal when the issuer's key cannot be established. */
export const REASON_NO_KEY = 'no key to check the signature with';
/**
 * The refusal when a chained credential arrives and no trusted roots are known.
 * A refusal names the chain's starting point in place of "<root DID>" (see
 * {@link untrustedRootReason}).
 */
export const REASON_UNTRUSTED_START =
  "the chain's starting point is not trusted: run `vouch trust <root DID>`";
/** The refusal when the chain starts somewhere the trusted roots do not name. */
export const REASON_START_NOT_LISTED =
  "the chain's starting point is not trusted: run `vouch trust <root DID>` " +
  '(it is not one of the trusted roots)';
const ROOT_PLACEHOLDER = '<root DID>';
// A DID shown as it is in a refusal: plain characters only, and not too long.
const SHOWABLE_DID = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}$/;

/**
 * The refusal for a delegation chain whose starting point is not trusted. It
 * names the chain's starting point (the first grant's issuer) in the
 * `vouch trust` command that trusts it, when that is a DID made of plain
 * characters; otherwise it says `<root DID>`.
 *
 * @param root the issuer of the chain's first link, as the credential states it
 * @param rootsGiven true when trusted roots were known but did not name it
 */
export function untrustedRootReason(root: unknown, rootsGiven: boolean): string {
  const template = rootsGiven ? REASON_START_NOT_LISTED : REASON_UNTRUSTED_START;
  return typeof root === 'string' && SHOWABLE_DID.test(root)
    ? template.replace(ROOT_PLACEHOLDER, root)
    : template;
}

/** The issuer the chain's first link names, when it names one. */
function chainRoot(chain: unknown[]): unknown {
  const first = chain.length ? chain[0] : null;
  return first && typeof first === 'object' && !Array.isArray(first)
    ? (first as Record<string, unknown>).issuer
    : undefined;
}
export const REASON_BUDGET = 'verifier_budget_exceeded';

const MLDSA_SUITES = [MLDSA44_CRYPTOSUITE_ID, MLDSA44_LEGACY_CRYPTOSUITE_ID];

/**
 * The refusal when the caller pins the issuer's public key, the credential
 * carries a post-quantum proof, and no ML-DSA-44 key was given.
 */
export const MISSING_MLDSA_KEY =
  'missing ML-DSA-44 key: this credential carries an ML-DSA-44 post-quantum proof; ' +
  "pass options.mldsa44PublicKey or publish the key in the issuer's DID document " +
  '(a did:key encodes only the Ed25519 key)';

/** Options for verification. Every one is optional. */
export interface VerifyOptions {
  /** Resolves the Ed25519 key of a delegation grant issuer by DID. did:key always resolves offline. */
  keyResolver?: (did: string) => PublicKeyInput | null | undefined | Promise<PublicKeyInput | null | undefined>;
  /** Resolves the ML-DSA-44 key (1312 bytes or a Multikey) of a delegation grant issuer. */
  mldsa44KeyResolver?: (
    did: string
  ) => Uint8Array | string | null | undefined | Promise<Uint8Array | string | null | undefined>;
  /**
   * The trusted starting points of a delegation chain: a list of DIDs (a bare
   * domain means its did:web, so `yourcompany.com` is
   * `did:web:yourcompany.com`; a did:webvh root is always the exact DID), or a
   * `{did: key}` map whose keys are also used for those issuers. When
   * omitted there are none: a credential carrying a chain is then refused; a
   * credential with no chain needs none.
   */
  trustedRoots?: Record<string, PublicKeyInput> | string[];
  /** Evaluation time (default: now). A Date, or a protocol-time string with an offset. */
  now?: Date | string;
  /**
   * The issuer's ML-DSA-44 public key (raw 1312 bytes or a Multikey string).
   * Needed to verify a post-quantum proof; supplying it also requires one.
   */
  mldsa44PublicKey?: Uint8Array | string;
  /** Require the post-quantum proof on the credential and on every delegation grant. */
  requirePostQuantum?: boolean;
  /** When given, intent.resource must equal it. */
  expectedResource?: string;
  /** Fetch did:web DID documents and did:webvh logs for keys (default true). */
  allowDidResolution?: boolean;
  /** Fetcher for did:web DID documents (default: https only, no redirects, 10 s, 1 MiB). */
  fetchDidDocument?: JsonFetcher;
  /**
   * Fetcher for did:webvh logs, returning the raw `did.jsonl` bytes (default:
   * https only, no redirects, 10 s, 1 MiB; for `checkVouchCredential`, the
   * verifier's own `fetchDidLog` when it has one). The log is verified in full
   * either way and its latest state is the DID document. A state read over the
   * default fetch is reused for up to five minutes (never longer than the log's
   * ttl); logs from a fetcher of your own are checked every time.
   */
  fetchDidLog?: DidLogFetcher;
  /**
   * The record of the highest version seen of each did:webvh issuer, so a log
   * served later rolled back or forked is refused. By default the
   * process-wide {@link DEFAULT_WEBVH_RECORD} (for `checkVouchCredential`, the
   * verifier's own setting); pass your own (anything with `get` and `put`, a
   * shared store for several servers) or `false` to keep none. Every
   * did:webvh trusted root is pinned in a record that can pin, so it is never
   * forgotten.
   */
  didWebvhRecord?: VersionRecord | boolean | null;
  /** Check credentialStatus when present (default true). Off means a revoked credential still verifies. */
  checkStatus?: boolean;
  /** Fetcher for status list credentials (default: https only, no redirects, 10 s, 5 MiB). */
  fetchStatusList?: JsonFetcher;
  /**
   * Where accepted short-lived credentials are remembered, so each one is
   * accepted once (a credential valid for longer than the replay window is
   * shown many times and not tracked). On by default: `verify()` and the
   * static `Verifier.verify` share one in-memory store, and each `Verifier`
   * instance keeps its own. Pass a shared store (for example Redis) when
   * several servers verify, or `false` to turn replay protection off.
   */
  replayStore?: ReplayStore | false | null;
  /** The most links a delegation chain may have. There is no fixed depth limit. */
  maxDepth?: number;
  /**
   * Single use applies to credentials valid for at most this many seconds
   * (default 12 hours), so the store never keeps an entry longer. A credential
   * with a longer window (a badge, a certificate) is meant to be shown many
   * times: it is neither tracked nor refused.
   */
  maxReplayWindowSeconds?: number;
  /**
   * The most time one verification may spend fetching DID documents and status
   * lists, in milliseconds (default 20 000). Each fetch also has its own
   * 10 second deadline.
   */
  maxFetchMs?: number;
}

/** Default longest validity window accepted with a replay store: 12 hours. */
export const DEFAULT_MAX_REPLAY_WINDOW_SECONDS = 12 * 3600;
/** Default total fetch time for one verification. */
export const DEFAULT_MAX_FETCH_MS = 20_000;
const PER_FETCH_MS = 10_000;

// (No refusal for long windows: a credential valid for longer than the replay
// window is not tracked, since long-lived credentials are meant to be shown
// many times.)
/** The refusal for a credential presented a second time. */
export const REASON_REPLAYED = 'this credential was already used';
/** The refusal when the public key given is not the key a did:key issuer encodes (or the DID does not decode). */
export const REASON_KEY_NOT_DID_KEY = "the public key given is not the did:key issuer's key";

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : null;
}

/** The store `verify()` and the static `Verifier.verify` share by default. */
const MODULE_REPLAY_STORE = new MemoryReplayStore();

/** The in-memory replay store `verify()` and the static `Verifier.verify` use by default. */
export function defaultReplayStore(): ReplayStore {
  return MODULE_REPLAY_STORE;
}

/**
 * The store a call uses: undefined or null means the default, `false` turns
 * replay protection off, and anything else must be a replay store.
 *
 * @throws TypeError any other value (so `0`, `""` or a typo never turns it off).
 */
export function chooseReplayStore(given: unknown, fallback: ReplayStore = MODULE_REPLAY_STORE): ReplayStore | false {
  if (given === undefined || given === null) return fallback;
  if (given === false) return false;
  if (typeof given === 'object' && typeof (given as ReplayStore).checkAndMark === 'function') {
    return given as ReplayStore;
  }
  throw new TypeError('replayStore must be a replay store, or false to turn replay protection off');
}

/** The refusal from {@link rememberOnce} when a credential's validity window cannot be read. */
export const REASON_WINDOW_MALFORMED = 'validity window is malformed';

/**
 * Mark a credential that has passed every other check as used, for flows that
 * verify it in several steps (a fleet chain, an identity chain), with the
 * verifier's rules: the same key, and single use only for a window of 12 hours
 * or less. Null when it may be accepted, otherwise the refusal.
 */
export async function rememberOnce(
  store: ReplayStore,
  credential: Record<string, unknown>,
  issuer: string,
  clockSkew: number
): Promise<string | null> {
  const from = tryParseProtocolTimeNs(credential.validFrom);
  const until = tryParseProtocolTimeNs(credential.validUntil);
  if (from === null || until === null) return REASON_WINDOW_MALFORMED;
  if (until - from > BigInt(DEFAULT_MAX_REPLAY_WINDOW_SECONDS) * 1_000_000_000n) return null;
  let first: boolean;
  try {
    first = await store.checkAndMark(
      replayKey(issuer, parentProofBinding(credential)),
      replayExpiryMs(credential.validUntil as string, clockSkew),
      Date.now()
    );
  } catch {
    return 'the replay store could not answer';
  }
  return first ? null : REASON_REPLAYED;
}

function refuse(error: string): CredentialVerificationResult {
  return { isValid: false, passport: null, error };
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

interface Keys {
  ed25519: crypto.KeyObject | null;
  mldsa44: Uint8Array | null;
  publishesMlDsa44: boolean;
  /** Set when a key the caller supplied cannot be used: refuse, never fall back. */
  problem?: string;
}

/** One total deadline for every fetch a verification makes. */
class FetchBudget {
  private readonly deadline: number;

  constructor(maxMs: number) {
    if (!Number.isFinite(maxMs) || maxMs <= 0) throw new TypeError('maxFetchMs must be a positive number');
    this.deadline = Date.now() + maxMs;
  }

  remaining(): number {
    return Math.min(PER_FETCH_MS, this.deadline - Date.now());
  }

  /** Wrap a fetcher so it never runs past the budget. */
  wrap(fetcher: JsonFetcher | undefined, maxBytes: number): JsonFetcher {
    return async (url: string) => {
      const left = this.remaining();
      if (left <= 0) throw new Error('the fetch time for this verification is used up');
      if (!fetcher) return safeFetchJson(url, { timeoutMs: left, maxBytes });
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          fetcher(url),
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('the fetch took too long')), left);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    };
  }

  /** Wrap a did:webvh log fetcher (raw bytes) so it never runs past the budget. */
  wrapBytes(fetcher: DidLogFetcher | undefined, maxBytes: number): DidLogFetcher {
    return async (url: string) => {
      const left = this.remaining();
      if (left <= 0) throw new Error('the fetch time for this verification is used up');
      if (!fetcher) return safeFetchBytes(url, { timeoutMs: left, maxBytes, accept: DID_WEBVH_ACCEPT });
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          fetcher(url),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error('the fetch took too long')), left);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    };
  }
}

/**
 * True for the methods whose keys come from a fetched DID document: did:web
 * and did:webvh. Each prefix keeps its trailing colon, so a did:webvh DID never
 * takes the did:web path.
 */
function hasDidDocument(did: string): boolean {
  return did.startsWith('did:web:') || isDidWebvh(did);
}

function sameEd25519Key(a: crypto.KeyObject, b: crypto.KeyObject): boolean {
  const x = ed25519RawPublicKey(a);
  const y = ed25519RawPublicKey(b);
  return !!x && !!y && Buffer.from(x).equals(Buffer.from(y));
}

/**
 * A key the caller supplied for `did`, checked: it must be usable, and for a
 * did:key it must be the key the DID encodes.
 */
function checkSuppliedKey(did: string, supplied: PublicKeyInput): { key: crypto.KeyObject | null; problem?: string } {
  // A key the caller named for this DID is the only one used for it, even when
  // it turns out to be unusable or is not the key a did:key encodes: then
  // there is no key (no fallback to the DID itself).
  const key = coerceEd25519PublicKey(supplied);
  if (!key) return { key: null, problem: REASON_NO_KEY };
  if (did.startsWith('did:key:')) {
    let own: crypto.KeyObject;
    try {
      own = ed25519KeyFromDidKey(did);
    } catch {
      return { key: null, problem: REASON_NO_KEY };
    }
    if (!sameEd25519Key(key, own)) return { key: null, problem: REASON_NO_KEY };
  }
  return { key };
}

/**
 * The did:webvh version record one verification uses: the process-wide
 * {@link DEFAULT_WEBVH_RECORD} for undefined, null or true, no record for
 * false, else the caller's own (anything with `get` and `put`).
 *
 * @throws TypeError `choice` is none of these.
 */
function webvhRecord(choice: unknown): VersionRecord | null {
  if (choice === undefined || choice === null || choice === true) return DEFAULT_WEBVH_RECORD;
  if (choice === false) return null;
  const o = choice as Partial<VersionRecord> | null;
  if (
    (typeof choice === 'object' || typeof choice === 'function') &&
    typeof o?.get === 'function' &&
    typeof o?.put === 'function'
  ) {
    return choice as VersionRecord;
  }
  throw new TypeError('didWebvhRecord must have get and put methods, or be false');
}

/**
 * The caller's did:webvh log fetcher, or undefined.
 *
 * @throws TypeError `fetcher` is not a function.
 */
function logFetcher(fetcher: unknown): DidLogFetcher | undefined {
  if (fetcher === undefined || fetcher === null) return undefined;
  if (typeof fetcher !== 'function') {
    throw new TypeError('fetchDidLog must be a function that takes a URL and returns bytes');
  }
  return fetcher as DidLogFetcher;
}

/** How one verification reads did:webvh logs. */
interface WebvhSettings {
  /** The record of the highest version seen, or null for none. */
  record: VersionRecord | null;
  /** The caller's log fetcher; undefined means the built-in HTTPS fetch. */
  fetchLog: DidLogFetcher | undefined;
}

/**
 * Finds a signer's keys for one verification: the caller's trusted keys, then
 * the caller's resolver, then the DID itself (did:key offline, did:web through
 * its DID document, did:webvh through the latest state of its verified log).
 *
 * Fetching DID documents shares the verification's time budget: once it is
 * spent, a DID that still needs fetching has no key. A did:webvh log is
 * checked against the settings' version record and fetched with the caller's
 * fetcher when one is given.
 */
class KeySource {
  readonly trusted: Map<string, PublicKeyInput>;
  private readonly documents = new Map<string, Promise<Obj | null>>();
  private readonly fetchDoc: JsonFetcher;
  private readonly fetchLog: DidLogFetcher;

  constructor(
    trusted: Map<string, PublicKeyInput> | null,
    private readonly resolver: VerifyOptions['keyResolver'],
    private readonly mlResolver: VerifyOptions['mldsa44KeyResolver'],
    private readonly allowResolution: boolean,
    fetchDidDocument: JsonFetcher | undefined,
    private readonly budget: FetchBudget,
    private readonly webvh: WebvhSettings
  ) {
    this.trusted = new Map(trusted ?? []);
    this.fetchDoc = budget.wrap(fetchDidDocument, DEFAULT_FETCH_MAX_BYTES);
    this.fetchLog = budget.wrapBytes(webvh.fetchLog, DEFAULT_FETCH_MAX_BYTES);
  }

  /**
   * Keep the did:webvh trusted roots in the version record for good, when
   * the record can pin (see `MemoryVersionRecord.pin`).
   */
  async pinRoots(rootDids: string[] | null): Promise<void> {
    const record = this.webvh.record;
    if (!record || typeof record.pin !== 'function') return;
    for (const did of rootDids ?? []) {
      if (typeof did === 'string' && isDidWebvh(did)) await record.pin(did);
    }
  }

  /**
   * The DID document of a did:web DID, or the latest state of a did:webvh
   * DID's verified log (a deactivated DID has none). Null when it cannot be
   * found or is refused, or when the fetch time is spent.
   */
  private document(did: string): Promise<Obj | null> {
    let doc = this.documents.get(did);
    if (!doc) {
      const remaining = this.budget.remaining();
      if (remaining <= 0) return Promise.resolve(null);
      const found = isDidWebvh(did)
        ? resolveDidWebvhForVerifier(did, {
            timeoutMs: remaining,
            record: this.webvh.record,
            fetch: this.fetchLog,
            keep: this.webvh.fetchLog === undefined,
          }).then((resolution) => resolution.document)
        : resolveDidWebDocument(did, this.fetchDoc);
      doc = found.catch(() => null);
      this.documents.set(did, doc);
    }
    return doc;
  }

  /**
   * The signer's keys: a key pinned in the trusted map, else the resolver's
   * answer, else the DID itself. A key the caller supplied that cannot be used,
   * or that is not the key a did:key encodes, is a refusal (`problem`), never
   * a reason to look elsewhere.
   */
  async keys(did: string, edVm: string | null, mlVm: string | null): Promise<Keys> {
    const found: Keys = { ed25519: null, mldsa44: null, publishesMlDsa44: false };
    let supplied: PublicKeyInput | null | undefined;
    if (this.trusted.has(did)) {
      supplied = this.trusted.get(did);
    } else if (this.resolver) {
      try {
        supplied = await this.resolver(did);
      } catch {
        supplied = null;
      }
    }
    if (this.mlResolver) {
      let ml: Uint8Array | string | null | undefined = null;
      try {
        ml = await this.mlResolver(did);
      } catch {
        ml = null;
      }
      if (ml !== null && ml !== undefined) found.mldsa44 = coerceMLDSA44PublicKey(ml);
    }
    if (supplied !== null && supplied !== undefined) {
      const checked = checkSuppliedKey(did, supplied);
      if (checked.problem) found.problem = checked.problem;
      found.ed25519 = checked.key;
      return found;
    }
    if (did.startsWith('did:key:')) {
      try {
        found.ed25519 = ed25519KeyFromDidKey(did);
      } catch {
        found.ed25519 = null;
      }
      return found;
    }
    if (hasDidDocument(did) && this.allowResolution) {
      const doc = await this.document(did);
      if (!doc || doc.id !== did) return found;
      found.publishesMlDsa44 = publishesMlDsa44Key(doc, did);
      if (edVm !== null) {
        try {
          found.ed25519 = ed25519KeyFromDocument(doc, did, edVm);
        } catch {
          found.ed25519 = null;
        }
      }
      if (mlVm !== null && found.mldsa44 === null) {
        try {
          found.mldsa44 = mldsa44KeyFromDocument(doc, did, mlVm);
        } catch {
          found.mldsa44 = null;
        }
      }
    }
    return found;
  }
}

function coerceMLDSA44PublicKey(key: Uint8Array | string): Uint8Array | null {
  if (key instanceof Uint8Array) return key.length === 1312 ? key : null;
  if (typeof key === 'string' && key.startsWith('z')) {
    try {
      const { algorithm, rawKey } = decodeMultikey(key);
      return algorithm === 'ML-DSA-44' ? rawKey : null;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Accept a KeyObject, a Multikey string, or a JWK (object or JSON text). Every
 * form is checked with the strict Ed25519 rules: a key that is not canonical,
 * not on the curve or of small order is refused (null).
 */
function coerceEd25519PublicKey(publicKey: PublicKeyInput): crypto.KeyObject | null {
  if (publicKey instanceof crypto.KeyObject) {
    return isStrictEd25519PublicKeyObject(publicKey)
      ? publicKey.type === 'public'
        ? publicKey
        : crypto.createPublicKey(publicKey)
      : null;
  }
  if (typeof publicKey === 'string' && publicKey.startsWith('z')) {
    try {
      const { algorithm, rawKey } = decodeMultikey(publicKey);
      return algorithm === 'Ed25519' ? ed25519PublicKeyFromRaw(rawKey) : null;
    } catch {
      return null;
    }
  }
  let jwk: Obj | null = null;
  if (typeof publicKey === 'string') {
    try {
      jwk = asObj(JSON.parse(publicKey));
    } catch {
      return null;
    }
  } else {
    jwk = asObj(publicKey);
  }
  if (jwk && jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string') {
    const x = jwk.x;
    if (!/^[A-Za-z0-9_-]+$/.test(x)) return null;
    const raw = new Uint8Array(Buffer.from(x, 'base64url'));
    if (Buffer.from(raw).toString('base64url') !== x) return null;
    try {
      return ed25519PublicKeyFromRaw(raw);
    } catch {
      return null;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Reading a credential's shape
// ---------------------------------------------------------------------------

interface Proofs {
  kind: 'single' | 'composite' | 'set';
  eddsa?: Obj;
  mldsa?: Obj;
  composite?: Obj;
}

function edVm(p: Proofs): string | null {
  const proof = p.eddsa ?? p.composite;
  return proof && typeof proof.verificationMethod === 'string' ? proof.verificationMethod : null;
}

function mlVm(p: Proofs): string | null {
  if (p.mldsa) return typeof p.mldsa.verificationMethod === 'string' ? p.mldsa.verificationMethod : null;
  if (p.composite) return hybridVerificationMethodPair(p.composite.verificationMethod as string).mldsa44;
  return null;
}

function replayProofValue(p: Proofs): string {
  const proof = p.eddsa ?? p.composite;
  return proof ? (proof.proofValue as string) : '';
}

/** The issuer DID: a string, or the `id` of an issuer object. */
function issuerDid(credential: Obj): string | null {
  let issuer = credential.issuer;
  const o = asObj(issuer);
  if (o) issuer = o.id;
  return typeof issuer === 'string' && issuer.startsWith('did:') && issuer.length > 4 ? issuer : null;
}

function proofProblem(proof: unknown, issuer: string, nowNs: bigint, skew: number): string | null {
  const p = asObj(proof);
  if (!p) return 'a proof is not an object';
  if (p.type !== PROOF_TYPE) return 'a proof is not a DataIntegrityProof';
  const suite = p.cryptosuite;
  if (suite !== CRYPTOSUITE_ID && suite !== HYBRID_CRYPTOSUITE_ID && !MLDSA_SUITES.includes(suite as string)) {
    return 'a proof uses an unsupported cryptosuite';
  }
  if (p.proofPurpose !== 'assertionMethod') return "a proof's purpose is not assertionMethod";
  const vm = p.verificationMethod;
  if (typeof vm !== 'string' || vm.split('#')[0] !== issuer) {
    return "a proof's verificationMethod does not belong to the issuer";
  }
  if (typeof p.proofValue !== 'string' || !p.proofValue) return 'a proof has no proofValue';
  // created must be a protocol time; expires, when present, must not have
  // passed (the credential's own window decides everything else).
  if (Object.prototype.hasOwnProperty.call(p, 'created') && !isProtocolTime(p.created)) {
    return "a proof's created is not a valid time";
  }
  if (Object.prototype.hasOwnProperty.call(p, 'expires')) {
    if (p.expires === null) return "a proof's expires is not a valid time";
    let state: string;
    try {
      state = windowState(nowNs, null, p.expires, skew);
    } catch {
      return "a proof's expires is not a valid time";
    }
    if (state !== 'ok') return 'a proof expired';
  }
  return null;
}

function readProofs(cred: Obj, issuer: string, nowNs: bigint, skew: number): Proofs | string {
  const raw = cred.proof;
  const single = asObj(raw);
  if (single) {
    const problem = proofProblem(single, issuer, nowNs, skew);
    if (problem) return problem;
    if (single.cryptosuite === CRYPTOSUITE_ID) return { kind: 'single', eddsa: single };
    if (single.cryptosuite === HYBRID_CRYPTOSUITE_ID) return { kind: 'composite', composite: single };
    return 'an ML-DSA-44 proof needs its eddsa-jcs-2022 partner in a proof set';
  }
  if (Array.isArray(raw)) {
    for (const proof of raw) {
      const problem = proofProblem(proof, issuer, nowNs, skew);
      if (problem) return problem;
    }
    const suites = (raw as Obj[])
      .map((p) => (MLDSA_SUITES.includes(p.cryptosuite as string) ? 'mldsa' : String(p.cryptosuite)))
      .sort();
    if (suites.length !== 2 || suites[0] !== CRYPTOSUITE_ID || suites[1] !== 'mldsa') {
      return 'a proof set must be one eddsa-jcs-2022 proof and one mldsa44-jcs-2024 proof';
    }
    const eddsa = (raw as Obj[]).find((p) => p.cryptosuite === CRYPTOSUITE_ID)!;
    const mldsa = (raw as Obj[]).find((p) => MLDSA_SUITES.includes(p.cryptosuite as string))!;
    return { kind: 'set', eddsa, mldsa };
  }
  return 'the credential has no proof';
}

/**
 * The first rule of a Vouch Credential's shape that `cred` breaks.
 *
 * The last rule is the credential's own binding fields
 * (`bindingFieldsProblem`): a `parentGrantDigest` that is not a string, a
 * `delegationChain` that is not a list, or a digest together with a non-empty
 * `delegationChain` is `malformed_delegation`. A sub-grant with a string digest
 * and no chain passes; its digest is in the passport (`parentGrantDigest`).
 */
function structureProblem(
  cred: Obj,
  nowNs: bigint,
  skew: number,
  expectedResource: string | undefined
): string | null {
  const context = cred['@context'];
  if (!Array.isArray(context) || context.length === 0 || context[0] !== VC_CONTEXT_V2) {
    return "the credential's @context does not start with the VC 2.0 context";
  }
  const types = cred.type;
  if (!Array.isArray(types) || !REQUIRED_TYPES.every((t) => types.includes(t))) {
    return "the credential's type must include VerifiableCredential and VouchCredential";
  }
  if (issuerDid(cred) === null) return "the credential's issuer is not a DID";
  const subject = asObj(cred.credentialSubject);
  if (!subject) return 'credentialSubject is not an object';
  if (!SUPPORTED_VOUCH_VERSIONS.includes(subject.vouchVersion as string)) {
    return 'credentialSubject.vouchVersion is missing or not supported';
  }
  const intent = asObj(subject.intent);
  if (!intent) return 'credentialSubject.intent is not an object';
  const resource = intent.resource;
  // A non-empty string naming the resource; relative names such as
  // "reports/q3.txt" are fine.
  if (typeof resource !== 'string' || resource.length === 0) {
    return 'intent.resource is missing or is not a non-empty string';
  }
  if (expectedResource !== undefined && resource !== expectedResource) {
    return 'intent.resource is not the expected resource';
  }
  // Both bounds are required: a null bound would read as an open window.
  if (cred.validFrom === undefined || cred.validFrom === null || cred.validUntil === undefined || cred.validUntil === null) {
    return 'the credential has no validity window';
  }
  let state: string;
  try {
    state = windowState(nowNs, cred.validFrom, cred.validUntil, skew);
  } catch {
    return "the credential's validity window is not valid times";
  }
  if (state === 'inverted') return "the credential's validity window ends before it starts";
  if (state === 'expired') return 'the credential expired';
  if (state === 'not_yet_valid') return 'the credential is not yet valid';
  // The credential's own binding fields: a present delegationChain is a list
  // and a present parentGrantDigest is a string (null, {}, "", 0 or false is
  // malformed, never absent, D29), and a credential never carries a digest
  // together with a non-empty delegationChain.
  return bindingFieldsProblem(subject);
}

function parseCredential(credential: unknown): Obj | null {
  if (typeof credential === 'string') {
    if (nestingTooDeep(credential, MAX_JSON_DEPTH)) return null;
    try {
      return asObj(JSON.parse(credential));
    } catch {
      return null;
    }
  }
  return asObj(credential);
}

function chainOf(cred: Obj): unknown[] | null {
  const subject = asObj(cred.credentialSubject);
  const chain = subject ? subject.delegationChain : undefined;
  return Array.isArray(chain) && chain.length > 0 ? chain : null;
}

/**
 * `{did: key}` -> [keys, dids]; `[did, ...]` / `did` -> [empty, dids]; undefined -> [empty, null].
 * A bare domain means its did:web identifier.
 *
 * @throws TypeError the value is not a map or a list of strings.
 * @throws TrustedRootError an entry is not a DID or a domain name.
 */
function normalizeTrustedRoots(
  roots: VerifyOptions['trustedRoots'] | string | undefined | null
): [Map<string, PublicKeyInput>, string[] | null] {
  if (roots === undefined || roots === null) return [new Map(), null];
  if (typeof roots === 'string') return [new Map(), [normalizeRoot(roots)]];
  if (Array.isArray(roots)) {
    const dids: string[] = [];
    for (const did of roots) {
      if (typeof did !== 'string') throw new TypeError('trustedRoots must be a list of DIDs (strings)');
      dids.push(normalizeRoot(did));
    }
    return [new Map(), dids];
  }
  if (typeof roots === 'object') {
    const keys = new Map<string, PublicKeyInput>();
    for (const [did, key] of Object.entries(roots)) keys.set(normalizeRoot(did), key);
    return [keys, [...keys.keys()]];
  }
  throw new TypeError('trustedRoots must be a {did: key} map or a list of DIDs');
}

/** The caller's trusted roots. */
function resolveRoots(roots: VerifyOptions['trustedRoots']): [Map<string, PublicKeyInput>, string[] | null] {
  const [keys, dids] = normalizeTrustedRoots(roots);
  // Only the roots the caller names count: a verifier never reads the
  // environment or a personal list.
  return [keys, dids];
}

// ---------------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------------

/** Options for {@link Verifier.checkStructureOnly}. */
export interface StructureOnlyOptions {
  now?: Date | string;
  clockSkewSeconds?: number;
  expectedResource?: string;
}

export class Verifier {
  private trustedRootsRaw: Map<string, crypto.KeyObject>;
  private clockSkew: number;
  /** This verifier's did:webvh version record setting (undefined: the default record). */
  private readonly didWebvhRecord: VersionRecord | boolean | undefined;
  /** This verifier's did:webvh log fetcher (undefined: the built-in HTTPS fetch). */
  private readonly fetchDidLog: DidLogFetcher | undefined;
  /** This verifier's own replay store (on by default). */
  readonly replayStore: ReplayStore;

  /**
   * @param config.trustedRoots DIDs (or bare domains, short for their did:web)
   *   and their public keys. These keys are used for those issuers, and these
   *   DIDs are the trusted starting points of delegation chains.
   * @param config.clockSkewSeconds 0 to 120 (default 30).
   * @param config.didWebvhRecord The record of the highest version seen of
   *   each did:webvh issuer: by default {@link DEFAULT_WEBVH_RECORD}, or your
   *   own (anything with `get` and `put`), or `false` for none. A call's own
   *   `didWebvhRecord` option replaces it for that call.
   * @param config.fetchDidLog Optional `url -> bytes` that gets did:webvh logs
   *   instead of the built-in HTTPS fetch (a local copy, your own cache). The
   *   log is checked in full either way.
   * @throws ProtocolTimeError the clock skew is outside 0 to 120 seconds.
   * @throws TypeError `didWebvhRecord` or `fetchDidLog` is not usable.
   */
  constructor(config: VerifierConfig = {}) {
    this.trustedRootsRaw = new Map();
    this.clockSkew = checkClockSkew(config.clockSkewSeconds ?? 30);
    webvhRecord(config.didWebvhRecord); // a bad choice fails here, not per credential
    this.didWebvhRecord = config.didWebvhRecord ?? undefined;
    this.fetchDidLog = logFetcher(config.fetchDidLog);
    this.replayStore = new MemoryReplayStore();

    if (config.trustedRoots) {
      for (const [did, key] of Object.entries(config.trustedRoots)) {
        this.addTrustedRoot(did, key);
      }
    }
  }

  /** Add a trusted DID (or bare domain) and its public key. */
  addTrustedRoot(did: string, publicKey: string | JWKKey | Record<string, unknown>): void {
    const jwk = typeof publicKey === 'string' ? JSON.parse(publicKey) : publicKey;
    const key = coerceEd25519PublicKey(jwk as Record<string, unknown>);
    if (!key) throw new Error('Invalid trusted root key: not a usable Ed25519 public key');
    this.trustedRootsRaw.set(normalizeRoot(did), key);
  }

  /**
   * Check a credential's shape and dates WITHOUT checking any signature.
   *
   * This never says who made the credential: anyone can write one that
   * passes. Use it to reject junk early or to show a credential, never to
   * trust one. It returns no passport.
   */
  static checkStructureOnly(
    credential: VouchCredential | Record<string, unknown> | string,
    opts: StructureOnlyOptions = {}
  ): CredentialVerificationResult {
    const nowNs = resolveNowNs(opts.now);
    const skew = checkClockSkew(opts.clockSkewSeconds ?? 30);
    const cred = parseCredential(credential);
    if (!cred) return refuse('the credential is not a JSON object');
    let problem: string | null;
    try {
      problem = structureProblem(cred, nowNs, skew, opts.expectedResource);
      if (problem === null) {
        const proofs = readProofs(cred, issuerDid(cred) ?? '', nowNs, skew);
        problem = typeof proofs === 'string' ? proofs : null;
      }
    } catch {
      problem = 'the credential is malformed';
    }
    return problem === null ? { isValid: true, passport: null } : refuse(problem);
  }

  /**
   * Verify a W3C Vouch Credential (Specification §8.1). A "valid" answer
   * always means the credential's proof was checked:
   *
   *   1. Parse the credential and check its shape.
   *   2. For a delegation chain: refuse one larger than 1 MiB, require
   *      trusted starting points, and require every grant to be bound to the
   *      grant before it, before any signature is checked.
   *   3. Verify the delegation chain (Specification §9.3), from the trusted
   *      root down. Each grant issuer's key is looked up only after the grant
   *      before it, which names that issuer, has verified.
   *   4. Find the issuer's key: `publicKey` when given; otherwise the issuer's
   *      did:key, or the key its did:web document (or the latest state of its
   *      verified did:webvh log) lists under assertionMethod for the
   *      verificationMethod the proof names. No key means "not valid".
   *      For a chained credential this happens only after the whole chain has
   *      verified.
   *   5. Verify the proof. A proof set (eddsa-jcs-2022 plus mldsa44-jcs-2024)
   *      needs both to verify; so does the earlier composite
   *      `hybrid-eddsa-mldsa44-jcs-2026` proof. When the caller supplies an
   *      ML-DSA-44 key or sets `requirePostQuantum`, or the issuer's DID
   *      document publishes an ML-DSA-44 key, a classical proof alone is
   *      refused.
   *   6. Check credentialStatus, when present (unless `checkStatus: false`).
   *   7. With a `replayStore`, accept the credential only once.
   *
   * @param credential A Vouch Credential object OR a JSON-encoded string.
   * @param publicKey The issuer's Ed25519 key (KeyObject, JWK string or
   *   object, or Multikey string), for offline verification. When omitted the
   *   key is found as in step 4.
   * @param clockSkewSeconds Allowed clock drift, 0 to 120 (default 30).
   * @throws ProtocolTimeError `now` or the skew is not acceptable.
   * @throws TypeError / TrustedRootError `trustedRoots` is malformed.
   */
  static async verify(
    credential: VouchCredential | Record<string, unknown> | string,
    publicKey?: PublicKeyInput,
    clockSkewSeconds: number = 30,
    options: VerifyOptions = {}
  ): Promise<CredentialVerificationResult> {
    const nowNs = resolveNowNs(options.now);
    const skew = checkClockSkew(clockSkewSeconds);
    const webvh: WebvhSettings = {
      record: webvhRecord(options.didWebvhRecord),
      fetchLog: logFetcher(options.fetchDidLog),
    };
    const budget = new FetchBudget(options.maxFetchMs ?? DEFAULT_MAX_FETCH_MS);
    return verifyCredential(credential, {
      explicitKey: publicKey,
      options,
      source: new KeySource(
        null,
        options.keyResolver,
        options.mldsa44KeyResolver,
        options.allowDidResolution ?? true,
        options.fetchDidDocument,
        budget,
        webvh
      ),
      budget,
      replayStore: chooseReplayStore(options.replayStore, MODULE_REPLAY_STORE),
      trustedRoots: options.trustedRoots,
      nowNs,
      skew,
    });
  }

  /**
   * Verify a W3C Vouch Credential, finding the issuer's key from this
   * verifier's trusted roots, did:key, or the issuer's did:web or did:webvh
   * document, using the verificationMethod each proof names.
   *
   * The chain's trusted starting points are `options.trustedRoots`, else this
   * verifier's trusted roots.
   */
  async checkVouchCredential(
    credential: VouchCredential | Record<string, unknown> | string,
    options: VerifyOptions = {}
  ): Promise<CredentialVerificationResult> {
    const nowNs = resolveNowNs(options.now);
    let roots = options.trustedRoots;
    if (roots === undefined && this.trustedRootsRaw.size > 0) roots = [...this.trustedRootsRaw.keys()];
    const choice = options.didWebvhRecord ?? this.didWebvhRecord;
    const webvh: WebvhSettings = {
      record: webvhRecord(choice),
      fetchLog: logFetcher(options.fetchDidLog) ?? this.fetchDidLog,
    };
    const budget = new FetchBudget(options.maxFetchMs ?? DEFAULT_MAX_FETCH_MS);
    return verifyCredential(credential, {
      explicitKey: undefined,
      options,
      source: new KeySource(
        this.trustedRootsRaw,
        options.keyResolver,
        options.mldsa44KeyResolver,
        options.allowDidResolution ?? true,
        options.fetchDidDocument,
        budget,
        webvh
      ),
      budget,
      replayStore: chooseReplayStore(options.replayStore, this.replayStore),
      trustedRoots: roots,
      nowNs,
      skew: this.clockSkew,
    });
  }
}

interface VerifyContext {
  explicitKey: PublicKeyInput | undefined;
  options: VerifyOptions;
  source: KeySource;
  budget: FetchBudget;
  replayStore: ReplayStore | false;
  trustedRoots: VerifyOptions['trustedRoots'];
  nowNs: bigint;
  skew: number;
}

/**
 * The chain checks that need no key: every link names an issuer and a subject,
 * each link's issuer is the previous link's subject, the last link's subject
 * is the credential's issuer, the first link's issuer is a trusted root, and,
 * when every link carries its grant as an object, every grant is bound to the
 * grant before it (`chainBindingProblem`). Run before any key is resolved or
 * any document fetched, so a chain from an untrusted start, or one put
 * together from other chains, never makes the verifier fetch anything.
 */
function chainPrefilter(chain: unknown[], leafIssuer: string | null, rootDids: string[]): string | null {
  const links: Obj[] = [];
  for (const raw of chain) {
    const link = asObj(raw);
    if (!link || typeof link.issuer !== 'string' || typeof link.subject !== 'string') return 'malformed_delegation';
    links.push(link);
  }
  for (let i = 1; i < links.length; i++) {
    if (links[i - 1].subject !== links[i].issuer) return 'delegation_subject_issuer_mismatch';
  }
  if (links[links.length - 1].subject !== leafIssuer) return 'delegation_subject_issuer_mismatch';
  if (!rootDids.includes(links[0].issuer as string)) return 'untrusted_principal';
  // A link without its grant is left to the per-link checks, which report it
  // as delegation_link_unsigned.
  if (links.every((link) => asObj(link.parentCredential) !== null)) return chainBindingProblem(links);
  return null;
}

async function verifyCredential(credential: unknown, ctx: VerifyContext): Promise<CredentialVerificationResult> {
  const { options, source, nowNs, skew } = ctx;
  const cred = parseCredential(credential);
  if (!cred) return refuse('the credential is not a JSON object');

  // Caller configuration is checked first, so a bad setting is an error
  // whatever the credential holds (and whether or not a store is in use).
  const maxWindow = options.maxReplayWindowSeconds;
  if (maxWindow !== undefined && (typeof maxWindow !== 'number' || !Number.isInteger(maxWindow) || maxWindow < 1)) {
    throw new TypeError('maxReplayWindowSeconds must be a positive whole number of seconds');
  }
  const [rootKeys, rootDids] = resolveRoots(ctx.trustedRoots);
  for (const [did, key] of rootKeys) if (!source.trusted.has(did)) source.trusted.set(did, key);
  await source.pinRoots(rootDids);
  const requirePq = options.requirePostQuantum === true;

  let issuer: string;
  let proofs: Proofs;
  let keys: Keys;
  let grants: Obj[] = [];
  try {
    const problem = structureProblem(cred, nowNs, skew, options.expectedResource);
    if (problem !== null) return refuse(problem);
    issuer = issuerDid(cred)!;
    const read = readProofs(cred, issuer, nowNs, skew);
    if (typeof read === 'string') return refuse(read);
    proofs = read;

    const chain = chainOf(cred);
    if (chain !== null) {
      try {
        if (chainBudgetExceeded(chain, { maxDepth: options.maxDepth, maxBytes: MAX_CHAIN_BYTES })) {
          return refuse(REASON_BUDGET);
        }
      } catch {
        return refuse('malformed_delegation');
      }
      if (!rootDids || rootDids.length === 0) return refuse(untrustedRootReason(chainRoot(chain), false));
      const pre = chainPrefilter(chain, issuer, rootDids);
      if (pre !== null) {
        return refuse(pre === 'untrusted_principal' ? untrustedRootReason(chainRoot(chain), true) : pre);
      }
    }

    // The delegation chain, from its trusted root down, before the issuer's
    // own key is looked up: each DID is resolved only after the grant that
    // names it has verified, so a DID that no trusted party named is never
    // fetched.
    if (chain !== null) {
      const [chainReason, verified] = await checkChain(cred, chain, {
        source,
        rootDids: rootDids!,
        nowNs,
        skew,
        requirePostQuantum: requirePq,
      });
      if (chainReason !== null) {
        return refuse(
          chainReason === 'untrusted_principal' ? untrustedRootReason(chainRoot(chain), true) : chainReason
        );
      }
      grants = verified;
    }

    // The issuer's keys.
    if (ctx.explicitKey !== undefined && ctx.explicitKey !== null) {
      const ed = coerceEd25519PublicKey(ctx.explicitKey);
      if (!ed) return refuse('the public key given is not a usable Ed25519 key');
      if (issuer.startsWith('did:key:')) {
        // The key given must be the one the issuer's did:key encodes.
        let own: crypto.KeyObject;
        try {
          own = ed25519KeyFromDidKey(issuer);
        } catch {
          return refuse(REASON_KEY_NOT_DID_KEY);
        }
        if (!sameEd25519Key(ed, own)) return refuse(REASON_KEY_NOT_DID_KEY);
      }
      keys = { ed25519: ed, mldsa44: null, publishesMlDsa44: false };
    } else {
      keys = await source.keys(issuer, edVm(proofs), proofs.kind !== 'single' ? mlVm(proofs) : null);
      if (keys.problem || !keys.ed25519) return refuse(REASON_NO_KEY);
    }
    if (options.mldsa44PublicKey !== undefined) {
      keys.mldsa44 = coerceMLDSA44PublicKey(options.mldsa44PublicKey);
      if (!keys.mldsa44) return refuse('the ML-DSA-44 public key given is not a 1312-byte key');
    }

    const reason = checkProofs(cred, proofs, keys, {
      postQuantum: requirePq || options.mldsa44PublicKey !== undefined || keys.publishesMlDsa44,
      explicit: ctx.explicitKey !== undefined && ctx.explicitKey !== null,
    });
    if (reason !== null) return refuse(reason);
  } catch (e) {
    if (e instanceof ProtocolTimeError) throw e;
    return refuse(`the credential is malformed (${e instanceof Error ? e.name : 'Error'})`);
  }

  if (options.checkStatus !== false) {
    const fetchStatusList = ctx.budget.wrap(options.fetchStatusList, MAX_STATUS_LIST_BYTES);
    if ('credentialStatus' in cred) {
      const result = await checkCredentialStatus(cred, {
        fetchStatusList,
        keyResolver: statusKeyResolver(issuer, proofs, keys, source),
        now: options.now,
        clockSkewSeconds: skew,
      });
      if (!result.ok) return refuse(result.reason);
    }
    // A delegation grant that carries credentialStatus is checked the same
    // way: a revoked grant takes every credential under it down with it.
    for (const grant of grants) {
      if (!('credentialStatus' in grant)) continue;
      const grantIssuer = issuerDid(grant)!;
      const result = await checkCredentialStatus(grant, {
        fetchStatusList,
        keyResolver: async (did: string, vm: string) => {
          if (did !== grantIssuer) return null;
          const found = await source.keys(did, vm, vm);
          return found.ed25519 ?? found.mldsa44;
        },
        now: options.now,
        clockSkewSeconds: skew,
      });
      // A grant's status has its own reason: delegation_revoked,
      // delegation_suspended or delegation_status_unavailable.
      if (!result.ok) return refuse(`delegation_${result.reason}`);
    }
  }

  if (ctx.replayStore) {
    // Single use is for short-lived credentials (at most the replay window,
    // 12 hours by default), which covers every action credential. A longer
    // window (a badge, a certificate) is meant to be shown many times, so it
    // is not tracked, and no entry is ever kept longer than the window.
    const maxWindow = options.maxReplayWindowSeconds ?? DEFAULT_MAX_REPLAY_WINDOW_SECONDS;
    const span = resolveNowNs(cred.validUntil as string) - resolveNowNs(cred.validFrom as string);
    if (span > BigInt(maxWindow) * 1_000_000_000n) return { isValid: true, passport: buildPassport(cred, grants) };
    let firstUse: boolean;
    try {
      firstUse = await ctx.replayStore.checkAndMark(
        replayKey(issuer, replayProofValue(proofs)),
        replayExpiryMs(cred.validUntil as string, skew),
        Number(nowNs / 1_000_000n)
      );
    } catch {
      return refuse('the replay store could not answer');
    }
    if (!firstUse) return refuse(REASON_REPLAYED);
  }

  return { isValid: true, passport: buildPassport(cred, grants) };
}

/** Null when the credential's proof (or both proofs) verify. */
function checkProofs(
  cred: Obj,
  proofs: Proofs,
  keys: Keys,
  opts: { postQuantum: boolean; explicit: boolean }
): string | null {
  const ed = keys.ed25519!;
  if (proofs.kind === 'single') {
    if (opts.postQuantum) return 'a post-quantum proof is required';
    const single: Obj = { ...cred, proof: proofs.eddsa };
    return verifyProof(single, ed) ? null : 'the signature does not verify';
  }
  if (!keys.mldsa44) {
    return opts.explicit ? MISSING_MLDSA_KEY : 'no ML-DSA-44 key to check the post-quantum proof with';
  }
  const ok =
    proofs.kind === 'composite'
      ? verifyHybridProof(cred, ed, keys.mldsa44)
      : verifyDualProof(cred, ed, keys.mldsa44);
  return ok ? null : 'the signature does not verify';
}

/**
 * Keys for the status list's proof: the issuer's keys already found for the
 * same verificationMethod, else the same sources as the credential.
 */
function statusKeyResolver(issuer: string, proofs: Proofs, keys: Keys, source: KeySource): StatusKeyResolver {
  return async (did: string, vm: string) => {
    if (did !== issuer) return null;
    if (vm === edVm(proofs) && keys.ed25519) return keys.ed25519;
    if (vm === mlVm(proofs) && keys.mldsa44) return keys.mldsa44;
    const found = await source.keys(did, vm, vm);
    return found.ed25519 ?? found.mldsa44;
  };
}

function buildPassport(cred: Obj, grants: Obj[]): CredentialPassport {
  const chain: DelegationLink[] = grants.map((grant) => {
    const intent = asObj(asObj(grant.credentialSubject)!.intent)!;
    return {
      issuer: issuerDid(grant) ?? '',
      subject: typeof intent.delegatee === 'string' ? intent.delegatee : '',
      intent: { ...intent } as unknown as Intent,
      validFrom: grant.validFrom as string,
      validUntil: grant.validUntil as string,
      parentProofValue: pyPrefix(parentProofBinding(grant), 64),
    };
  });
  const subject = asObj(cred.credentialSubject)!;
  const intent = asObj(subject.intent)! as unknown as Intent;
  const rawScore = subject.reputationScore;
  const repScore =
    typeof rawScore === 'number' && Number.isInteger(rawScore) && rawScore >= 0 && rawScore <= 100
      ? rawScore
      : undefined;
  const issuer = issuerDid(cred) ?? '';
  const untilNs = resolveNowNs(cred.validUntil as string);
  // The shape check has refused a digest that is not a string.
  const digest = subject[PARENT_GRANT_DIGEST];
  return {
    sub: typeof subject.id === 'string' ? subject.id : '',
    iss: issuer,
    issuer,
    validFrom: cred.validFrom as string,
    validUntil: cred.validUntil as string,
    credentialId: typeof cred.id === 'string' ? cred.id : '',
    intent,
    action: intent.action,
    target: intent.target,
    resource: intent.resource,
    isExpired: untilNs < BigInt(Date.now()) * 1_000_000n,
    reputationScore: repScore,
    delegationChain: chain,
    rawCredential: cred as unknown as VouchCredential,
    ...(typeof digest === 'string' ? { parentGrantDigest: digest } : {}),
  };
}

// ---------------------------------------------------------------------------
// One-line verification
// ---------------------------------------------------------------------------

/**
 * Verify a Vouch Credential in one line (the receiving-side counterpart to
 * {@link sign}).
 *
 * ```ts
 * const { isValid } = await verify(credential);                 // did:key / did:web / did:webvh issuers
 * const r = await verify(credential, key, { trustedRoots: ['did:web:yourcompany.com'] });
 * ```
 *
 * With a `publicKey`, verifies offline against that key. Without one, the
 * issuer's key is found from its DID: a did:key offline, a did:web through its
 * DID document, a did:webvh through its verified log. Every option of
 * {@link Verifier.verify} is forwarded (`mldsa44PublicKey`, `trustedRoots`,
 * `checkStatus`, `replayStore`, ...).
 */
export async function verify(
  credential: VouchCredential | Record<string, unknown> | string,
  publicKey?: PublicKeyInput,
  opts?: { clockSkewSeconds?: number } & VerifyOptions
): Promise<CredentialVerificationResult> {
  const { clockSkewSeconds, ...rest } = opts ?? {};
  return Verifier.verify(credential, publicKey, clockSkewSeconds ?? 30, rest);
}

// ---------------------------------------------------------------------------
// Delegation chain verification (Specification 9.3)
// ---------------------------------------------------------------------------

/** The proof value a link binds to its parent (eddsa-jcs-2022 member of a proof set). */
export function parentProofBinding(grant: Obj): string {
  const proof = grant.proof;
  if (Array.isArray(proof)) {
    for (const p of proof) {
      const o = asObj(p);
      if (o && o.cryptosuite === CRYPTOSUITE_ID) return typeof o.proofValue === 'string' ? o.proofValue : '';
    }
    for (const p of proof) {
      const o = asObj(p);
      if (o && typeof o.proofValue === 'string' && o.proofValue) return o.proofValue;
    }
    return '';
  }
  const o = asObj(proof);
  return o && typeof o.proofValue === 'string' ? o.proofValue : '';
}

/**
 * Verify a credential's embedded `delegationChain`. Resolves to null when the
 * chain is valid (or absent), otherwise a stable reason code. A faithful port
 * of `vouch.verifier.verify_delegation_chain`; the shared vectors in
 * test-vectors/delegation-chain are the contract.
 *
 * First, before any signature is checked:
 *
 * - the credential's own binding fields: a present delegationChain is a list
 *   (null, {}, "", 0 or false is malformed), a present parentGrantDigest is a
 *   string, and the credential does not carry a digest together with a
 *   non-empty delegationChain (`bindingFieldsProblem`) -> malformed_delegation
 * - the chain is a list of links, encoded no larger than 1 MiB (and no longer
 *   than `maxDepth` links when given; there is no fixed depth limit)
 *   -> verifier_budget_exceeded
 * - trusted starting points are known: `trustedRoots` -> untrusted_principal
 * - every link names an issuer and a subject, each link's issuer is the
 *   previous link's subject, the last subject is the credential's issuer
 *   -> delegation_subject_issuer_mismatch, and the first issuer is a trusted
 *   root -> untrusted_principal
 * - when every link carries its grant as an object, each grant is bound to
 *   the grant before it (`chainBindingProblem`): the first grant is a root
 *   grant, and every later grant carries the digest of the grant before it
 *   (`parentGrantDigest`) or embeds a chain equal to the links before it
 *   -> delegation_parent_mismatch (a binding field of the wrong type, both
 *   bindings on one grant, or no JCS form -> malformed_delegation)
 *
 * Then for every link, in order (first failure wins): delegation_link_unsigned,
 * delegation_link_issuer_mismatch, delegation_issuer_key_unresolved,
 * delegation_signature_invalid (every proof on the grant is the issuer's, for
 * assertionMethod, and its eddsa-jcs-2022 proof verifies; with
 * `requirePostQuantum`, or when the grant issuer's DID document publishes an
 * ML-DSA-44 key, its post-quantum proof too), delegation_link_tampered,
 * delegation_no_delegatee, delegation_subject_mismatch, delegation_expired /
 * delegation_not_yet_valid. Then across the chain:
 * delegation_subject_issuer_mismatch, untrusted_principal and
 * scope_exceeds_parent:<dimension>.
 *
 * Keys resolve from `trustedRoots` (when it is a `{did: key}` map), then
 * `keyResolver`, then did:key (offline), then (only with
 * `allowDidResolution: true` here) the did:web or did:webvh document's
 * assertionMethod key the grant's proof names. Revocation is not checked here; the full verifier
 * checks a grant's credentialStatus with the credential's.
 */
export async function verifyDelegationChain(
  credential: Obj | string,
  options: VerifyOptions & { clockSkewSeconds?: number } = {}
): Promise<string | null> {
  const nowNs = resolveNowNs(options.now);
  const skew = checkClockSkew(options.clockSkewSeconds ?? 30);
  const webvh: WebvhSettings = {
    record: webvhRecord(options.didWebvhRecord),
    fetchLog: logFetcher(options.fetchDidLog),
  };
  const cred = parseCredential(credential);
  if (!cred) return 'malformed_delegation';
  const subject = asObj(cred.credentialSubject);
  if (!subject) return null;
  // The credential's own binding fields, the same rule as the full verifiers'
  // shape check: a present delegationChain must be a list and a present
  // parentGrantDigest a string (null, {}, "", 0 or false is malformed, never
  // absent, D29), never both a digest and a chain.
  const binding = bindingFieldsProblem(subject);
  if (binding !== null) return binding;
  const chain = subject.delegationChain;
  // An absent or empty delegationChain is no chain.
  if (!Array.isArray(chain) || chain.length === 0) return null;
  try {
    if (chainBudgetExceeded(chain, { maxDepth: options.maxDepth, maxBytes: MAX_CHAIN_BYTES })) return REASON_BUDGET;
  } catch {
    return 'malformed_delegation';
  }
  const [rootKeys, rootDids] = resolveRoots(options.trustedRoots);
  if (!rootDids || rootDids.length === 0) return 'untrusted_principal';
  const pre = chainPrefilter(chain, issuerDid(cred), rootDids);
  if (pre !== null) return pre;
  const budget = new FetchBudget(options.maxFetchMs ?? DEFAULT_MAX_FETCH_MS);
  const source = new KeySource(
    rootKeys,
    options.keyResolver,
    options.mldsa44KeyResolver,
    options.allowDidResolution ?? false,
    options.fetchDidDocument,
    budget,
    webvh
  );
  await source.pinRoots(rootDids);
  try {
    const [reason] = await checkChain(cred, chain, {
      source,
      rootDids,
      nowNs,
      skew,
      requirePostQuantum: options.requirePostQuantum === true,
    });
    return reason;
  } catch {
    return 'malformed_delegation';
  }
}

interface ChainContext {
  source: KeySource;
  rootDids: string[];
  nowNs: bigint;
  skew: number;
  requirePostQuantum: boolean;
}

/** [reason or null, the verified grants in order]. */
async function checkChain(cred: Obj, chain: unknown[], ctx: ChainContext): Promise<[string | null, Obj[]]> {
  const grants: Obj[] = [];
  for (const raw of chain) {
    const link = asObj(raw);
    if (!link || typeof link.issuer !== 'string' || typeof link.subject !== 'string') {
      return ['malformed_delegation', []];
    }
    const grant = asObj(link.parentCredential);
    if (!grant || (asObj(grant.proof) === null && !Array.isArray(grant.proof))) {
      return ['delegation_link_unsigned', []];
    }
    const grantIssuer = issuerDid(grant);
    if (grantIssuer === null || grantIssuer !== link.issuer) return ['delegation_link_issuer_mismatch', []];
    const verdict = await verifyGrant(grant, grantIssuer, ctx);
    if (verdict !== null) return [verdict, []];
    if ('parentProofValue' in link) {
      // Present but null or not text is malformed (D29); text must bind.
      if (typeof link.parentProofValue !== 'string') return ['malformed_delegation', []];
      if (link.parentProofValue !== pyPrefix(parentProofBinding(grant), 64)) return ['delegation_link_tampered', []];
    }
    const grantIntent = asObj(asObj(grant.credentialSubject)?.intent);
    const delegatee = grantIntent ? grantIntent.delegatee : undefined;
    if (typeof delegatee !== 'string' || !delegatee) return ['delegation_no_delegatee', []];
    if (delegatee !== link.subject) return ['delegation_subject_mismatch', []];
    let state: string;
    try {
      state = windowState(ctx.nowNs, grant.validFrom, grant.validUntil, ctx.skew);
    } catch {
      return ['malformed_delegation', []];
    }
    if (grant.validFrom === undefined || grant.validFrom === null) return ['malformed_delegation', []];
    if (grant.validUntil === undefined || grant.validUntil === null) return ['malformed_delegation', []];
    if (state === 'expired') return ['delegation_expired', []];
    if (state === 'not_yet_valid') return ['delegation_not_yet_valid', []];
    if (state === 'inverted') return ['malformed_delegation', []];
    grants.push(grant);
  }

  const links = chain as Obj[];
  for (let i = 1; i < links.length; i++) {
    if (links[i - 1].subject !== links[i].issuer) return ['delegation_subject_issuer_mismatch', []];
  }
  if (links[links.length - 1].subject !== issuerDid(cred)) return ['delegation_subject_issuer_mismatch', []];

  if (!ctx.rootDids.includes(links[0].issuer as string)) return ['untrusted_principal', []];

  const views = [...grants.map((g) => capabilityView(g)), capabilityView(cred)];
  const dim = firstBroaderStep(views);
  if (dim !== null) return [`scope_exceeds_parent:${dim}`, []];
  return [null, grants];
}

/** Null when the grant's proof (or proofs) verify with the issuer's keys. */
async function verifyGrant(grant: Obj, issuer: string, ctx: ChainContext): Promise<string | null> {
  const raw = grant.proof;
  const members = Array.isArray(raw) ? raw : [raw];
  for (const proof of members) {
    const p = asObj(proof);
    if (!p) return 'delegation_signature_invalid';
    if (p.proofPurpose !== 'assertionMethod') return 'delegation_signature_invalid';
    const vm = p.verificationMethod;
    if (typeof vm !== 'string' || vm.split('#')[0] !== issuer) return 'delegation_signature_invalid';
  }
  const proofs = readProofs(grant, issuer, ctx.nowNs, ctx.skew);
  if (typeof proofs === 'string') return 'delegation_signature_invalid';
  const keys = await ctx.source.keys(issuer, edVm(proofs), proofs.kind !== 'single' ? mlVm(proofs) : null);
  if (keys.problem || !keys.ed25519) return 'delegation_issuer_key_unresolved';
  const postQuantum = ctx.requirePostQuantum || keys.publishesMlDsa44;
  let ok: boolean;
  try {
    if (proofs.kind === 'single') {
      if (postQuantum) return 'delegation_signature_invalid';
      ok = verifyProof({ ...grant, proof: proofs.eddsa }, keys.ed25519);
    } else if (keys.mldsa44) {
      // The ML-DSA-44 member is checked whenever its key is known (caller,
      // resolver or DID document); the earlier composite too.
      ok = checkProofs(grant, proofs, keys, { postQuantum: true, explicit: false }) === null;
    } else if (postQuantum || proofs.kind === 'composite') {
      // Required but no key, or a composite that cannot be split into a
      // proof that verifies on its own.
      return 'delegation_signature_invalid';
    } else {
      ok = verifyProof({ ...grant, proof: proofs.eddsa }, keys.ed25519);
    }
  } catch {
    ok = false;
  }
  return ok ? null : 'delegation_signature_invalid';
}
