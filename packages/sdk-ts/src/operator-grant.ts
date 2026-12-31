/**
 * The grant an agent signs under when its code names none: `VOUCH_GRANT`.
 *
 * An operator sets `VOUCH_GRANT` to the path of the grant (or grant chain) an
 * agent was handed. Every call the agent signs is then signed under that
 * grant, by the same rules as a `parent` in code. A call outside the grant is
 * refused and does not run.
 *
 * - The file is read again for each call, so a new grant needs no restart.
 *   While the variable is set and the file cannot be used, every call is
 *   refused.
 * - It counts for the process's own identity (the one `VOUCH_DID` or
 *   `VOUCH_KEY` names), under whatever DID it signs, and for the agent the
 *   grant names. Another signer in the same process does not use it, and one
 *   log line says so. That takes a grant that names somebody else: until one
 *   was read, every signer is refused. When the process has no identity of its
 *   own, every signer uses it.
 * - No refusal names the file, because the reader can be the model. The log
 *   does.
 * - A parent given in code comes first.
 *
 * A port of `vouch/_operator_grant.py` (the Python SDK is the reference).
 */


import type * as crypto from 'crypto';
import { CRYPTOSUITE_ID, decodeEd25519ProofValue, proofNamesIssuer, verifyProof } from './data-integrity';
import {
  SLHDSA128_CRYPTOSUITE_ID,
  decodeMlDsaProofValue,
  decodeSlhDsaProofValue,
  isMlDsaCryptosuite,
  verifyProofSet,
} from './data-integrity-hybrid';
import { core, toJsonText } from './core';
import { ed25519KeyFromDidKey } from './did-resolve';
import { grantChain, grantDigest } from './grant-chain';
import { DID_ENV, KEY_ENV, didKeyFor, keySpec, loadPrivateKey } from './keysource';
import { pathAsFound } from './paths';
import { expandHome, readRegularFile } from './readfile';
import { MAX_CLOCK_SKEW_SECONDS, tryParseProtocolTimeNs } from './timefmt';
import type { SignOptions } from './types';
import type { VouchCredential } from './vc';
import { shownDid } from './verifier';

export const GRANT_ENV = 'VOUCH_GRANT';

/** A grant or a grant chain is a small JSON document; a larger file is not one. */
const MAX_GRANT_FILE_BYTES = 1024 * 1024 + 64 * 1024;

/** `VOUCH_GRANT` is set and names no usable grant, so nothing is signed. */
export class OperatorGrantError extends Error {
  constructor(
    message: string,
    /** The file, which the message leaves out. */
    readonly path?: string,
  ) {
    super(message);
    this.name = 'OperatorGrantError';
  }
}

type Parent = VouchCredential | VouchCredential[];

/** What a signer that gave back something other than a credential is told. */
export const NO_CREDENTIAL = 'the signer gave back no credential';
/** What a signer that gave back a credential for another call is told. */
export const OTHER_CALL = 'the signer gave back a credential for another call';
/** What a signer that gave back a credential it gave before is told. */
export const GIVEN_BEFORE = 'the signer gave back a credential it gave before';
/**
 * What a signer that gave back a copy of the credential an AgentIdentity made for this
 * call is told: the helper above takes the very object back, nothing else.
 */
export const COPY_GIVEN =
  'the signer gave back a copy of the credential its AgentIdentity made: hand back the very object AgentIdentity.sign returned';
/** What a signer that gave back a credential its own key did not sign is told. */
export const NOT_SIGNED = 'the signer gave back a credential it did not sign';
/** What a signer that gave back a credential that has run out, or starts later, is told. */
export const NOT_NOW = 'the signer gave back a credential that is not valid now';
/**
 * What a signer is told when more credentials are still valid than a process
 * keeps, and this one is no newer than the newest it had to let go of.
 */
export const TOO_OLD = 'the signer gave back a credential too old to tell whether it gave it before';

/** A signer gave back something other than a credential for this call. */
export class NoCredentialError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NoCredentialError';
  }
}

/** How far ahead of this clock a credential may start: the most skew a verifier allows. */
const SKEW_NS = BigInt(MAX_CLOCK_SKEW_SECONDS) * 1_000_000_000n;

/**
 * A credential a signer gave back: when it starts and ends, and the check that
 * took it in. `waiting`: the check in `Under.sign` handed it on, and the
 * helper above that check has not used it yet.
 */
interface Kept {
  starts: bigint;
  ends: bigint;
  stamp: number;
  waiting: boolean;
}

/**
 * The ids of the credentials signers gave back in this process. Each one is
 * kept until the credential has run out, and a clock's skew past that, so a
 * credential that is still valid never passes twice. When more than `most`
 * are still valid, the ones that start first go, and from then on every
 * credential that starts no later than the last of those is refused
 * (`TOO_OLD`): a full list refuses, it never lets a credential through twice.
 */
interface Given {
  most: number;
  ids: Map<string, Kept>;
  floor?: bigint;
  /** How many credentials were taken in, so far. */
  checks: number;
  /**
   * The very copy the check in `Under.sign` gave back, for the credential it
   * took in: the helper above that check may use the credential once, and
   * only when its signer gave back that copy. Held weakly, so a copy nobody keeps
   * is let go.
   */
  handed?: WeakMap<object, Kept>;
}

/**
 * One list for the whole process: every copy of this package that is loaded
 * (an ES module and a CommonJS one, say) finds the same one here.
 */
const GIVEN_KEY = Symbol.for('vouch-protocol.credentials-signers-gave.v1');

function givenList(): Given {
  const holder = globalThis as unknown as Record<symbol, Given | undefined>;
  let found = holder[GIVEN_KEY];
  if (!found) {
    found = { most: 10_000, ids: new Map(), checks: 0 };
    Object.defineProperty(globalThis, GIVEN_KEY, { value: found });
  }
  return found;
}

/** The count to hand `checkCredential` as `since`: take it just before the signer is called. */
export function checksSoFar(): number {
  return givenList().checks;
}

/**
 * Take in the credential `id`, or refuse it. `made` is what the signer gave
 * back, and `ours` the copy this check gives back. `handOn`: this is the
 * check in `Under.sign` (inside `AgentIdentity.sign` and `sign()`), whose copy a
 * helper above may use.
 *
 * A helper that called a signer which checked the credential itself (an
 * `AgentIdentity`, or an adapter around one) uses it once more: one taken in after
 * `since`, the count when that helper called its signer, and only when the
 * signer gave back the very copy the AgentIdentity's check gave back. Any other use
 * is a second one: a signer that keeps what it gave and hands it to two calls
 * never gets a second use, even when the two calls overlap, and a credential
 * a helper's own check took in is never used again.
 */
function take(
  id: string,
  starts: bigint,
  ends: bigint,
  since: number | undefined,
  now: bigint,
  made: unknown,
  ours: object,
  handOn: boolean,
): void {
  const list = givenList();
  const handed = (list.handed ??= new WeakMap());
  const kept = list.ids.get(id);
  if (kept) {
    const waiting = since !== undefined && kept.stamp > since && kept.waiting;
    const same = made !== null && typeof made === 'object' && handed.get(made) === kept;
    if (waiting && !same) throw new NoCredentialError(COPY_GIVEN);
    if (!waiting) throw new NoCredentialError(GIVEN_BEFORE);
    kept.waiting = false; // its one use above the check that took it in
    handed.delete(made as object);
    return;
  }
  if (list.floor !== undefined && starts <= list.floor) throw new NoCredentialError(TOO_OLD);
  list.checks += 1;
  const entry: Kept = { starts, ends, stamp: list.checks, waiting: handOn };
  list.ids.set(id, entry);
  if (handOn) handed.set(ours, entry);
  if (list.ids.size > list.most) makeRoom(list, now);
}

/** Let go of the credentials that ran out; when that is not enough, of the ones that start first, and refuse their like from now on. */
function makeRoom(list: Given, now: bigint): void {
  for (const [id, kept] of list.ids) if (kept.ends + SKEW_NS < now) list.ids.delete(id);
  if (list.ids.size <= list.most) return;
  const first = [...list.ids].sort(([, a], [, b]) => (a.starts < b.starts ? -1 : a.starts > b.starts ? 1 : 0));
  const gone = first.slice(0, list.ids.size - Math.floor((list.most * 9) / 10));
  for (const [id] of gone) list.ids.delete(id);
  const last = gone[gone.length - 1][1].starts;
  list.floor = list.floor === undefined || last > list.floor ? last : list.floor;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** `value` as plain JSON values, read once; undefined when it has no JSON form. */
function plainCopy(value: unknown): unknown {
  try {
    return JSON.parse(JSON.stringify(value)) as unknown;
  } catch {
    return undefined;
  }
}

/**
 * The intent a call signs, as plain JSON values, taken before the signer is
 * called: `checkCredential` compares against this copy. Undefined when it has
 * no JSON form, which no signer signs either.
 */
export function intentCopy(intent: unknown): Record<string, unknown> | undefined {
  const meant = plainCopy(intent);
  return isObject(meant) ? meant : undefined;
}

/**
 * Whether the credential's intent, or a value in it, is the one signed. Both
 * are plain JSON values: a number, text or a boolean is the same only when it
 * is the very same value (a number handed back as `5.0` is `5`), and lists
 * and objects are compared member by member, with the same names.
 */
export function sameValue(made: unknown, meant: unknown): boolean {
  if (Array.isArray(made) || Array.isArray(meant)) {
    return (
      Array.isArray(made) &&
      Array.isArray(meant) &&
      made.length === meant.length &&
      made.every((value, i) => sameValue(value, meant[i]))
    );
  }
  if (isObject(made) || isObject(meant)) {
    if (!isObject(made) || !isObject(meant)) return false;
    const names = Object.keys(made);
    return (
      names.length === Object.keys(meant).length &&
      names.every((name) => Object.prototype.hasOwnProperty.call(meant, name) && sameValue(made[name], meant[name]))
    );
  }
  return made === meant;
}

/** The DID a signer signs as and the public keys it holds, each undefined when it does not say. */
interface Keys {
  did?: string;
  ed25519?: crypto.KeyObject;
  mldsa?: Uint8Array;
  slhdsa128?: Uint8Array;
}

/** Ed25519 keys already read, by Multikey. */
const edKeys = new Map<string, crypto.KeyObject>();

/** The Ed25519 public key a Multikey holds, after the strict checks. Throws when it holds none. */
function ed25519Key(key: string): crypto.KeyObject {
  let found = edKeys.get(key);
  if (!found) {
    found = ed25519KeyFromDidKey(`did:key:${key}`);
    if (edKeys.size >= 256) edKeys.clear();
    edKeys.set(key, found);
  }
  return found;
}

/** The DID `signer` signs as and the public keys it holds. A did:key is its own key. */
async function keysOf(signer: unknown): Promise<Keys> {
  const named = didOf(signer);
  const did = named ? named : undefined;
  const held = ((signer as { signer?: unknown } | null | undefined)?.signer ?? signer) as
    | {
        getPublicKeyMultikey?: () => unknown;
        mldsaPublicKey?: unknown;
        slhdsa128PublicKeyBytes?: unknown;
      }
    | null
    | undefined;
  let key = typeof held?.getPublicKeyMultikey === 'function' ? await held.getPublicKeyMultikey() : undefined;
  if (typeof key !== 'string' && did?.startsWith('did:key:')) key = did.slice('did:key:'.length);
  let ed25519: crypto.KeyObject | undefined;
  if (typeof key === 'string') {
    try {
      ed25519 = ed25519Key(key);
    } catch {
      throw new NoCredentialError(NOT_SIGNED); // nothing verifies under that key
    }
  }
  const bytes = (value: unknown): Uint8Array | undefined => (value instanceof Uint8Array ? value : undefined);
  return { did, ed25519, mldsa: bytes(held?.mldsaPublicKey), slhdsa128: bytes(held?.slhdsa128PublicKeyBytes) };
}

/** Whether a proof is one a verifier could check: a Data Integrity proof of a known suite whose proofValue is one signature of that suite. */
function wellFormed(proof: Record<string, unknown>): boolean {
  if (proof.type !== 'DataIntegrityProof') return false;
  const suite = proof.cryptosuite;
  try {
    if (suite === CRYPTOSUITE_ID) decodeEd25519ProofValue(proof.proofValue);
    else if (isMlDsaCryptosuite(suite)) decodeMlDsaProofValue(proof.proofValue, suite as string);
    else if (suite === SLHDSA128_CRYPTOSUITE_ID) decodeSlhDsaProofValue(proof.proofValue);
    else return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether every proof of `made` names its issuer and verifies under the
 * signer's keys. A post-quantum proof whose key the signer does not hold, and
 * every proof of a signer that holds no key, must be well formed.
 */
function signedBy(made: Record<string, unknown>, keys: Keys): boolean {
  const proof = made.proof;
  const proofs = (Array.isArray(proof) ? proof : [proof]) as Record<string, unknown>[];
  if (!proofs.every((p) => proofNamesIssuer(p, made.issuer))) return false;
  try {
    if (!keys.ed25519) return proofs.every(wellFormed);
    if (!Array.isArray(proof)) return verifyProof(made, keys.ed25519);
    const needsMl = proofs.some((p) => isMlDsaCryptosuite(p.cryptosuite));
    const needsSlh = proofs.some((p) => p.cryptosuite === SLHDSA128_CRYPTOSUITE_ID);
    if ((keys.mldsa || !needsMl) && (keys.slhdsa128 || !needsSlh)) {
      return verifyProofSet(made, keys.ed25519, {
        mldsaPublicKey: needsMl ? keys.mldsa : undefined,
        slhdsa128PublicKey: needsSlh ? keys.slhdsa128 : undefined,
      });
    }
    const classical = proofs.filter((p) => p.cryptosuite === CRYPTOSUITE_ID);
    return (
      classical.length === 1 && verifyProof({ ...made, proof: classical[0] }, keys.ed25519) && proofs.every(wellFormed)
    );
  } catch {
    return false;
  }
}

/** Whether `made` is signed under `parent`: a call's last delegation link names the last grant (by id), and a grant names it by digest. */
function signedUnder(made: Record<string, unknown>, meant: Record<string, unknown>, parent: unknown): boolean {
  const grant = Array.isArray(parent) ? parent[parent.length - 1] : parent;
  if (!isObject(grant)) return false;
  const subject = made.credentialSubject as Record<string, unknown>;
  if (isGrantIntent(meant)) {
    try {
      return subject.parentGrantDigest === grantDigest(grant);
    } catch {
      return false;
    }
  }
  const links = subject.delegationChain;
  const last = Array.isArray(links) && links.length > 0 ? links[links.length - 1] : undefined;
  const above = isObject(last) ? last.parentCredential : undefined;
  if (!isObject(above)) return false;
  return typeof grant.id === 'string' ? above.id === grant.id : sameValue(above, plainCopy(grant));
}

/** What `checkCredential` checks a credential against. */
export interface CredentialCheck {
  /** The intent this call signed, as `intentCopy` took it before the signer was called. */
  intent: Record<string, unknown> | undefined;
  /** The signer that was called. */
  signer: unknown;
  /** The grant or grant chain the call is signed under. */
  parent?: unknown;
  /** `checksSoFar()` just before the signer was called. */
  since?: number;
  /** When the credential must be valid; by default, now. */
  now?: Date;
  /**
   * Only `Under.sign` sets it: the check inside `AgentIdentity.sign` and `sign()`,
   * whose credential goes back to the code that called them. A helper that
   * called one of them may then check the copy it gave back once more. A
   * credential any other check took in is never used again.
   */
  handOn?: boolean;
}

/**
 * A private copy of `made`, when it is a credential for this very call.
 *
 * Every signing helper passes what its signer gave back through this, so a
 * signer that returns anything else refuses the call as a signer that fails
 * does. The copy is read from `made` once, as plain JSON values, and every
 * check reads the copy:
 *
 * - it is a credential: an id (text), an issuer (text), a
 *   `credentialSubject` object, a validity window and a proof (one, or a
 *   proof set);
 * - the issuer is the DID the signer signs as, and every proof verifies under
 *   the key the signer holds (a did:key is its own key). A signer that holds
 *   no key here must give well-formed proofs;
 * - it is valid now (or at `now`);
 * - its intent is the one this call signed, field for field, copied before
 *   the signer was called;
 * - under a grant, its last delegation link names the last grant (a grant
 *   names it by digest instead);
 * - no signer gave it back before in this process, while it is valid.
 *
 * @throws NoCredentialError it is not a credential for this call.
 */
export async function checkCredential(made: unknown, how: CredentialCheck): Promise<VouchCredential> {
  const ours = plainCopy(made);
  const proof = isObject(ours) ? ours.proof : undefined;
  const proofs = Array.isArray(proof) ? proof : [proof];
  if (
    !isObject(ours) ||
    typeof ours.id !== 'string' ||
    !ours.id ||
    typeof ours.issuer !== 'string' ||
    !ours.issuer ||
    !isObject(ours.credentialSubject) ||
    proofs.length === 0 ||
    !proofs.every((p) => isObject(p) && Object.keys(p).length > 0)
  ) {
    throw new NoCredentialError(NO_CREDENTIAL);
  }
  const keys = await keysOf(how.signer);
  // From here on nothing waits, so no other call comes in between.
  if (keys.did !== undefined && ours.issuer !== keys.did) throw new NoCredentialError(NOT_SIGNED);
  const realNs = BigInt(Date.now()) * 1_000_000n;
  const at = how.now?.getTime();
  const nowNs = at !== undefined && Number.isFinite(at) ? BigInt(at) * 1_000_000n : realNs;
  const starts = tryParseProtocolTimeNs(ours.validFrom);
  const ends = tryParseProtocolTimeNs(ours.validUntil);
  if (starts === null || ends === null) throw new NoCredentialError(NO_CREDENTIAL);
  if (starts > ends || ends < nowNs || starts > nowNs + SKEW_NS) throw new NoCredentialError(NOT_NOW);
  const bound = ours.credentialSubject.intent;
  // The signer adds the grants' currency to an amount that names none.
  const meant = inGrantCurrency(how.parent, how.intent);
  if (!isObject(bound) || !isObject(meant) || !sameValue(bound, meant)) throw new NoCredentialError(OTHER_CALL);
  if (how.parent !== undefined && how.parent !== null && !signedUnder(ours, meant, how.parent)) {
    throw new NoCredentialError(OTHER_CALL);
  }
  if (!signedBy(ours, keys)) throw new NoCredentialError(NOT_SIGNED);
  take(ours.id, starts, ends, how.since, realNs, made, ours, how.handOn === true);
  return ours as unknown as VouchCredential;
}

/**
 * `intent` as a signer signs it under `parent` (a grant or a grant chain),
 * from the Rust core: an `amount`, or a sub-grant's `policy`, with no
 * `currency` gets the currency the grants' policy names. The intent as it is
 * when there is no parent or nothing to add. Grants the core cannot read add
 * nothing: the intent is then compared as it is, so a credential that differs
 * is refused.
 */
function inGrantCurrency<T>(parent: unknown, intent: T): T {
  if (parent === undefined || parent === null || !isObject(intent)) return intent;
  try {
    return JSON.parse(core().intentInGrantCurrency(toJsonText({ parentCredential: parent, intent }))) as T;
  } catch {
    return intent;
  }
}

/** The intent `opts` describes: its `intent`, with the named fields on top, as a signer merges them. */
function intentOf(opts: SignOptions): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...(opts?.intent ?? {}) };
  for (const name of ['action', 'target', 'resource', 'amount'] as const) {
    if (opts?.[name] !== undefined) merged[name] = opts[name];
  }
  return merged;
}

/** `value` with every plain object and list in it copied; any other value is kept as it is. */
function ownCopy<T>(value: T): T {
  if (Array.isArray(value)) return value.map(ownCopy) as unknown as T;
  if (isObject(value) && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    const out: Record<string, unknown> = {};
    for (const [name, inner] of Object.entries(value)) {
      Object.defineProperty(out, name, { value: ownCopy(inner), enumerable: true, writable: true, configurable: true });
    }
    return out as T;
  }
  return value;
}

/**
 * What `signer` signs for `opts` under `parent`, once checked
 * (`checkCredential`). The signer gets its own copy of the intent; the check
 * reads the one kept here. `handOn`: the credential goes back to the code
 * that called `Under.sign` (see `CredentialCheck.handOn`).
 */
export async function signChecked(
  signer: { sign(opts: SignOptions): Promise<VouchCredential> },
  opts: SignOptions,
  parent?: unknown,
  handOn = false,
): Promise<VouchCredential> {
  const meant = intentCopy(intentOf(opts));
  const request: SignOptions = { ...opts };
  if (opts.intent !== undefined) request.intent = ownCopy(opts.intent);
  const since = checksSoFar();
  const made = await signer.sign(request);
  return checkCredential(made, { intent: meant, signer, parent, since, now: opts.validFrom, handOn });
}

/** `value`, and every object and list in it, frozen. */
export function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const inner of Object.values(value as Record<string, unknown>)) deepFreeze(inner);
  }
  return value;
}

/** What a call is signed under. */
export class Under {
  constructor(
    /** The grant or grant chain, or undefined. */
    readonly parent?: Parent,
    /** For a refusal: `''`, `' under the grant'` or `' under the grant VOUCH_GRANT names'`. */
    readonly words = '',
    /** The file `VOUCH_GRANT` names, when the grant is that one. */
    readonly path?: string,
  ) {}

  /** `error` again, naming the grant when the code did not give it. */
  refusal(error: unknown): unknown {
    if (this.path === undefined || !(error instanceof Error)) return error;
    tellOnce(`vouch: the grant ${GRANT_ENV} names is ${shownSetting(this.path)}`);
    return new Error(`${error.message}. The grant is the one ${GRANT_ENV} names`);
  }

  /** Sign one call with `signer`, and check what it gives back (`checkCredential`). */
  async sign(signer: { sign(opts: SignOptions): Promise<VouchCredential> }, opts: SignOptions): Promise<VouchCredential> {
    // What would come back does not hold the grant above it, and the helper
    // that gets it could not use it.
    if (this.path !== undefined && isGrantIntent(opts?.intent)) {
      throw new Error(
        'this names a delegatee, so it is a grant. Use delegate(), which gives back the whole ' +
          `chain to hand on, with the grant ${GRANT_ENV} names in it`,
      );
    }
    try {
      const request = this.parent ? { ...opts, parentCredential: this.parent } : opts;
      return await signChecked(signer, request, this.parent, true);
    } catch (error) {
      throw this.refusal(error);
    }
  }

  /**
   * What to hand the delegatee of `made`. Under `VOUCH_GRANT` the caller never
   * held the grant above it, so it is the whole chain.
   */
  handOn(made: VouchCredential): VouchCredential | VouchCredential[] {
    return this.path === undefined ? made : grantChain(this.parent as Parent, made);
  }
}

const NO_GRANT = new Under();

/** What a log line already said, and how many of them are kept. */
const told = new Set<string>();
const TOLD_MAX = 1000;

/** Whom the grant was for when `VOUCH_GRANT` (the key) was last readable. */
const lastNamed = new Map<string, string | undefined>();

/**
 * Something in a setting that names a file, such as `VOUCH_GRANT`, that may be a key pasted in by mistake: the start
 * of a private Multikey, the word "seed" or "private", 64 hex letters, 43 base64url letters in a row, JSON, or 43
 * base64 letters and "=". A run of base64 letters with a "+" in it, and a whole value as long as a key in base64, may be
 * one too. The Python and Go SDKs use the same rule.
 */
const SETTING_KEY_SHAPE =
  /(z3u2|zHF[TU]|unS[YZab])|[Ss][Ee][Ee][Dd]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee]|[0-9a-fA-F]{64}|[A-Za-z0-9_-]{43}|[{[]|[A-Za-z0-9+/]{43}=/;
const SETTING_STD_RUN = /[A-Za-z0-9+/]{43,}/g;
const SETTING_WHOLE = /^(?:[A-Za-z0-9+/_=-]{86,88}|[A-Za-z0-9+/_=-]{43,44})$/;

/** What a log line shows for a setting that may hold a key. */
export const SETTING_NOT_SHOWN = 'the value given (it may hold a key, so it is not shown)';

/** True when `value`, the value of a setting that names a file, may be a key pasted in by mistake. */
export function settingMayHoldKey(value: string): boolean {
  if (SETTING_KEY_SHAPE.test(value) || SETTING_WHOLE.test(value.trim())) return true;
  return (value.match(SETTING_STD_RUN) ?? []).some((run) => run.includes('+'));
}

/** The path of the grant file as a log line shows it: as it is, or, when it may hold a key, words that say so. */
export function shownSetting(value: string): string {
  return settingMayHoldKey(value) ? SETTING_NOT_SHOWN : value;
}

/** `text` with the value of `VOUCH_GRANT` left out when that value may hold a key. */
function hideGrantSetting(text: string): string {
  const value = typeof process === 'undefined' ? undefined : process.env?.[GRANT_ENV];
  if (!value || !settingMayHoldKey(value)) return text;
  let shown = text.split(value).join(SETTING_NOT_SHOWN);
  const trimmed = value.trim();
  if (trimmed) shown = shown.split(trimmed).join(SETTING_NOT_SHOWN);
  return shown;
}

function tellOnce(text: string): void {
  if (told.has(text) || told.size >= TOLD_MAX) return;
  told.add(text);
  console.warn(hideGrantSetting(text));
}

function isGrantIntent(intent: unknown): boolean {
  const delegatee = (intent as { delegatee?: unknown } | null | undefined)?.delegatee;
  return typeof delegatee === 'string' && delegatee !== '';
}

function reason(error: unknown): string {
  const code = (error as NodeJS.ErrnoException)?.code;
  if (code === 'ENOENT') return 'no such file or directory';
  if (code === 'EACCES') return 'permission denied';
  return code ?? (error instanceof Error ? error.message : String(error));
}

function readGrant(source: string): { file: string; grant: Parent } {
  if (!source.trim()) throw new OperatorGrantError(`${GRANT_ENV} is set but empty: give it the path of the grant`);
  if (/^\s*[{[]/.test(source)) {
    throw new OperatorGrantError(`${GRANT_ENV} takes the path of the grant file, not the grant`);
  }
  let file: string;
  try {
    file = pathAsFound(expandHome(source, undefined, GRANT_ENV));
  } catch (error) {
    throw new OperatorGrantError((error as Error).message);
  }
  const refuse = (why: string): never => {
    throw new OperatorGrantError(`the grant ${GRANT_ENV} names cannot be used: ${why}`, file);
  };
  let raw: Buffer;
  try {
    raw = readRegularFile(file, MAX_GRANT_FILE_BYTES);
  } catch (error) {
    return refuse(reason(error));
  }
  if (raw.length > MAX_GRANT_FILE_BYTES) refuse('the file is too large to be a grant or a grant chain');
  let grant: unknown;
  try {
    grant = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
  } catch (error) {
    // Never the parser's own message: it quotes the file.
    return refuse(error instanceof TypeError ? 'it is not UTF-8 text' : 'it is not JSON');
  }
  if (!grant || typeof grant !== 'object' || Object.keys(grant).length === 0) {
    return refuse('it is not a grant (a JSON object) or a grant chain (a JSON list)');
  }
  return { file, grant: grant as Parent };
}

/**
 * Whether two DIDs could name one agent. Letter case is ignored, so a did:web
 * written two ways is one agent; signing makes the exact check. (One key of an
 * agent, `did:web:a#key-1`, is no agent.)
 */
function same(one: string, other: string): boolean {
  return one.toLowerCase() === other.toLowerCase();
}

let ownKey: { source: string; did?: string; key?: string } | undefined;

/** The DID of the process's own identity and the did:key of its key, as far as it has them. */
function ownIdentity(): { did?: string; key?: string } {
  const source = process.env[KEY_ENV];
  if (!source) ownKey = undefined;
  else if (ownKey?.source !== source) {
    ownKey = { source };
    try {
      const spec = keySpec();
      if (spec && spec.kind !== 'ephemeral') {
        const held = loadPrivateKey(spec);
        ownKey.key = didKeyFor(held.privateKeyJwk);
        ownKey.did = held.did || ownKey.key;
      }
    } catch {
      // no usable key: the process has no identity of its own
    }
  }
  return { did: process.env[DID_ENV]?.trim() || ownKey?.did, key: ownKey?.key };
}

/** The intent of a grant, or of the last grant of a grant chain; `{}` when there is none. */
export function grantedIntent(parent: unknown): Record<string, unknown> {
  const grant = Array.isArray(parent) ? parent[parent.length - 1] : parent;
  const intent = (grant as { credentialSubject?: { intent?: unknown } } | null | undefined)?.credentialSubject?.intent;
  return intent && typeof intent === 'object' ? (intent as Record<string, unknown>) : {};
}

/**
 * The card id when `parent` (a grant, or a chain with the root first) is a job
 * card or a grant under one.
 */
export function cardIdOf(parent: unknown): string | undefined {
  const granted = grantedIntent(parent).resource;
  if (typeof granted !== 'string' || !granted.startsWith('job:') || granted.includes('/')) return undefined;
  return granted.slice('job:'.length) || undefined;
}

/** The DID an `AgentIdentity`, a `Signer` or another signer signs as, when it says so. */
function didOf(signer: unknown): string | undefined {
  const known = signer as { getDid?: () => unknown; did?: unknown };
  const did = typeof known?.getDid === 'function' ? known.getDid() : known?.did;
  return typeof did === 'string' ? did : undefined;
}

/**
 * The grant chain each identity works under (root first): the one it was made
 * with, by `helper` or as a replica, or the job card a lead made its helpers
 * under. Kept here so no one can change it on the object.
 */
const heldChains = new WeakMap<object, VouchCredential[]>();
/** The identities that were made with their chain. */
const madeWithChain = new WeakSet<object>();

/**
 * Let `agent` work under `chain` (root first) from now on: its `sign`,
 * `signCall` and `helper`, and the tools it signs, need no `parentCredential`.
 * `made`: the agent was made with it, as a helper or a replica is.
 *
 * @internal
 */
export function holdChain(agent: object, chain: VouchCredential[], made = true): void {
  heldChains.set(agent, [...chain]);
  if (made) madeWithChain.add(agent);
}

/**
 * The chain `agent` works under, when it was made with one.
 *
 * @internal
 */
export function heldChainOf(agent: unknown): VouchCredential[] | undefined {
  const held = heldChains.get(agent as object);
  return held === undefined ? undefined : [...held];
}

/**
 * The job card, or the grant under one, that `agent` signs a tool call under.
 * A helper has nothing else to act on, so each of its calls is under its
 * grant, and one outside that is refused. A lead only keeps the card it made
 * its helpers under: a call is under it when the card names the call's action
 * (and its target, when the caller gave one), and the lead signs any other as
 * it would without a helper. A held grant that is no job card is for the
 * agent's own `sign`.
 */
function chainForCall(agent: unknown, call: { action: unknown; target?: unknown }): VouchCredential[] | undefined {
  const held = heldChainOf(agent);
  if (cardIdOf(held) === undefined) return undefined;
  if (madeWithChain.has(agent as object)) return held;
  const granted = grantedIntent(held);
  const named = [granted.action].flat().includes(call.action);
  return named && (typeof call.target !== 'string' || call.target === granted.target) ? held : undefined;
}

/**
 * What signs a call that {@link grantFor} found no grant for: `signer`, or for
 * an agent that keeps a grant which is not for this call, the `Signer` it
 * holds, whose `sign` does not put the call under that grant.
 */
export function signerWithout<T>(signer: T, under: Under): T {
  if (under.parent !== undefined || heldChainOf(signer) === undefined) return signer;
  return (signer as unknown as { signer: T }).signer;
}

/**
 * What `signer` signs a call under: `parent` when it is given, else, for a
 * tool `call`, the job card or grant an `AgentIdentity` holds (see
 * {@link chainForCall}), else the grant `VOUCH_GRANT` names when that one is
 * for this agent.
 *
 * @throws OperatorGrantError `VOUCH_GRANT` is set and names no usable grant.
 */
export async function grantFor(
  signer: unknown,
  parent?: unknown,
  call?: { action: unknown; target?: unknown },
): Promise<Under> {
  if (call !== undefined) parent ??= chainForCall(signer, call);
  if (parent !== undefined && parent !== null) return new Under(parent as Parent, ' under the grant');
  const source = typeof process === 'undefined' ? undefined : process.env?.[GRANT_ENV];
  if (source === undefined) return NO_GRANT;
  const did = didOf(signer);
  let found: { file: string; grant: Parent } | undefined;
  let problem: unknown;
  try {
    found = readGrant(source);
    const { delegatee } = grantedIntent(found.grant);
    lastNamed.set(source, typeof delegatee === 'string' ? delegatee : undefined);
  } catch (error) {
    problem = error;
  }
  // A file that cannot be used says nothing about whose grant it holds.
  const named = lastNamed.get(source);
  const forAnother = did !== undefined && named !== undefined && !same(named, did);
  if (forAnother) {
    const own = ownIdentity();
    if (own.did !== undefined && !same(own.did, did) && !(own.key && own.key === (await keyOf(signer)))) {
      tellOnce(
        `vouch: ${GRANT_ENV} is for ${shownDid(named)}, so ${shownDid(did)} does not sign under it. ` +
          'To sign under a grant of its own, give it as the parent',
      );
      return NO_GRANT;
    }
  }
  if (!found) {
    tellOnce(`vouch: ${(problem as Error).message}: ${shownSetting((problem as OperatorGrantError).path ?? source)}`);
    throw problem;
  }
  if (forAnother) {
    tellOnce(`vouch: the grant ${GRANT_ENV} names is ${shownSetting(found.file)}`);
    throw new OperatorGrantError(
      `the grant ${GRANT_ENV} names is for ${shownDid(named)}, and this signs as ${shownDid(did)}`,
      found.file,
    );
  }
  return new Under(found.grant, ` under the grant ${GRANT_ENV} names`, found.file);
}

/** The did:key of the key a signer holds, or undefined when it does not say. */
async function keyOf(signer: unknown): Promise<string | undefined> {
  const held = (signer as { signer?: unknown })?.signer ?? signer;
  const known = held as { getPublicKeyMultikey?: () => unknown };
  if (typeof known?.getPublicKeyMultikey !== 'function') return undefined;
  const key = await known.getPublicKeyMultikey();
  return typeof key === 'string' ? `did:key:${key}` : undefined;
}
