/**
 * Flat delegation chains: grant digests, grant chains, and the rule that binds
 * every grant to the grant above it.
 *
 * A grant made by a delegatee (a sub-grant) does not copy the chain above it.
 * It names its direct parent grant by digest instead, in
 * `credentialSubject.parentGrantDigest`. The delegatee of a sub-grant is
 * handed a grant chain: a JSON list of grants, root first. A credential signed
 * under a grant chain carries one delegation link per grant
 * (`delegationChain`), so its size grows by one grant per hop and its JSON
 * nesting depth stays the same.
 *
 * The rules, the same in every language:
 *
 * - `grantDigest(g)` is `"u"` followed by the base64url (no padding) encoding
 *   of the bytes `0x12 0x20` and the SHA-256 of the JCS form of the whole
 *   grant, proof included. That is a multibase, multihash SHA-256 value, the
 *   shape of VC 2.0 `digestMultibase`. Digests compare as exact strings.
 * - Binding (checked by verifiers for every embedded chain, and by signers
 *   before they sign): the first link's grant is a root grant (no digest, no
 *   embedded chain). Every later link's grant either carries the digest of the
 *   grant before it, or (the older nested form) embeds a chain that is
 *   JCS-equal to the links before it in the credential.
 *
 * Every rule lives here, and the signer, the verifiers and the fleet check
 * call into this module, so they agree by construction. A port of
 * `vouch/grant_chain.py`; the shared vectors in
 * test-vectors/delegation-chain/flat.json are the contract.
 */

import { sha256 } from '@noble/hashes/sha256';

import { capabilityView, inherit } from './attenuation';
import { canonicalizeToString } from './jcs';
import { pyTruthy } from './pycompat';

/** The reason a grant in a chain is not bound to the grant before it. */
export const REASON_PARENT_MISMATCH = 'delegation_parent_mismatch';
/** The reason a binding field is present but malformed, or cannot be hashed. */
export const REASON_MALFORMED = 'malformed_delegation';

/** The credentialSubject field where a sub-grant names its direct parent grant. */
export const PARENT_GRANT_DIGEST = 'parentGrantDigest';

/** The refusal when a single grant that names a parent grant is passed alone. */
export const NAMES_PARENT_GRANT =
  'this grant names a parent grant; pass the whole grant chain (a list, root first)';

// The multihash prefix of a SHA-256 digest: code 0x12, length 0x20 (32 bytes).
const MULTIHASH_SHA2_256 = [0x12, 0x20];

// The classical cryptosuite whose proofValue a link binds to.
const EDDSA_JCS_2022 = 'eddsa-jcs-2022';

type Obj = Record<string, unknown>;

/**
 * A grant cannot be put in JCS form (it is not plain JSON: a NaN or infinite
 * number, a lone surrogate, or a type JSON cannot carry), so it has no digest.
 * Verifiers report it as `malformed_delegation`.
 */
export class GrantDigestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GrantDigestError';
  }
}

function asObj(value: unknown): Obj | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Obj) : null;
}

/** A member that is there, as JSON carries it (an undefined member is never signed). */
function has(obj: Obj, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined;
}

/** The JCS text of `value`, or GrantDigestError when it has none. */
function jcs(value: unknown): string {
  try {
    return canonicalizeToString(value);
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new GrantDigestError(`not plain JSON: ${detail.slice(0, 120)}`);
  }
}

function base64UrlNoPad(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += alphabet[(n >> 18) & 63] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63] + alphabet[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += alphabet[(n >> 18) & 63] + alphabet[(n >> 12) & 63];
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += alphabet[(n >> 18) & 63] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63];
  }
  return out;
}

/**
 * The digest of a grant, the value a sub-grant puts in
 * `credentialSubject.parentGrantDigest`.
 *
 * `"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant)))`, over the whole
 * grant object, its proof (or proof set) included.
 *
 * @param grant the signed grant, as an object.
 * @returns the digest string: "u" and 46 base64url characters.
 * @throws GrantDigestError the grant is not a JSON object, or it is not plain
 *   JSON, so it has no JCS form.
 */
export function grantDigest(grant: unknown): string {
  if (asObj(grant) === null) throw new GrantDigestError('a grant must be a JSON object');
  const hash = sha256(new TextEncoder().encode(jcs(grant)));
  const multihash = new Uint8Array(MULTIHASH_SHA2_256.length + hash.length);
  multihash.set(MULTIHASH_SHA2_256, 0);
  multihash.set(hash, MULTIHASH_SHA2_256.length);
  return 'u' + base64UrlNoPad(multihash);
}

function subjectOf(grant: Obj): Obj {
  return asObj(grant.credentialSubject) ?? {};
}

/**
 * [index of the link, reason] for the first link whose grant is not bound to
 * the grant before it, or null. Links are checked in order; for each one: the
 * binding fields' types, then both bindings at once, then the binding.
 */
function bindingFailure(chain: readonly unknown[]): [number, string] | null {
  for (let i = 0; i < chain.length; i++) {
    const link = asObj(chain[i]);
    const grant = link ? asObj(link.parentCredential) : null;
    if (grant === null) return [i, REASON_MALFORMED];
    const subject = subjectOf(grant);
    // A present null, number or object is malformed, never absent (D29).
    const hasDigest = has(subject, PARENT_GRANT_DIGEST);
    if (hasDigest && typeof subject[PARENT_GRANT_DIGEST] !== 'string') return [i, REASON_MALFORMED];
    if (has(subject, 'delegationChain') && !Array.isArray(subject.delegationChain)) return [i, REASON_MALFORMED];
    const embedded = Array.isArray(subject.delegationChain) ? (subject.delegationChain as unknown[]) : [];
    if (hasDigest && embedded.length > 0) return [i, REASON_MALFORMED];
    if (i === 0) {
      // The first grant is a root grant: it names no grant above it.
      if (hasDigest || embedded.length > 0) return [i, REASON_PARENT_MISMATCH];
      continue;
    }
    let bound: boolean;
    try {
      if (hasDigest) {
        bound = subject[PARENT_GRANT_DIGEST] === grantDigest((chain[i - 1] as Obj).parentCredential);
      } else if (embedded.length > 0) {
        // The older nested form: the grant's own copy of the chain above it
        // must be exactly the links before it.
        bound = jcs(embedded) === jcs(chain.slice(0, i));
      } else {
        bound = false;
      }
    } catch (e) {
      if (e instanceof GrantDigestError) return [i, REASON_MALFORMED];
      throw e;
    }
    if (!bound) return [i, REASON_PARENT_MISMATCH];
  }
  return null;
}

/**
 * The binding rule for an embedded delegation chain: null when every link's
 * grant is bound to the grant before it, otherwise the reason.
 *
 * For each link, in order (first failure wins):
 *
 * - `parentGrantDigest` present but not a string, or `delegationChain`
 *   present but not a list                               -> malformed_delegation
 * - the grant carries a digest and a non-empty embedded
 *   chain                                                -> malformed_delegation
 * - first link: the grant carries a digest or a non-empty
 *   embedded chain (not a root grant)                    -> delegation_parent_mismatch
 * - later links: the digest is the digest of the previous
 *   link's grant, or the embedded chain is JCS-equal to
 *   the links before this one; neither                   -> delegation_parent_mismatch
 * - a grant or the chain has no JCS form                 -> malformed_delegation
 *
 * Verifiers run it at the end of the pre-filter, before any key is resolved,
 * and only when every link's `parentCredential` is an object. A link without
 * one is malformed here.
 *
 * @param chain the delegation links, root first.
 */
export function chainBindingProblem(chain: readonly unknown[]): string | null {
  const failure = bindingFailure(chain);
  return failure === null ? null : failure[1];
}

/**
 * The binding rule for credentials presented one by one, root first (a fleet
 * chain): [index, reason] for the first credential that breaks it, or null.
 *
 * - credential 0 carries a `parentGrantDigest`          -> delegation_parent_mismatch
 * - credential i >= 1 carries one that is not the digest
 *   of credential i-1                                   -> delegation_parent_mismatch
 * - a `parentGrantDigest` that is not a string, or a
 *   credential with no JCS form                         -> malformed_delegation
 *
 * A credential without a digest is read as before (its place in the chain is
 * checked by the issuer and delegatee walk).
 *
 * @param credentials the presented credentials, root grant first.
 */
export function presentedChainProblem(credentials: readonly unknown[]): [number, string] | null {
  for (let i = 0; i < credentials.length; i++) {
    const cred = asObj(credentials[i]);
    if (cred === null) continue;
    const subject = subjectOf(cred);
    if (!has(subject, PARENT_GRANT_DIGEST)) continue;
    const digest = subject[PARENT_GRANT_DIGEST];
    if (typeof digest !== 'string') return [i, REASON_MALFORMED];
    if (i === 0) return [i, REASON_PARENT_MISMATCH];
    const previous = asObj(credentials[i - 1]);
    let bound: boolean;
    try {
      bound = previous !== null && digest === grantDigest(previous);
    } catch (e) {
      if (e instanceof GrantDigestError) return [i, REASON_MALFORMED];
      throw e;
    }
    if (!bound) return [i, REASON_PARENT_MISMATCH];
  }
  return null;
}

// ---------------------------------------------------------------------------
// Grant chains (the signing side)
// ---------------------------------------------------------------------------

function embeddedChain(grant: Obj): unknown[] {
  const chain = subjectOf(grant).delegationChain;
  return Array.isArray(chain) ? chain : [];
}

/**
 * True when an intent names a delegatee (a non-empty string), so what is
 * signed with it is a grant.
 */
export function isGrantIntent(intent: unknown): boolean {
  const o = asObj(intent);
  const delegatee = o ? o.delegatee : undefined;
  return typeof delegatee === 'string' && delegatee.length > 0;
}

/**
 * The grants a parent stands for, root first.
 *
 * A grant chain (a list) is taken as it is. A single grant is a root grant, or
 * an older grant that embeds the chain above it, whose embedded grants come
 * first. A single grant that names a parent grant by digest is refused,
 * because the grants above it are missing.
 *
 * @throws Error the parent is an empty list, holds something other than
 *   grants, names a parent grant without its ancestors, or embeds a chain that
 *   is not a list of links carrying grants.
 * @throws TypeError the parent is neither an object nor a list.
 */
export function parentGrants(parent: unknown): Obj[] {
  const single = asObj(parent);
  if (single !== null) {
    const subject = subjectOf(single);
    if (has(subject, PARENT_GRANT_DIGEST)) throw new Error(NAMES_PARENT_GRANT);
    if (has(subject, 'delegationChain') && !Array.isArray(subject.delegationChain)) {
      throw new Error("Delegation refused: the parent grant's delegationChain is not a list");
    }
    const grants: Obj[] = [];
    for (const raw of embeddedChain(single)) {
      const link = asObj(raw);
      const grant = link ? asObj(link.parentCredential) : null;
      if (grant === null) {
        throw new Error(
          "Delegation refused: a link in the parent grant's delegationChain carries no signed grant"
        );
      }
      grants.push(grant);
    }
    return [...grants, single];
  }
  if (Array.isArray(parent)) {
    if (parent.length === 0) throw new Error('Delegation refused: the grant chain is empty');
    if (!parent.every((g) => asObj(g) !== null)) {
      throw new Error('Delegation refused: every grant in the grant chain must be an object');
    }
    return [...(parent as Obj[])];
  }
  throw new TypeError(
    'parentCredential must be a grant (an object) or a grant chain (a list of grants, root first)'
  );
}

function intentOf(grant: Obj): Obj {
  const intent = asObj(subjectOf(grant).intent);
  if (intent === null) throw new Error('Delegation refused: the parent grant carries no intent object');
  return intent;
}

/**
 * The proof value a delegation link binds to its grant: the grant's own
 * proofValue, or for a proof set its eddsa-jcs-2022 member's, falling back to
 * the first member that has one. Empty when there is none.
 */
function proofBinding(grant: Obj): string {
  const proof = grant.proof;
  const text = (v: unknown): string => (typeof v === 'string' ? v : '');
  if (Array.isArray(proof)) {
    for (const entry of proof) {
      const o = asObj(entry);
      if (o && o.cryptosuite === EDDSA_JCS_2022) return text(o.proofValue);
    }
    for (const entry of proof) {
      const o = asObj(entry);
      if (o && pyTruthy(o.proofValue)) return text(o.proofValue);
    }
    return '';
  }
  const o = asObj(proof);
  return o ? text(o.proofValue) : '';
}

function orNull(value: unknown): unknown {
  return value === undefined ? null : value;
}

/**
 * The delegation link for one grant (Specification 9.2), in the shape every
 * verifier reads: the intent is the one signed at the next step.
 */
function linkFor(grant: Obj, intent: Obj): Obj {
  return {
    issuer: has(grant, 'issuer') ? grant.issuer : '',
    subject: orNull(intentOf(grant).delegatee),
    intent,
    validFrom: orNull(grant.validFrom),
    validUntil: orNull(grant.validUntil),
    parentProofValue: proofBinding(grant).slice(0, 64),
    parentCredential: grant,
  };
}

/**
 * The delegation links for a credential signed under `grants` (root first)
 * with `intent`: one link per grant. Link j's intent is the intent of grant
 * j+1, and the last link's is `intent`.
 *
 * When a grant embeds the chain above it (the older nested form), the links
 * before it are copied from it verbatim, so they stay JCS-equal to what that
 * grant signed.
 *
 * @throws Error a grant carries no intent object, or the grants before an
 *   older nested grant are not the ones it embeds.
 */
export function chainLinks(grants: readonly Obj[], intent: Obj): Obj[] {
  const list = [...grants];
  let links: Obj[] = [];
  let start = 0;
  for (let j = list.length - 1; j >= 0; j--) {
    const embedded = embeddedChain(list[j]);
    if (embedded.length === 0) continue;
    const same =
      embedded.length === j &&
      embedded.every((raw, i) => {
        const link = asObj(raw);
        const grant = link ? asObj(link.parentCredential) : null;
        return grant !== null && jcs(grant) === jcs(list[i]);
      });
    if (!same) {
      throw new Error(
        `Delegation refused: grant ${j + 1} of the grant chain embeds a chain ` +
          'that is not the grants before it'
      );
    }
    links = [...(embedded as Obj[])];
    start = j;
    break;
  }
  for (let j = start; j < list.length; j++) {
    const stepIntent = j + 1 < list.length ? intentOf(list[j + 1]) : intent;
    links.push(linkFor(list[j], stepIntent));
  }
  return links;
}

function issuerOf(grant: Obj): unknown {
  let issuer = grant.issuer;
  const o = asObj(issuer);
  if (o !== null) issuer = o.id;
  return issuer;
}

function quote(value: unknown): string {
  return value === undefined ? 'null' : JSON.stringify(value);
}

/**
 * Check a grant chain from its link fields and build the links for `intent`
 * signed under it (see {@link chainLinks}).
 *
 * Each grant is a signed credential with an intent, each grant's delegatee is
 * the next grant's issuer, and every grant is bound to the grant before it
 * ({@link chainBindingProblem}). Who the last delegatee is, and whether
 * `intent` stays inside the chain, are the signer's checks.
 *
 * @throws Error the first rule the chain breaks.
 */
export function checkGrantChain(grants: readonly Obj[], intent: Obj): Obj[] {
  const list = [...grants];
  for (const grant of list) {
    intentOf(grant);
    const proof = grant.proof;
    if (!pyTruthy(grant.issuer) || proof === null || typeof proof !== 'object') {
      throw new Error('Delegation refused: the parent grant is not a signed credential');
    }
  }
  for (let j = 0; j < list.length - 1; j++) {
    const delegatee = intentOf(list[j]).delegatee;
    if (typeof delegatee !== 'string' || !delegatee) {
      throw new Error(`Delegation refused: grant ${j + 1} of the grant chain names no delegatee`);
    }
    const next = issuerOf(list[j + 1]);
    if (delegatee !== next) {
      throw new Error(
        `Delegation refused: grant ${j + 1} of the grant chain names delegatee ` +
          `${quote(delegatee)}, but grant ${j + 2} is issued by ${quote(next)}`
      );
    }
  }
  const links = chainLinks(list, intent);
  const failure = bindingFailure(links);
  if (failure !== null) {
    const [index, reason] = failure;
    throw new Error(
      `Delegation refused: grant ${index + 1} of the grant chain is not bound to the ` +
        `grant before it (${reason})`
    );
  }
  return links;
}

/**
 * The effective capability at the end of a grant chain: the last grant's
 * view, with every dimension it omits inherited from the grants above it (the
 * same fold `effectiveCapability` does over an embedded chain).
 */
export function chainCapability(grants: readonly Obj[], includeTime = true): Obj {
  let effective: Obj | null = null;
  for (const grant of grants) {
    const view = capabilityView(grant, includeTime);
    effective = effective === null ? view : inherit(effective, view);
  }
  if (effective === null) throw new Error('Delegation refused: the grant chain is empty');
  return effective;
}

/**
 * The grant chain to hand the delegatee of `grant`: the grants above it, root
 * first, then `grant` itself.
 *
 * `parent` is what `grant` was signed under: a root grant, an older grant
 * that embeds its chain, or a grant chain. The delegatee passes the result as
 * `parentCredential` when it signs:
 *
 * ```ts
 * const sub = await agent.delegate({ action: 'read', target: 'calendar', resource: url,
 *                                    to: helperDid, parentCredential: myGrants });
 * const handoff = grantChain(myGrants, sub);
 * ```
 *
 * @throws Error `grant` names no delegatee, is not issued by the delegatee of
 *   the last parent grant, or is not bound to it, or the chain itself breaks a
 *   rule of {@link checkGrantChain}.
 * @throws TypeError `parent` is neither a grant nor a grant chain, or `grant`
 *   is not an object.
 */
export function grantChain<T extends object>(parent: T | readonly T[], grant: T): T[] {
  const grants = parentGrants(parent);
  const g = asObj(grant);
  if (g === null) throw new TypeError('grant must be a signed grant (an object)');
  if (!isGrantIntent(intentOf(g))) {
    throw new Error('this credential names no delegatee, so nobody can sign under it');
  }
  checkGrantChain([...grants, g], intentOf(g));
  return [...grants, g] as unknown as T[];
}
