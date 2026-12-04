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
 * - Binding fields: a `parentGrantDigest` that is present must be a string, a
 *   `delegationChain` that is present must be a list, and one credential
 *   never carries a digest together with a non-empty `delegationChain`.
 *   Anything else is `malformed_delegation`. This holds for every grant in a
 *   chain, for every credential in a fleet chain, and for the credential being
 *   verified itself.
 * - Binding (checked by verifiers for every embedded chain, and by signers
 *   before they sign): the first link's grant is a root grant (no digest, no
 *   embedded chain). Every later link's grant either carries the digest of the
 *   grant before it, or (the older nested form) embeds a chain that is
 *   JCS-equal to the links before it in the credential.
 * - Fleet chains (credentials presented one by one, root first): credential 0
 *   names no parent. A later credential with a digest carries the digest of
 *   the credential before it; one with a non-empty `delegationChain` ends that
 *   chain with a link whose grant is JCS-equal to the credential before it.
 * - Signing: before a signer signs under a grant chain it checks the chain
 *   from its link fields: every grant signed and issued by a DID, each
 *   delegatee the next grant's issuer, every grant bound to the one before it,
 *   no grant broader than the one before it (time included), and every link
 *   copied from an older nested grant naming that grant's issuer and
 *   delegatee.
 *
 * Every rule lives here, and the signer, the verifiers and the fleet check
 * call into this module, so they agree by construction. A port of
 * `vouch/grant_chain.py`; the shared vectors in
 * test-vectors/delegation-chain/flat.json are the contract.
 */

import { sha256 } from '@noble/hashes/sha256';

import { capabilityView, firstBroaderStep, inherit, malformedDimension } from './attenuation';
import { canonicalizeToString } from './jcs';
import { pyDeepCopy, pyEqual, pyPrefix, pyRepr, pyTruthy } from './pycompat';

/** The reason a grant in a chain is not bound to the grant before it. */
export const REASON_PARENT_MISMATCH = 'delegation_parent_mismatch';
/** The reason a binding field is present but malformed, or cannot be hashed. */
export const REASON_MALFORMED = 'malformed_delegation';
/** A chain that goes on past a replica grant: a replica cannot hand its authority on. */
export const REASON_REPLICA_CHAIN_TOO_LONG = 'replica_chain_too_long';
/** The intent field that marks a replica grant. */
export const REPLICA_OF = 'replicaOf';

/** The credentialSubject field where a sub-grant names its direct parent grant. */
export const PARENT_GRANT_DIGEST = 'parentGrantDigest';

/** The refusal when a single grant that names a parent grant is passed alone. */
export const NAMES_PARENT_GRANT =
  'this grant names a parent grant; pass the whole grant chain (a list, root first)';

/**
 * The line a verify command or tool adds for a credential that carries a
 * `parentGrantDigest` (it verifies alone; its chain is checked apart).
 */
export const SUB_GRANT_NOTE = 'This is a sub-grant: verify it with its grant chain.';

/**
 * The refusal when a signer is handed a parent grant that has no JCS form (a
 * NaN or infinite number, a lone surrogate, or a type JSON cannot carry).
 */
export const PARENT_NOT_PLAIN_JSON =
  'Delegation refused: the parent grant is not plain JSON, so it has no digest';

/** The refusal for a grant that is not an object, or whose subject carries no intent object. */
const NO_INTENT = 'Delegation refused: the parent grant carries no intent object';

// The multihash prefix of a SHA-256 digest: code 0x12, length 0x20 (32 bytes).
const MULTIHASH_SHA2_256 = [0x12, 0x20];

// The classical cryptosuite whose proofValue a link binds to.
const EDDSA_JCS_2022 = 'eddsa-jcs-2022';

type Obj = Record<string, unknown>;

/**
 * A grant cannot be put in JCS form (it is not plain JSON: a NaN or infinite
 * number, a lone surrogate, or a type JSON cannot carry), so it has no digest.
 * Verifiers report it as `malformed_delegation`.
 *
 * The message names the kind of error only (for example
 * `"not plain JSON (RangeError)"`), never any part of the value.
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
    // The kind only: an error's own message or name can carry the value.
    const kind = e instanceof RangeError ? 'RangeError' : e instanceof TypeError ? 'TypeError' : 'Error';
    throw new GrantDigestError(`not plain JSON (${kind})`);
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

/** The grant's `credentialSubject`; `{}` when the grant is not an object or its subject is not one. */
function subjectOf(grant: unknown): Obj {
  const g = asObj(grant);
  return (g ? asObj(g.credentialSubject) : null) ?? {};
}

/**
 * The shape of a credential's own binding fields, read from its
 * `credentialSubject`: null when they are well formed, otherwise
 * `malformed_delegation`.
 *
 * - `parentGrantDigest` present and not a string     -> malformed_delegation
 * - `delegationChain` present and not a list         -> malformed_delegation
 * - a digest together with a non-empty
 *   `delegationChain`                                -> malformed_delegation
 *
 * A present null, number or object is malformed, never absent (D29); a member
 * whose value is `undefined` is absent (JSON cannot carry it, and it is never
 * signed). An empty `delegationChain` is no chain. The verifiers apply this to
 * the credential they verify (its shape check), to every grant in an embedded
 * chain and to every credential in a fleet chain.
 *
 * @param subject the credential's `credentialSubject`; anything that is not an
 *   object carries no binding fields.
 */
export function bindingFieldsProblem(subject: unknown): string | null {
  const s = asObj(subject);
  if (s === null) return null;
  const hasDigest = has(s, PARENT_GRANT_DIGEST);
  if (hasDigest && typeof s[PARENT_GRANT_DIGEST] !== 'string') return REASON_MALFORMED;
  if (has(s, 'delegationChain') && !Array.isArray(s.delegationChain)) return REASON_MALFORMED;
  if (hasDigest && Array.isArray(s.delegationChain) && s.delegationChain.length > 0) return REASON_MALFORMED;
  return null;
}

/**
 * [index of the link, reason] for the first link whose grant is not bound to
 * the grant before it, or null. Links are checked in order; for each one: the
 * binding fields' shape ({@link bindingFieldsProblem}), then the binding.
 */
function bindingFailure(chain: readonly unknown[]): [number, string] | null {
  for (let i = 0; i < chain.length; i++) {
    const link = asObj(chain[i]);
    const grant = link ? asObj(link.parentCredential) : null;
    if (grant === null) return [i, REASON_MALFORMED];
    const subject = subjectOf(grant);
    const malformed = bindingFieldsProblem(subject);
    if (malformed !== null) return [i, malformed];
    const hasDigest = has(subject, PARENT_GRANT_DIGEST);
    const embedded = Array.isArray(subject.delegationChain) ? (subject.delegationChain as unknown[]) : [];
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
 * - the link carries no grant object                     -> malformed_delegation
 * - `parentGrantDigest` present but not a string, or `delegationChain`
 *   present but not a list                               -> malformed_delegation
 * - the grant carries a digest and a non-empty embedded
 *   chain ({@link bindingFieldsProblem})                 -> malformed_delegation
 * - first link: the grant carries a digest or a non-empty
 *   embedded chain (not a root grant)                    -> delegation_parent_mismatch
 * - later links: the digest is the digest of the previous
 *   link's grant, or the embedded chain is JCS-equal to
 *   the links before this one; neither                   -> delegation_parent_mismatch
 * - a grant or the chain has no JCS form                 -> malformed_delegation
 *
 * Then, once every link is bound: a replica grant (its intent carries
 * `replicaOf`) anywhere but in the last link -> replica_chain_too_long (a
 * replica cannot hand its authority on).
 *
 * Verifiers run it at the end of the pre-filter, before any key is resolved,
 * and only when every link's `parentCredential` is an object. A link without
 * one is malformed here.
 *
 * @param chain the delegation links, root first.
 */
export function chainBindingProblem(chain: readonly unknown[]): string | null {
  const failure = bindingFailure(chain);
  if (failure !== null) return failure[1];
  return replicaFailure(chain) === null ? null : REASON_REPLICA_CHAIN_TOO_LONG;
}

/** True when a grant's intent marks it as a replica grant (`replicaOf`). */
export function isReplicaGrant(grant: unknown): boolean {
  const intent = subjectOf(grant).intent;
  return intent !== null && typeof intent === 'object' && !Array.isArray(intent) && REPLICA_OF in (intent as Obj);
}

/** The index of the first link before the last whose grant is a replica grant, or null. */
function replicaFailure(chain: readonly unknown[]): number | null {
  for (let i = 0; i + 1 < chain.length; i++) {
    const link = chain[i];
    const grant = link !== null && typeof link === 'object' ? (link as Obj).parentCredential : undefined;
    if (isReplicaGrant(grant)) return i;
  }
  return null;
}

/**
 * The binding rule for credentials presented one by one, root first (a fleet
 * chain): [index, reason] for the first credential that breaks it, or null.
 *
 * For each credential, in order (first failure wins):
 *
 * - the credential is not an object                     -> malformed_delegation
 *   (the fleet verifier refuses it before this runs:
 *   "credential {i} is not a JSON object")
 * - `parentGrantDigest` present and not a string,
 *   `delegationChain` present and not a list, or a
 *   digest together with a non-empty
 *   `delegationChain`                                   -> malformed_delegation
 * - credential 0 carries a digest or a non-empty
 *   `delegationChain` (it is not a root grant)           -> delegation_parent_mismatch
 * - credential i >= 1 carries a digest that is not the
 *   digest of credential i-1                            -> delegation_parent_mismatch
 * - credential i >= 1 carries a non-empty
 *   `delegationChain` (an older nested sub-grant, or a
 *   credential that embeds its chain) whose last link's
 *   `parentCredential` is not an object JCS-equal to
 *   credential i-1                                      -> delegation_parent_mismatch
 * - a credential, or that last link's grant, has no
 *   JCS form                                            -> malformed_delegation
 *
 * A credential with neither binding is read as before (its place in the
 * chain is checked by the issuer and delegatee walk).
 *
 * Any iterable works (it is read into a list first), a one-pass iterator
 * included.
 *
 * @param presented the presented credentials, root grant first.
 */
export function presentedChainProblem(presented: Iterable<unknown>): [number, string] | null {
  // Read once: credential i is compared with credential i-1.
  const credentials = Array.from(presented);
  for (let i = 0; i < credentials.length; i++) {
    const cred = asObj(credentials[i]);
    if (cred === null) return [i, REASON_MALFORMED];
    const subject = subjectOf(cred);
    const malformed = bindingFieldsProblem(subject);
    if (malformed !== null) return [i, malformed];
    const hasDigest = has(subject, PARENT_GRANT_DIGEST);
    const embedded = Array.isArray(subject.delegationChain) ? (subject.delegationChain as unknown[]) : [];
    if (i === 0) {
      // The first credential is a root grant: it names nothing above it.
      if (hasDigest || embedded.length > 0) return [i, REASON_PARENT_MISMATCH];
      continue;
    }
    if (!hasDigest && embedded.length === 0) continue;
    // Credential i-1 is an object: the loop refused it otherwise.
    const previous = credentials[i - 1] as Obj;
    let bound: boolean;
    try {
      if (hasDigest) {
        bound = subject[PARENT_GRANT_DIGEST] === grantDigest(previous);
      } else {
        // The older nested form, or a credential that embeds its chain: the
        // chain it carries ends at the credential before it.
        const last = asObj(embedded[embedded.length - 1]);
        const lastGrant = last ? asObj(last.parentCredential) : null;
        bound = lastGrant !== null && jcs(lastGrant) === jcs(previous);
      }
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

function embeddedChain(grant: unknown): unknown[] {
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

/**
 * The grant's intent object. A grant that is not an object, or whose subject
 * carries no intent object, is refused with the same text.
 */
function intentOf(grant: unknown): Obj {
  const intent = asObj(subjectOf(grant).intent);
  if (intent === null) throw new Error(NO_INTENT);
  return intent;
}

/**
 * The proof value a delegation link binds to its grant: the grant's own
 * proofValue, or for a proof set its eddsa-jcs-2022 member's, falling back to
 * the first member whose proofValue is a non-empty string. Empty when there is none.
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
      if (o && typeof o.proofValue === 'string' && o.proofValue) return o.proofValue;
    }
    return '';
  }
  const o = asObj(proof);
  return o ? text(o.proofValue) : '';
}

function orNull(value: unknown): unknown {
  return value === undefined ? null : value;
}

/** The grant's issuer: the string, or the `id` of an issuer object. */
function issuerOf(grant: unknown): unknown {
  const g = asObj(grant);
  let issuer = g ? g.issuer : undefined;
  const o = asObj(issuer);
  if (o !== null) issuer = o.id;
  return issuer;
}

/**
 * The delegation link for one grant (Specification 9.2), in the shape every
 * verifier reads: the intent is the one signed at the next step.
 *
 * The link's issuer is the grant's issuer as a string (the `id` of an issuer
 * object). The intent and the grant are deep copies, so the link shares
 * nothing with the caller's objects. `parentProofValue` is the first 64
 * characters of the proof value, counted in code points as Python counts them.
 */
function linkFor(grant: Obj, intent: Obj): Obj {
  const issuer = issuerOf(grant);
  return {
    issuer: typeof issuer === 'string' ? issuer : '',
    subject: orNull(intentOf(grant).delegatee),
    intent: pyDeepCopy(intent),
    validFrom: orNull(grant.validFrom),
    validUntil: orNull(grant.validUntil),
    parentProofValue: pyPrefix(proofBinding(grant), 64),
    parentCredential: pyDeepCopy(grant),
  };
}

/**
 * The delegation links for a credential signed under `grants` (root first)
 * with `intent`: one link per grant. Link j's intent is the intent of grant
 * j+1, and the last link's is `intent`.
 *
 * When a grant embeds the chain above it (the older nested form), the links
 * before it are copied from it verbatim, so they stay JCS-equal to what that
 * grant signed. Each copied link must carry grant i of the chain, name grant
 * i's issuer as its issuer, and name grant i's delegatee as its subject.
 *
 * Every link is a deep copy: the result shares no object with `grants`,
 * `intent` or the links a nested grant embeds.
 *
 * @throws Error a grant is not an object or carries no intent object
 *   ("Delegation refused: the parent grant carries no intent object", checked
 *   for every grant first), the grants before an older nested grant are not
 *   the ones it embeds, or a link it embeds names another issuer or subject
 *   than its grant.
 */
export function chainLinks(grants: readonly Obj[], intent: Obj): Obj[] {
  const list = [...grants];
  for (const grant of list) intentOf(grant);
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
    for (let i = 0; i < embedded.length; i++) {
      // Every embedded entry is a link object: `same` refused it otherwise.
      const link = embedded[i] as Obj;
      if (!pyEqual(link.issuer, issuerOf(list[i]))) {
        throw new Error(
          `Delegation refused: grant ${j + 1} of the grant chain embeds a link ` +
            `whose issuer is not the issuer of grant ${i + 1}`
        );
      }
      if (!pyEqual(link.subject, intentOf(list[i]).delegatee)) {
        throw new Error(
          `Delegation refused: grant ${j + 1} of the grant chain embeds a link ` +
            `whose subject is not the delegatee of grant ${i + 1}`
        );
      }
    }
    links = pyDeepCopy(embedded as Obj[]);
    start = j;
    break;
  }
  for (let j = start; j < list.length; j++) {
    const stepIntent = j + 1 < list.length ? intentOf(list[j + 1]) : intent;
    links.push(linkFor(list[j], stepIntent));
  }
  return links;
}

/**
 * Check a grant chain from its link fields and build the links for `intent`
 * signed under it (see {@link chainLinks}).
 *
 * The rules, in order (first failure wins):
 *
 * - each grant is an object whose subject carries an intent object
 *   ("Delegation refused: the parent grant carries no intent object"), is
 *   signed, and is issued by a DID string (an issuer object's string `id`
 *   counts, and the link carries the string);
 * - each grant's delegatee is the next grant's issuer;
 * - a link copied from an older nested grant names that grant's issuer and
 *   delegatee ({@link chainLinks});
 * - every grant is bound to the grant before it ({@link chainBindingProblem});
 * - with two grants or more: the first grant writes down every dimension in a
 *   form that can be compared, time included ("Delegation refused: grant 1 of
 *   the grant chain has a malformed '{dimension}'", `malformedDimension`), and
 *   no grant is broader than the grants before it on any dimension, time
 *   included (`firstBroaderStep` over the grants), so a window clamped to the
 *   last grant sits inside every grant above it.
 *
 * Who the last delegatee is, and whether `intent` stays inside the chain, are
 * the signer's checks. No signature is checked here: the verifier checks every
 * grant's proof. Values in the refusal texts are quoted as Python's `repr`
 * quotes them, so every language refuses with the same words.
 *
 * @throws Error the first rule the chain breaks.
 */
export function checkGrantChain(grants: readonly Obj[], intent: Obj): Obj[] {
  const list = [...grants];
  for (let j = 0; j < list.length; j++) {
    const grant = list[j];
    intentOf(grant);
    const proof = grant.proof;
    if (!pyTruthy(grant.issuer) || proof === null || typeof proof !== 'object') {
      throw new Error('Delegation refused: the parent grant is not a signed credential');
    }
    if (typeof issuerOf(grant) !== 'string') {
      throw new Error(
        `Delegation refused: grant ${j + 1} of the grant chain has an issuer that ` +
          'is not a string or an object with a string id'
      );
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
          `${pyRepr(delegatee)}, but grant ${j + 2} is issued by ${pyRepr(next)}`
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
  let replica = replicaFailure(links);
  if (replica === null && grants.length > 0 && isReplicaGrant(grants[grants.length - 1]) && isGrantIntent(intent)) {
    replica = grants.length - 1;
  }
  if (replica !== null) {
    throw new Error(
      `Delegation refused: grant ${replica + 1} of the grant chain is a replica grant, and a replica ` +
        'cannot hand its authority on (replica_chain_too_long)'
    );
  }
  // A single grant has no grant before it; the signer checks the new intent
  // against it.
  if (list.length > 1) {
    const views = list.map((g) => capabilityView(g));
    // A malformed bound on the first grant is named as such: nothing in the
    // chain can be shown to sit inside it.
    let dimension = malformedDimension(views[0]);
    if (dimension !== null) {
      throw new Error(`Delegation refused: grant 1 of the grant chain has a malformed ${pyRepr(dimension)}`);
    }
    dimension = firstBroaderStep(views);
    if (dimension !== null) {
      throw new Error(
        'Delegation refused: a grant in the grant chain is broader than the grant ' +
          `before it on ${pyRepr(dimension)}`
      );
    }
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
 * The result is a deep copy: it shares no object with `parent` or `grant`, so
 * changing one never changes the other.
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
  return pyDeepCopy([...grants, g]) as unknown as T[];
}
