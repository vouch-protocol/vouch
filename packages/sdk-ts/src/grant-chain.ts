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
 * Every rule runs in the Rust core (`core/vouch-core/src/grant_chain.rs`,
 * through `./core`), the code the signer, the verifiers and the fleet check of
 * every Vouch Protocol SDK share, so they agree by construction. The shared
 * vectors in test-vectors/delegation-chain/flat.json are the contract.
 */

import { core, toJsonText } from './core';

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

type Obj = Record<string, unknown>;

/** A value as JSON for the core, or undefined when it has no JSON form (no JCS form). */
function plain(value: unknown): unknown {
  try {
    return JSON.parse(toJsonText(value));
  } catch {
    return undefined;
  }
}

/**
 * Ask the core; its refusal is thrown as the reference raises it. A grant's
 * digest is over the text written here, so it keeps a whole number such as
 * 1e21 as that text (`exact` false), as the shared vector says.
 */
function rule<T>(fn: string, args: Obj, exact = true): T {
  const answer = JSON.parse(core().grantChainRules(toJsonText({ fn, ...args }, exact))) as {
    ok?: T;
    error?: string;
    kind?: string;
  };
  if (answer.error === undefined) return answer.ok as T;
  if (answer.kind === 'digest') throw new GrantDigestError(answer.error);
  if (answer.kind === 'type') throw new TypeError(answer.error);
  throw new Error(answer.error);
}

// ---------------------------------------------------------------------------
// Whom a grant is for
// ---------------------------------------------------------------------------

/** The post-quantum public keys of one agent, as Multikey text (`u...`). */
export interface DelegateeKeys {
  mldsa?: string;
  slhdsa128?: string;
}

/** {@link DelegateeKeys}, and the DID whose grant named them. */
export interface NamedKeys extends DelegateeKeys {
  by: string;
}

/**
 * The line an agent hands to whoever gives it permission: its DID, `=` and
 * its post-quantum public keys (a comma between two). A `did:key` names only
 * its Ed25519 key, so the grant names the others for it. Any other DID
 * publishes its keys, so its line is the DID alone.
 *
 * @example
 * ```ts
 * import { AgentIdentity, agentLine, readAgentLine } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const { did, delegateeKeys } = readAgentLine(agent.agentLine);
 * console.log(agentLine(did, delegateeKeys ?? {}) === agent.agentLine); // true
 * ```
 */
export function agentLine(did: string, keys: DelegateeKeys = {}): string {
  return rule<string>('writeAgentLine', { did, mldsa: keys.mldsa ?? null, slhdsa128: keys.slhdsa128 ?? null });
}

/**
 * The DID and the keys (or null) in an agent's line. A DID alone is a line too.
 *
 * @example
 * ```ts
 * import { AgentIdentity, readAgentLine } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * console.log(readAgentLine(agent.agentLine).did === agent.did); // true
 * ```
 *
 * @throws Error it is neither.
 *
 * @example
 * ```ts
 * import { AgentIdentity, readAgentLine } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const { did, delegateeKeys } = readAgentLine(agent.agentLine);
 * console.log(did === agent.did, delegateeKeys?.mldsa !== undefined); // true true
 * ```
 */
export function readAgentLine(text: string): { did: string; delegateeKeys: DelegateeKeys | null } {
  return rule('readAgentLine', { text });
}

/**
 * What a grant's intent says of the agent it is for: `delegatee`, and
 * `delegateeKeys` when `to` tells its post-quantum keys. `to` is an
 * AgentIdentity, its line ({@link readAgentLine}) or a DID.
 *
 * @throws Error a line that cannot be read.
 */
export function delegateeMembers(to: string | { agentLine: string }): {
  delegatee: string;
  delegateeKeys?: DelegateeKeys;
} {
  const line = typeof to === 'string' ? to : to?.agentLine;
  // A DID, or something the core refuses in its own words.
  if (typeof line !== 'string' || !line.includes('=')) return { delegatee: line };
  const { did, delegateeKeys } = readAgentLine(line);
  return { delegatee: did, ...(delegateeKeys && { delegateeKeys }) };
}

/**
 * The post-quantum keys the grants of a chain name, one more grant down:
 * `named` (`{}` at first) with what `grant`, which has verified, names for
 * its delegatee. `given` are the keys the caller has itself. `byName`: the
 * server names the delegatee itself, below the root's own grant, so only a
 * given key counts for it. A string is the reason the chain is refused. The
 * rule is the core's, for every walk alike.
 */
export function noteNamedKeys(
  named: Record<string, NamedKeys>,
  grant: Obj,
  opts: { requirePostQuantum: boolean; given?: Record<string, DelegateeKeys>; byName?: boolean },
): Record<string, NamedKeys> | string {
  const { requirePostQuantum, given = {}, byName = false } = opts;
  const answer = rule<{ problem?: string; named?: Record<string, NamedKeys> }>('noteNamedKeys', {
    named,
    grant,
    given,
    requirePostQuantum,
    byName,
  });
  return answer.problem ?? (answer.named as Record<string, NamedKeys>);
}

/** The list form of a chain argument; refused when it is not plain JSON. */
function plainList(values: readonly unknown[], what: string): unknown[] {
  // A missing (undefined) grant is no object: the core refuses it as one.
  const list = plain(values.map((v) => (v === undefined ? null : v)));
  if (list === undefined) throw new Error(`Delegation refused: the ${what} is not plain JSON`);
  return list as unknown[];
}

/**
 * The digest of a grant, the value a sub-grant puts in
 * `credentialSubject.parentGrantDigest`.
 *
 * `"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant)))`, over the whole
 * grant object, its proof (or proof set) included.
 *
 * A revoked list holds another digest, of the grant without its proof: write
 * it with `vouch revoke grant.json`.
 *
 * @param grant the signed grant, as an object.
 * @returns the digest string: "u" and 46 base64url characters.
 * @throws GrantDigestError the grant is not a JSON object, or it is not plain
 *   JSON, so it has no JCS form.
 *
 * @example
 * ```ts
 * import { AgentIdentity, grantDigest } from '@vouch-protocol-official/sdk';
 *
 * const root = await AgentIdentity.create(undefined, { persist: false });
 * const helper = await AgentIdentity.create(undefined, { persist: false });
 * const grant = await root.delegate({
 *   action: 'read', target: 'reports-api', resource: 'reports', to: helper.did,
 * });
 * console.log(grantDigest(grant).startsWith('u')); // true
 * ```
 */
export function grantDigest(grant: unknown): string {
  if (grant === null || typeof grant !== 'object' || Array.isArray(grant)) {
    throw new GrantDigestError('a grant must be a JSON object');
  }
  let text: string;
  try {
    text = toJsonText(grant, false);
  } catch (e) {
    // The kind only: an error's own message or name can carry the value.
    const kind = e instanceof RangeError ? 'RangeError' : e instanceof TypeError ? 'TypeError' : 'Error';
    throw new GrantDigestError(`not plain JSON (${kind})`);
  }
  return rule<string>('grantDigest', { grant: JSON.parse(text) }, false);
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
  if (subject === null || typeof subject !== 'object' || Array.isArray(subject)) return null;
  const value = plain(subject);
  // A member JSON cannot carry is left out, as it is never signed; a value
  // with no JSON form is not plain JSON at all.
  if (value === undefined) return REASON_MALFORMED;
  return rule<string | null>('bindingFieldsProblem', { subject: value });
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
  const value = plain([...chain]);
  if (value === undefined) return REASON_MALFORMED;
  return rule<string | null>('chainBindingProblem', { chain: value });
}

/** True when a grant's intent marks it as a replica grant (`replicaOf`). */
export function isReplicaGrant(grant: unknown): boolean {
  const value = plain(grant);
  return value !== undefined && rule<boolean>('isReplicaGrant', { grant: value });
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
  const list = [...presented];
  const values = list.map(plain);
  const broken = values.findIndex((v, i) => v === undefined && list[i] !== undefined);
  if (broken < 0) {
    // A missing (undefined) credential is no object: the core refuses it as one.
    const credentials = values.map((v) => (v === undefined ? null : v));
    return rule<[number, string] | null>('presentedChainProblem', { credentials });
  }
  // A credential with no JCS form (JSON never carries one; only an object
  // built in memory can): what comes before it is checked as usual, and the
  // first credential bound to it, or the credential itself after the first,
  // is malformed. A lone first credential has nothing to be bound to.
  const before = rule<[number, string] | null>('presentedChainProblem', { credentials: values.slice(0, broken) });
  if (before !== null) return before;
  if (broken > 0) return [broken, REASON_MALFORMED];
  return list.length > 1 ? [1, REASON_MALFORMED] : null;
}

/**
 * True when an intent names a delegatee (a non-empty string), so what is
 * signed with it is a grant.
 */
export function isGrantIntent(intent: unknown): boolean {
  const value = plain(intent);
  return value !== undefined && rule<boolean>('isGrantIntent', { intent: value });
}

/**
 * Why a grant for `resource` would cover less than its maker means, with the
 * fix, or undefined. In a grant `*` and `**` are ordinary characters, so a
 * grant for `reports/**` covers only that text and never `reports/q3`.
 * Wildcards belong in policy rules. A grant already covers everything under
 * its resource, so the fix is what stands before the first `*`.
 */
export function grantResourceProblem(resource: unknown): string | undefined {
  if (typeof resource !== 'string' || !resource.includes('*')) return undefined;
  return rule<string | null>('grantResourceProblem', { resource }) ?? undefined;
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
  const value = plain(parent);
  if (value === undefined && parent !== undefined) throw new Error(PARENT_NOT_PLAIN_JSON);
  return rule<Obj[]>('parentGrants', { parent: value ?? null });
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
  return rule<Obj[]>('chainLinks', { grants: plainList(grants, 'grant chain'), intent: plain(intent) ?? null });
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
  return rule<Obj[]>('checkGrantChain', { grants: plainList(grants, 'grant chain'), intent: plain(intent) ?? null });
}

/**
 * The effective capability at the end of a grant chain: the last grant's
 * view, with every dimension it omits inherited from the grants above it (the
 * same fold `effectiveCapability` does over an embedded chain).
 */
export function chainCapability(grants: readonly Obj[], includeTime = true): Obj {
  return rule<Obj>('chainCapability', { grants: plainList(grants, 'grant chain'), includeTime });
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
 *
 * @example
 * ```ts
 * import { AgentIdentity, grantChain } from '@vouch-protocol-official/sdk';
 *
 * const root = await AgentIdentity.create(undefined, { persist: false });
 * const manager = await AgentIdentity.create(undefined, { persist: false });
 * const worker = await AgentIdentity.create(undefined, { persist: false });
 * const reports = 'https://files.example.com/reports';
 * const grant = await root.delegate({ action: 'read', target: 'files', resource: reports, to: manager.did });
 * const sub = await manager.delegate({
 *   action: 'read', target: 'files', resource: `${reports}/2026`, to: worker.did, parentCredential: grant,
 * });
 * console.log(grantChain(grant, sub).length); // 2
 * ```
 */
export function grantChain<T extends object>(parent: T | readonly T[], grant: T): T[] {
  const p = plain(parent);
  if (p === undefined) throw new Error(PARENT_NOT_PLAIN_JSON);
  return rule<T[]>('grantChain', { parent: p, grant: plain(grant) ?? null });
}
