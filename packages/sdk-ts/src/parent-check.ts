/**
 * Checking the signatures of parent grants before anything is signed under
 * them. The Rust core checks them as part of signing; this module hands it the
 * keys the caller has, and says what could not be checked because a key is not
 * at hand. Nothing is fetched.
 */

import { core, coreMessage, toJsonText } from './core';
import { PARENT_NOT_PLAIN_JSON, parentGrants } from './grant-chain';
import { keyText, mldsaText, shownDid, slhdsaText } from './verifier';
import type { PublicKeyInput } from './verifier';

/**
 * A grant issuer's keys: its Ed25519 key, or an object that can hold its
 * post-quantum keys too (a policy's pinned key, say). A post-quantum key makes
 * that proof required.
 */
export type GrantKey = PublicKeyInput | GrantKeySet;

/** A grant issuer's keys, one for each kind of proof. */
export interface GrantKeySet {
  ed25519?: PublicKeyInput | null;
  mldsa44?: Uint8Array | string | null;
  slhdsa128?: Uint8Array | string | null;
}

/** What the signatures of parent grants are checked with. A did:key grant needs none of it. */
export interface GrantKeySource {
  /** Answers a grant issuer's DID with its key; null or undefined when it is not known. */
  keyResolver?: (did: string) => GrantKey | null | undefined | Promise<GrantKey | null | undefined>;
  /** DID documents of grant issuers, by DID. */
  documents?: Record<string, unknown>;
}

/** One thing that could not be checked about a parent grant: its issuer's key is not at hand. */
export interface UncheckedGrant {
  /** The issuer of the grant. */
  did: string;
  what: 'signature' | 'post-quantum proof';
  /** Names the grant (see `grantDigest`). */
  grantDigest: string;
}

/** The answer of {@link checkParentGrants}. */
export interface GrantCheck {
  /** Why signing under the grants is refused, or null. */
  refusal: string | null;
  /** What no key was at hand for. */
  unchecked: UncheckedGrant[];
}

type Obj = Record<string, unknown>;

const MEMBERS = ['documents', 'resolvedKeys', 'mldsa44Keys', 'slhdsa128Keys'] as const;

/**
 * The `documents`, `resolvedKeys` and post-quantum key members of a signing
 * request: the keys `source` holds for the issuers in `parent`.
 *
 * @example
 * ```ts
 * import { AgentIdentity, knownGrantKeys } from '@vouch-protocol-official/sdk';
 *
 * const [company, agent] = [await AgentIdentity.create(), await AgentIdentity.create()];
 * const grant = await company.delegate({ to: agent.did, action: 'read', target: 'files', resource: 'reports' });
 * const document = { id: company.did }; // in practice, the issuer's DID document
 * const keys = await knownGrantKeys(grant, { documents: { [company.did]: document } });
 * console.log(Object.keys(keys)); // [ 'documents' ]
 * ```
 */
export async function knownGrantKeys(parent: unknown, source: GrantKeySource): Promise<Obj> {
  const out: Obj = {};
  if (!source.keyResolver && !source.documents) return out;
  let grants: Obj[];
  try {
    grants = parentGrants(parent);
  } catch {
    return out; // signing refuses it, and says why
  }
  const put = (member: (typeof MEMBERS)[number], did: string, value: unknown): void => {
    const map = (out[member] ??= Object.create(null) as Obj) as Obj;
    map[did] = value;
  };
  const dids = new Set(grants.map(issuerDid).filter((did): did is string => did !== null));
  for (const did of dids) {
    if (source.documents && Object.hasOwn(source.documents, did) && /^did:web(vh)?:/.test(did)) {
      put('documents', did, source.documents[did]);
    }
    if (!source.keyResolver) continue;
    let key: GrantKey | null | undefined;
    try {
      key = await source.keyResolver(did);
    } catch {
      put('resolvedKeys', did, false); // a lookup that failed knows no usable key: refuse
      continue;
    }
    if (key === null || key === undefined) continue;
    const keys: GrantKeySet = isKeySet(key) ? key : { ed25519: key };
    if (keys.mldsa44 !== null && keys.mldsa44 !== undefined) put('mldsa44Keys', did, mldsaText(keys.mldsa44));
    if (keys.slhdsa128 !== null && keys.slhdsa128 !== undefined) put('slhdsa128Keys', did, slhdsaText(keys.slhdsa128));
    if (keys.ed25519 !== null && keys.ed25519 !== undefined) put('resolvedKeys', did, keyText(keys.ed25519));
  }
  return out;
}

function isKeySet(key: GrantKey): key is GrantKeySet {
  return typeof key === 'object' && ('ed25519' in key || 'mldsa44' in key || 'slhdsa128' in key);
}

function issuerDid(grant: Obj): string | null {
  const issuer = grant.issuer;
  const did = issuer !== null && typeof issuer === 'object' ? (issuer as Obj).id : issuer;
  return typeof did === 'string' && did.startsWith('did:') ? did : null;
}

/**
 * Check the signatures of a grant, or of every grant in a grant chain, with
 * the keys at hand. Signing runs the same check by itself, so call this only
 * to look at a grant before you use it. Nothing is fetched.
 *
 * @example
 * ```ts
 * import { AgentIdentity, checkParentGrants } from '@vouch-protocol-official/sdk';
 *
 * const [company, agent] = [await AgentIdentity.create(), await AgentIdentity.create()];
 * const grant = await company.delegate({ to: agent.did, action: 'read', target: 'files', resource: 'reports' });
 * const { refusal, unchecked } = await checkParentGrants(grant);
 * console.log(refusal); // null when every signature that could be checked is good
 * console.log(unchecked.length); // 0 when the key of every grant was at hand
 * ```
 */
export async function checkParentGrants(parent: unknown, source: GrantKeySource = {}): Promise<GrantCheck> {
  let parentCredential: unknown;
  try {
    parentCredential = JSON.parse(toJsonText(parent));
  } catch {
    throw new Error(PARENT_NOT_PLAIN_JSON);
  }
  return ask({ parentCredential, now: new Date().toISOString(), ...(await knownGrantKeys(parentCredential, source)) });
}

function ask(request: Obj): GrantCheck {
  try {
    return JSON.parse(core().checkParentGrants(toJsonText(request))) as GrantCheck;
  } catch (error) {
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    const message = coreMessage(error).replace(/^json error: /, '');
    throw message.startsWith('parent_credential must be') ? new TypeError(message) : new Error(message);
  }
}

/** True when nothing can be left unchecked: every grant is from a did:key, which is its own key, with one proof. */
function allChecked(parent: unknown): boolean {
  return parentGrants(parent).every(
    (grant) => issuerDid(grant)?.startsWith('did:key:') && grant.proof !== null && !Array.isArray(grant.proof)
  );
}

const told = new Set<string>();

/** One warning for each parent grant that a signing request could not check. */
export function sayUnchecked(request: Obj): void {
  if (request.parentCredential === undefined || allChecked(request.parentCredential)) return;
  const asked: Obj = { parentCredential: request.parentCredential, now: request.now };
  for (const member of MEMBERS) if (request[member] !== undefined) asked[member] = request[member];
  for (const { did, what, grantDigest } of ask(asked).unchecked) {
    const key = `${what} ${grantDigest}`;
    if (told.has(key)) continue;
    if (told.size >= 1024) told.clear();
    told.add(key);
    console.warn(
      `Vouch Protocol: the ${what} of the grant from ${shownDid(did)} was not checked here, because that issuer's key is not ` +
        'at hand. Whoever receives the call checks it.'
    );
  }
}
