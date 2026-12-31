/**
 * A2A adapter: check the Vouch Credential on an Agent Card. Mirrors
 * vouch/guard/a2a.py.
 *
 * The card's `vouchCredential` must name the action `operate`, the card's url
 * as its target (else its name), `a2a:agent-card` as its resource, and carry
 * the digest of the whole card (`intent.cardDigest`). Every address where the
 * agent may be called must be plain https and belong to the agent that signed.
 */

import { helpFor } from '../help';
import { delegatesAccepted, type TrustPolicy } from '../policy';
import {
  cardAddresses,
  cardDigest,
  cardIdentity,
  cardUrl,
  foreignAddress,
  isHttpsAddress,
  issuerOwnsUrl,
  unreadableAddress,
  VOUCH_CARD_FIELD,
} from './cards';
import {
  addFixedWords,
  DETAIL_NOT_OBJECT,
  Guard,
  REASON_MISMATCH,
  REASON_NOT_READABLE,
  REASON_UNTRUSTED_ISSUER,
  recordRefusal,
  type Decision,
} from './engine';

export const CARD_ACTION = 'operate';
export const CARD_RESOURCE = 'a2a:agent-card';

/** The refusal detail for a card whose content does not match its credential. */
export const DETAIL_CARD_CHANGED =
  'the card does not match its credential: it was changed after signing, or the ' +
  'credential was signed for another card';
/** The refusal details for the addresses in a card. The log says which one. */
export const DETAIL_CARD_ADDRESS = 'an address in the card is not a plain https address';
export const DETAIL_CARD_FOREIGN = 'an address in the card does not belong to the agent that signed it';

export interface CheckAgentCardOptions {
  /** Mark the credential used once every check passed, and hold it to the single-use lifetime cap. */
  singleUse?: boolean;
}

/**
 * Decide whether an Agent Card's credential is good for this card. A card is a
 * published document, so it is not marked used unless `singleUse` is set.
 *
 * @example
 * ```ts
 * import { checkAgentCard, Guard, policyFromObject } from '@vouch-protocol-official/sdk';
 *
 * const policy = policyFromObject({ version: 1, target: 'files', trust: { issuers: ['did:web:peer.example.com'] },
 *   rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }] });
 * const decision = await checkAgentCard(new Guard(policy), { name: 'Peer', url: 'https://peer.example.com/a2a' });
 * console.log(decision.allowed); // false: the card carries no credential
 * ```
 */
export async function checkAgentCard(
  guard: Guard,
  card: unknown,
  options: CheckAgentCardOptions = {},
): Promise<Decision> {
  if (!(guard instanceof Guard)) throw new TypeError('checkAgentCard takes a Guard');
  if (card === null || typeof card !== 'object' || Array.isArray(card)) {
    // Refused before the guard is asked: recorded and logged as its own are.
    const help = helpFor(REASON_NOT_READABLE, DETAIL_NOT_OBJECT);
    return recordRefusal(
      guard,
      { allowed: false, reason: REASON_NOT_READABLE, detail: DETAIL_NOT_OBJECT, ...(help ? { help } : {}) },
      { action: CARD_ACTION, resource: CARD_RESOURCE, transport: 'a2a', logResource: CARD_RESOURCE },
    );
  }
  addFixedWords(DETAIL_CARD_CHANGED, DETAIL_CARD_ADDRESS, DETAIL_CARD_FOREIGN);
  const given = card as Record<string, unknown>;
  const call = {
    action: CARD_ACTION,
    resource: CARD_RESOURCE,
    target: cardIdentity(given),
    transport: 'a2a',
    consume: false,
    logResource: CARD_RESOURCE,
  };
  // The card checks run after the guard's own and before the credential is
  // marked used, so a refused card leaves it unused.
  const credential = Object.prototype.hasOwnProperty.call(given, VOUCH_CARD_FIELD) ? given[VOUCH_CARD_FIELD] : undefined;
  return guard.checked(credential, call, {
    singleUse: options.singleUse === true,
    then: (decision) => cardRefusal(guard.policy.trust, given, decision),
  });
}

/** Undefined when the verified credential is good for this card, else the refusal. */
function cardRefusal(trust: TrustPolicy, card: Record<string, unknown>, decision: Decision): Decision | undefined {
  const passport = decision.passport as Record<string, unknown>;
  const issuer = decision.issuer;
  const refuse = (reason: string, detail: string | undefined, note?: string): Decision => ({
    allowed: false,
    reason,
    ...(detail !== undefined ? { detail } : {}),
    issuer,
    ...(note !== undefined ? { note } : {}),
  });
  let digest: string | undefined;
  try {
    digest = cardDigest(card);
  } catch {
    digest = undefined;
  }
  if (digest === undefined || (passport.intent as Record<string, unknown>).cardDigest !== digest) {
    return { ...refuse(REASON_MISMATCH, DETAIL_CARD_CHANGED), passport };
  }
  const addresses = cardAddresses(card);
  const unreadable = unreadableAddress(addresses);
  if (unreadable !== undefined) {
    return { ...refuse(REASON_NOT_READABLE, DETAIL_CARD_ADDRESS, unreadable.place()), passport };
  }
  const signer = passport.issuer as string;
  if (trust.issuers.includes(signer) || trust.keys.has(signer) || trust.roots.includes(signer)) return undefined;
  const grants = grantsOfARoot(passport, trust);
  const foreign = foreignAddress(addresses, signer, grants);
  const url = cardUrl(card);
  if (foreign === undefined && (grants.length > 0 || url !== undefined)) return undefined;
  let detail = issuer;
  if (foreign !== undefined && (grants.length > 0 || issuerOwnsUrl(signer, url))) {
    // The issuer is fine, one more address is not: it is somebody else's or
    // outside the grant. Or, with no grant, it is not https.
    const plain = grants.length > 0 || isHttpsAddress(foreign.value);
    detail = plain ? DETAIL_CARD_FOREIGN : DETAIL_CARD_ADDRESS;
  }
  return refuse(REASON_UNTRUSTED_ISSUER, detail, foreign?.place());
}

/**
 * The intent of every grant the credential is signed under, when the policy
 * accepts delegates and the verified chain starts at one of `trust.roots`.
 */
function grantsOfARoot(passport: Record<string, unknown>, trust: TrustPolicy): unknown[] {
  if (!delegatesAccepted(trust)) return [];
  const chain = (passport.delegationChain ?? []) as Array<{ issuer?: unknown; intent?: unknown }>;
  const root = chain[0]?.issuer;
  if (!(typeof root === 'string' && trust.roots.includes(root))) return [];
  return chain.map((link) => link.intent);
}
