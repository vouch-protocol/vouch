/**
 * A2A adapter: check the Vouch Credential on an Agent Card. Mirrors
 * vouch/guard/a2a.py.
 *
 * The credential is the card's `vouchCredential`. When the card declares the A2A
 * extension `A2A_EXTENSION_URI`, it is the `vouchCredential` in the `params` of
 * that declaration, and nowhere else.
 *
 * It must name the action `operate`, the card's url
 * as its target (else its name), `a2a:agent-card` as its resource, and carry
 * the digest of the whole card (`intent.cardDigest`). Every address where the
 * agent may be called must be plain https and belong to the agent that signed.
 * A2A's own `signatures` on the card are not verified here.
 */

import { helpFor } from '../help';
import { delegatesAccepted, type TrustPolicy } from '../policy';
import { cardRule, readCard, type CardRead, type CardRefusal } from './cards';
import {
  addFixedWords,
  DETAIL_NOT_JSON,
  DETAIL_NOT_OBJECT,
  Guard,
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
/** The refusal details for a card that declares the extension. */
const DETAIL_CARD_PLACE =
  "the card must list the Vouch Protocol extension once, with its one credential in that entry's params.vouchCredential and none at the top";
const DETAIL_CARD_SIGNATURES = "the card's signatures are not written the way A2A writes them";

export interface CheckAgentCardOptions {
  /** Mark the credential used once every check passed, and hold it to the single-use lifetime cap. */
  singleUse?: boolean;
}

/**
 * Decide whether an Agent Card's credential is good for this card. A card is a
 * published document, so it is not marked used unless `singleUse` is set.
 *
 * Give the card as you received it: the text of the response, or what
 * `JSON.parse` makes of it. An object of an A2A library may write the card in
 * another way, and then it is another card.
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
  // Refused before the guard is asked: recorded and logged as its own are.
  const refusedEarly = (detail: string): Decision => {
    const help = helpFor(REASON_NOT_READABLE, detail);
    return recordRefusal(
      guard,
      { allowed: false, reason: REASON_NOT_READABLE, detail, ...(help ? { help } : {}) },
      { action: CARD_ACTION, resource: CARD_RESOURCE, transport: 'a2a', logResource: CARD_RESOURCE },
    );
  };
  const isText = typeof card === 'string';
  if (!isText && (card === null || typeof card !== 'object' || Array.isArray(card))) {
    return refusedEarly(DETAIL_NOT_OBJECT);
  }
  addFixedWords(
    DETAIL_CARD_CHANGED,
    DETAIL_CARD_ADDRESS,
    DETAIL_CARD_FOREIGN,
    DETAIL_CARD_PLACE,
    DETAIL_CARD_SIGNATURES,
  );
  const given = card as string | Record<string, unknown>;
  let read: CardRead;
  try {
    read = readCard(given);
  } catch {
    return refusedEarly(DETAIL_NOT_JSON);
  }
  if ('refusal' in read) return refusedEarly(read.refusal.detail as string);
  const call = {
    action: CARD_ACTION,
    resource: CARD_RESOURCE,
    target: read.target,
    transport: 'a2a',
    consume: false,
    logResource: CARD_RESOURCE,
  };
  // The card checks run after the guard's own and before the credential is
  // marked used, so a refused card leaves it unused.
  return guard.checked(read.credential, call, {
    singleUse: options.singleUse === true,
    then: (decision) => cardRefusal(guard.policy.trust, given, decision),
  });
}

/** Undefined when the verified credential is good for this card, else the refusal. The core says which. */
function cardRefusal(trust: TrustPolicy, card: string | Record<string, unknown>, decision: Decision): Decision | undefined {
  const passport = decision.passport as Record<string, unknown>;
  const { refusal } = cardRule<{ refusal: CardRefusal | null }>('cardRefusal', card, {
    passport: {
      issuer: passport.issuer,
      intent: { cardDigest: (passport.intent as Record<string, unknown>).cardDigest },
      delegationChain: passport.delegationChain ?? [],
    },
    trust: {
      issuers: trust.issuers,
      keys: [...trust.keys.keys()],
      roots: trust.roots,
      delegatesAccepted: delegatesAccepted(trust),
    },
  });
  if (refusal === null) return undefined;
  const { issuer } = decision;
  const detail = refusal.detail ?? issuer;
  return {
    allowed: false,
    reason: refusal.reason,
    ...(detail !== undefined ? { detail } : {}),
    issuer,
    ...(refusal.note !== null ? { note: refusal.note } : {}),
    // A signer that may not speak for the card is refused as any other
    // untrusted issuer, without its passport.
    ...(refusal.reason !== REASON_UNTRUSTED_ISSUER ? { passport } : {}),
  };
}
