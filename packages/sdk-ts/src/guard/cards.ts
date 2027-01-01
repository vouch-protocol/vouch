/**
 * A2A Agent Cards, as the shared core reads them: the credential on a card, what
 * that credential must say, and whether the one who signed it may speak for
 * every address in the card. Signing and checking both ask here. The rules are
 * core/vouch-core/src/agent_card.rs. Mirrors vouch/guard/_cards.py.
 */

import { ruleCall, toJsonText } from '../core';

type Obj = Record<string, unknown>;

/**
 * The A2A extension a card declares in `capabilities.extensions` to hold its
 * credential in the `params` of that declaration. It counts when it is written
 * exactly so. A signed call in an A2A message goes in `metadata` under it.
 */
export const A2A_EXTENSION_URI =
  'https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md';

/** Why a card is refused. A null `detail` means the signer's DID. */
export interface CardRefusal {
  reason: string;
  detail: string | null;
  note: string | null;
}

/** What `readCard` says about a card: it is one, or why it is not. */
export type CardRead = { credential: unknown; target: string; digest: string } | { refusal: CardRefusal };

/**
 * The answer of one of the core's card rules about `card`, an object or its JSON
 * text. Throws when the card has no JSON form, or when the rule refuses it.
 */
export function cardRule<T>(fn: string, card: Obj | string, more: Obj = {}): T {
  const text = typeof card === 'string' ? card : toJsonText(card, false);
  return ruleCall<T>('guardRules', { fn, card: text, ...more });
}

export const readCard = (card: Obj | string): CardRead => cardRule<CardRead>('readCard', card);
