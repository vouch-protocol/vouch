/**
 * Which callers a policy names one by one.
 *
 * What a policy says of one DID holds for that one agent. So wherever a
 * policy decides, the core has to know its names. The rule itself is the
 * core's (`callersByName`), as in every other SDK. Internal: not exported.
 */

import { ruleCall } from '../core';
import type { Policy } from './index';

/** What the core reads of a policy to say whom it names, as a policy document writes it. */
export function namesDocument(policy: Policy): Record<string, unknown> {
  const { trust, credential } = policy;
  return {
    trust: {
      issuers: [...trust.issuers],
      keys: Object.fromEntries([...trust.keys.keys()].map((did) => [did, null])),
      roots: [...trust.roots],
    },
    credential: {
      requirePostQuantum: credential.requirePostQuantum,
      requireSuites: [...credential.requireSuites],
    },
    heartbeat: { vitals: [...policy.heartbeat.vitals] },
    rules: [...policy.rules.byDid.keys()].map((did) => ({ did })),
  };
}

/** The callers `document` ({@link namesDocument}) names, with the ones in `also`. */
export function callersByName(document: Record<string, unknown>, also: readonly string[] = []): string[] {
  return ruleCall<{ dids: string[] }>('policyRules', { fn: 'callersByName', document, also }).dids;
}
