// How a request reaches the accountability and reasoning rules of the core.

import { ruleCall, toJsonText } from './core';
import { encodeMLDSAPublic } from './multikey';

/** A request: one object, as the Rust core's rules take it, without "fn". */
export type Params = Record<string, unknown>;
/** A rule's answer. */
export type Answer = Record<string, any>;

// The members that hold a record's JSON text, and the lists of them.
const RECORDS = [
  'commitment', 'credential', 'context', 'caveat', 'parent', 'attenuation', 'secret',
  'treeHead', 'oldHead', 'newHead', 'intentCredential', 'executeCredential',
  'escrowReceipt', 'logReceipt', 'attestation', 'justification', 'document', 'entry',
];
const LISTS = ['chain', 'caveats', 'vetoes', 'otherIntents'];

/** A record given as an object, written to its JSON text; anything else as it is. */
export function asText(value: unknown): unknown {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? toJsonText(value) : value;
}

function named(fn: string, params: Params): Params {
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    throw new TypeError('the request must be an object');
  }
  if ('fn' in params) throw new Error('the request holds a member "fn"');
  return { ...params, fn };
}

function withRecordText(request: Params): Params {
  for (const name of RECORDS) if (name in request) request[name] = asText(request[name]);
  for (const name of LISTS) {
    const list = request[name];
    if (Array.isArray(list)) request[name] = list.map(asText);
  }
  return request;
}

export function accountability(fn: string, params: Params): Answer {
  return ruleCall<Answer>('accountabilityRules', withRecordText(named(fn, params)));
}

/** A reasoning rule that takes its records as JSON text. */
export function strict(fn: string, params: Params): Answer {
  return ruleCall<Answer>('reasoningRules', withRecordText(named(fn, params)));
}

/** A reasoning rule that takes its records as objects. */
export function plain(fn: string, params: Params): Answer {
  return ruleCall<Answer>('reasoningRules', named(fn, params));
}

/** An ML-DSA public key as the core's checks read it: a Multikey. */
export function mldsaCheckKey(key: unknown): unknown {
  return key instanceof Uint8Array ? encodeMLDSAPublic(key) : key;
}
