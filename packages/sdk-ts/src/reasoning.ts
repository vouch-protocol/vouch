// Reasoned actions, limits on a permission and actions that wait, over the
// Rust core. Each function takes one object and answers with one. In the
// limit and waiting rules a signed record may be given as the object or as its
// JSON text. A signer is {did, verificationMethod, created, seed}, the seed in
// standard base64. A request that cannot be used, or a rule that refuses to
// sign, throws.

import { toJsonText } from './core';
import { plain, strict, type Answer, type Params } from './records';

/**
 * Signs an action with the reasons for it: {seed, issuerDid,
 * verificationMethod, intent, justification, validFrom, credentialId,
 * includeReasoning?, escrowReceipt?, sealedAt?, created?}. Returns the credential.
 */
export function signReasonedAction(params: Params): Answer {
  return plain('signReasonedAction', params);
}

/**
 * Why a reasoned action does not hold up, or null when it does: {credential,
 * publicKey (base64), escrowPublicKey?, requireEscrow?, now?, clockSkewSeconds?}.
 */
export function checkReasonedAction(params: Params): string | null {
  return plain('checkReasonedAction', { requireEscrow: false, ...params }).reason as string | null;
}

/**
 * Checks the reasons an agent shows against what it committed to: {justification,
 * credential, publicKey (base64)}. `resolve` fetches one piece of evidence and
 * answers {text}, {json} or {bytesB64}, or null when it cannot. This library
 * fetches nothing itself.
 */
export async function verifyJustification(
  params: Params,
  resolve?: (ref: string) => unknown,
): Promise<Answer> {
  if ('artifacts' in params) throw new Error('the request holds a member this function fills in');
  const request = { ...params };
  const answer = strict('verifyJustification', request);
  const ask = answer.ask as { refs: string[] } | undefined;
  if (!ask) return answer;
  const artifacts: Array<[string, unknown]> = [];
  for (const ref of ask.refs) {
    let found: unknown = null;
    try {
      found = (await resolve?.(ref)) ?? null;
      toJsonText(found);
    } catch {
      found = null;
    }
    artifacts.push([ref, found]);
  }
  return strict('verifyJustification', { ...request, artifacts: Object.fromEntries(artifacts) });
}

/**
 * Whether a chain of limited permissions allows an action: {chain, context,
 * now?, clockSkewSeconds?, rootIssuer? or trustedRoots?, maxCaveats?}. `keyOf`
 * gives an issuer's key (a Multikey, or null: a did:key then uses the key it
 * holds). `revoked` says whether a link id or a DID is revoked. A lookup that
 * fails refuses.
 */
export async function verifyCapability(
  params: Params,
  keyOf?: (did: string) => string | null | undefined | Promise<string | null | undefined>,
  revoked?: (id: string) => boolean | Promise<boolean>,
): Promise<Answer> {
  if ('answers' in params) throw new Error('the request holds a member this function fills in');
  const request: Params = { now: new Date().toISOString().replace(/\.\d+Z$/, 'Z'), ...params };
  const keys = new Map<string, string | null | false>();
  const gone = new Map<string, boolean>();
  for (let round = 0; round < 4; round++) {
    const answers = { keys: Object.fromEntries(keys), revoked: Object.fromEntries(gone) };
    const answer = strict('verifyCapability', { ...request, answers });
    const ask = answer.ask as { keys?: string[]; revoked?: string[] } | undefined;
    if (!ask) return answer;
    for (const did of ask.keys ?? []) {
      try {
        keys.set(did, (await keyOf?.(did)) || null);
      } catch {
        keys.set(did, false);
      }
    }
    for (const id of ask.revoked ?? []) {
      try {
        gone.set(id, revoked ? (await revoked(id)) !== false : false);
      } catch {
        gone.set(id, true);
      }
    }
  }
  throw new Error('the capability check still asks for more after its answers');
}

/** One link of a permission with limits. */
export function buildCapability(params: Params): Answer {
  return strict('buildCapability', params);
}

/** Takes {"caveat", "context"}: does this limit allow the action? */
export function evaluateCaveat(params: Params): Answer {
  return strict('evaluateCaveat', params);
}

/** Takes {"chain"}: every limit of the chain. */
export function chainCaveats(params: Params): Answer {
  return strict('chainCaveats', params);
}

/** Announce a big action, and start its waiting time. */
export function commitIntent(params: Params): Answer {
  return strict('commitIntent', params);
}

/** Takes {"credential", "publicKey"}: is the announcement genuine? */
export function verifyIntent(params: Params): Answer {
  return strict('verifyIntent', params);
}

/** Stop an announced action. */
export function vetoIntent(params: Params): Answer {
  return strict('vetoIntent', params);
}

/** Say the waiting time is over and the action runs. */
export function execute(params: Params): Answer {
  return strict('execute', params);
}

/** May the action run? {"ok", "reason"}. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule. */
export function checkExecution(params: Params): Answer {
  return strict('checkExecution', params);
}
