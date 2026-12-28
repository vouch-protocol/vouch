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
 *
 * @example
 * ```ts
 * import { generateIdentity, signReasonedAction } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const justification = { intent: { action: 'pay', target: 'account:9911' }, evidenceAnchors: [], commitmentLevel: 1 };
 * const credential = signReasonedAction({ seed, issuerDid: signer.did, verificationMethod: signer.verificationMethod, intent: justification.intent, justification, validFrom: '2026-01-01T00:00:00Z', credentialId: 'urn:uuid:1' });
 * ```
 */
export function signReasonedAction(params: Params): Answer {
  return plain('signReasonedAction', params);
}

/**
 * Why a reasoned action does not hold up, or null when it does: {credential,
 * publicKey (base64), escrowPublicKey?, requireEscrow?, now?, clockSkewSeconds?}.
 *
 * @example
 * ```ts
 * import { generateIdentity, signReasonedAction, checkReasonedAction } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const justification = { intent: { action: 'pay', target: 'account:9911' }, evidenceAnchors: [], commitmentLevel: 1 };
 * const credential = signReasonedAction({ seed, issuerDid: signer.did, verificationMethod: signer.verificationMethod, intent: justification.intent, justification, validFrom: '2026-01-01T00:00:00Z', credentialId: 'urn:uuid:1' });
 * const publicKey = Buffer.from(JSON.parse(keys.publicKeyJwk).x, 'base64url').toString('base64');
 * console.log(checkReasonedAction({ credential, publicKey })); // null: it holds up
 * ```
 */
export function checkReasonedAction(params: Params): string | null {
  return plain('checkReasonedAction', { requireEscrow: false, ...params }).reason as string | null;
}

/**
 * Checks the reasons an agent shows against what it committed to: {justification,
 * credential, publicKey (base64)}. `resolve` fetches one piece of evidence and
 * answers {text}, {json} or {bytesB64}, or null when it cannot. This library
 * fetches nothing itself.
 *
 * @example
 * ```ts
 * import { createHash } from 'node:crypto';
 * import { generateIdentity, signReasonedAction, verifyJustification } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const evidence = 'please pay the invoice';
 * const evidenceHash = 'u' + createHash('sha256').update(evidence).digest('base64url');
 * const justification = { intent: { action: 'pay', target: 'account:9911' }, evidenceAnchors: [{ type: 'record', claim: 'the owner asked', ref: 'urn:msg:42', evidenceHash }], commitmentLevel: 2 };
 * const credential = signReasonedAction({ seed, issuerDid: signer.did, verificationMethod: signer.verificationMethod, intent: justification.intent, justification, validFrom: '2026-01-01T00:00:00Z', credentialId: 'urn:uuid:1' });
 * const publicKey = Buffer.from(JSON.parse(keys.publicKeyJwk).x, 'base64url').toString('base64');
 * const answer = await verifyJustification({ justification, credential, publicKey }, () => ({ text: evidence }));
 * console.log(answer.reason); // null: it holds up
 * ```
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
 *
 * @example
 * ```ts
 * import { generateIdentity, buildCapability, verifyCapability } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: link } = buildCapability({ signer, to: 'did:web:helper.example', attenuation: { action: ['pay'] }, validFrom: '2026-01-01T00:00:00Z', now: '2026-01-01T00:00:00Z' });
 * const request = { chain: [link], context: { action: 'pay' }, rootIssuer: signer.did, now: '2026-01-01T00:10:00Z' };
 * console.log((await verifyCapability(request, () => keys.publicKeyMultikey)).ok); // true
 * ```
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

/**
 * One link of a permission with limits.
 *
 * @example
 * ```ts
 * import { generateIdentity, buildCapability } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: link } = buildCapability({ signer, to: 'did:web:helper.example', attenuation: { action: ['pay'] }, validFrom: '2026-01-01T00:00:00Z', now: '2026-01-01T00:00:00Z' });
 * ```
 */
export function buildCapability(params: Params): Answer {
  return strict('buildCapability', params);
}

/**
 * Takes {"caveat", "context"}: does this limit allow the action?
 *
 * @example
 * ```ts
 * import { evaluateCaveat } from '@vouch-protocol-official/sdk';
 * const caveat = { id: 'c1', type: 'value_ceiling', params: { field: 'amount', max: 100 } };
 * console.log(evaluateCaveat({ caveat, context: { amount: 50 } }).ok); // true
 * ```
 */
export function evaluateCaveat(params: Params): Answer {
  return strict('evaluateCaveat', params);
}

/**
 * Takes {"chain"}: every limit of the chain.
 *
 * @example
 * ```ts
 * import { generateIdentity, buildCapability, chainCaveats } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: link } = buildCapability({ signer, to: 'did:web:helper.example', attenuation: { action: ['pay'] }, validFrom: '2026-01-01T00:00:00Z', now: '2026-01-01T00:00:00Z' });
 * console.log(chainCaveats({ chain: [link] }).caveats);
 * ```
 */
export function chainCaveats(params: Params): Answer {
  return strict('chainCaveats', params);
}

/**
 * Announce a big action, and start its waiting time.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitIntent } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * ```
 */
export function commitIntent(params: Params): Answer {
  return strict('commitIntent', params);
}

/**
 * Takes {"credential", "publicKey"}: is the announcement genuine?
 *
 * @example
 * ```ts
 * import { generateIdentity, commitIntent, verifyIntent } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * console.log(verifyIntent({ credential: intentCredential, publicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function verifyIntent(params: Params): Answer {
  return strict('verifyIntent', params);
}

/**
 * Stop an announced action.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitIntent, vetoIntent } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * const veto = vetoIntent({ signer, intentCredential, reason: 'wrong account', validFrom: '2026-01-01T00:10:00Z' });
 * ```
 */
export function vetoIntent(params: Params): Answer {
  return strict('vetoIntent', params);
}

/**
 * Say the waiting time is over and the action runs.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitIntent, execute } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * const executed = execute({ signer, intentCredential, closedAt: '2026-01-01T01:00:00Z' });
 * ```
 */
export function execute(params: Params): Answer {
  return strict('execute', params);
}

/**
 * May the action run? {"ok", "reason"}. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitIntent, execute, checkExecution } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * const { document: executeCredential } = execute({ signer, intentCredential, closedAt: '2026-01-01T01:00:00Z' });
 * const answer = checkExecution({ executeCredential, intentCredential, executorPublicKey: keys.publicKeyMultikey, seenAt: '2026-01-01T00:00:00Z', now: '2026-01-01T01:00:00Z' });
 * console.log(answer.ok); // true
 * ```
 */
export function checkExecution(params: Params): Answer {
  return strict('checkExecution', params);
}
