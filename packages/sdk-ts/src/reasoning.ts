// Reasoned actions, limits on a permission and actions that wait, over the
// Rust core. Each function takes one object and answers with one. In the
// limit and waiting rules a signed record may be given as the object or as its
// JSON text. A signer is {did, verificationMethod, created, seed}, the seed in
// standard base64. A request that cannot be used, or a rule that refuses to
// sign, throws.
//
// A reasoned action carries two separate proofs by default, Ed25519
// (eddsa-jcs-2022) and ML-DSA (mldsa44-jcs-2024), in a `proof` array, and each
// check needs both.

import { b64, toJsonText } from './core';
import { requiresPostQuantum, signsPostQuantum } from './pq-defaults';
import { pinMember, type RecordKeys } from './record-proofs';
import { mldsaCheckKey, plain, strict, type Answer, type Params } from './records';

/** The post-quantum members of a signing request. */
export interface RecordSigningKeys {
  /** The signer's ML-DSA secret key: the raw bytes, or them in standard base64. */
  mldsaSecretKey?: Uint8Array | string;
  /** The signer's ML-DSA public key, in the same forms. Given with the secret key. */
  mldsaPublicKey?: Uint8Array | string;
  /** `false` signs with the Ed25519 key alone. By default both proofs are made. */
  postQuantum?: boolean;
}

/** The post-quantum members of a checking request. */
export interface RecordCheckKeys {
  /** The agent's ML-DSA public key: a Multikey (`u...`) or the raw bytes. */
  mldsaPublicKey?: Uint8Array | string;
  /** The escrow's ML-DSA public key, in the same forms. */
  escrowMldsaPublicKey?: Uint8Array | string;
  /**
   * `false` accepts a record with the Ed25519 proof alone from a signer whose
   * ML-DSA key is not given. By default both proofs are needed.
   */
  requirePostQuantum?: boolean;
}

function checking(params: Params): Params {
  const request: Params = { ...params, requirePostQuantum: requiresPostQuantum(params.requirePostQuantum) };
  for (const name of ['mldsaPublicKey', 'escrowMldsaPublicKey']) {
    if (name in request) request[name] = mldsaCheckKey(request[name]);
  }
  return request;
}

/**
 * Signs an action with the reasons for it: {seed, issuerDid,
 * verificationMethod, intent, justification, validFrom, credentialId,
 * includeReasoning?, escrowReceipt?, sealedAt?, created?, mldsaSecretKey?,
 * mldsaPublicKey?, postQuantum?}. Returns the credential.
 *
 * With a seed, the credential gets both proofs, so the ML-DSA key pair is
 * needed, or `postQuantum: false`.
 *
 * @example
 * ```ts
 * import { decodeMultikey, generateIdentity, signReasonedAction } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example', { postQuantum: true });
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const mldsa = keys.additionalKeys[0];
 * const mldsaPublicKey = decodeMultikey(mldsa.publicKey).rawKey;
 * const justification = { intent: { action: 'pay', target: 'account:9911' }, evidenceAnchors: [], commitmentLevel: 1 };
 * const credential = signReasonedAction({ seed, issuerDid: signer.did, verificationMethod: signer.verificationMethod, intent: justification.intent, justification, validFrom: '2026-01-01T00:00:00Z', credentialId: 'urn:uuid:1', mldsaSecretKey: mldsa.privateKey, mldsaPublicKey });
 * ```
 */
export function signReasonedAction(params: Params & RecordSigningKeys): Answer {
  const request: Params = { ...params, postQuantum: signsPostQuantum(params.postQuantum) };
  for (const name of ['mldsaSecretKey', 'mldsaPublicKey']) {
    const key = request[name];
    if (key instanceof Uint8Array) request[name] = b64(key);
  }
  return plain('signReasonedAction', request);
}

/**
 * Why a reasoned action does not hold up, or null when it does: {credential,
 * publicKey (base64), escrowPublicKey?, requireEscrow?, now?, clockSkewSeconds?,
 * mldsaPublicKey?, escrowMldsaPublicKey?, requirePostQuantum?}.
 *
 * The credential and its escrow receipt need both proofs. An Ed25519-only
 * record passes only with `requirePostQuantum: false` and no ML-DSA key for
 * its signer: a key you give always needs its proof.
 *
 * @example
 * ```ts
 * import { decodeMultikey, generateIdentity, signReasonedAction, checkReasonedAction } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example', { postQuantum: true });
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const mldsa = keys.additionalKeys[0];
 * const mldsaPublicKey = decodeMultikey(mldsa.publicKey).rawKey;
 * const justification = { intent: { action: 'pay', target: 'account:9911' }, evidenceAnchors: [], commitmentLevel: 1 };
 * const credential = signReasonedAction({ seed, issuerDid: signer.did, verificationMethod: signer.verificationMethod, intent: justification.intent, justification, validFrom: '2026-01-01T00:00:00Z', credentialId: 'urn:uuid:1', mldsaSecretKey: mldsa.privateKey, mldsaPublicKey });
 * const publicKey = Buffer.from(JSON.parse(keys.publicKeyJwk).x, 'base64url').toString('base64');
 * console.log(checkReasonedAction({ credential, publicKey, mldsaPublicKey })); // null: it holds up
 * ```
 */
export function checkReasonedAction(params: Params & RecordCheckKeys): string | null {
  return plain('checkReasonedAction', checking({ requireEscrow: false, ...params })).reason as string | null;
}

/**
 * Checks the reasons an agent shows against what it committed to: {justification,
 * credential, publicKey (base64), mldsaPublicKey?, requirePostQuantum?}. The
 * credential needs both proofs, as in `checkReasonedAction`. `resolve` fetches one piece of evidence and
 * answers {text}, {json} or {bytesB64}, or null when it cannot. This library
 * fetches nothing itself.
 *
 * @example
 * ```ts
 * import { createHash } from 'node:crypto';
 * import { decodeMultikey, generateIdentity, signReasonedAction, verifyJustification } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example', { postQuantum: true });
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const mldsa = keys.additionalKeys[0];
 * const mldsaPublicKey = decodeMultikey(mldsa.publicKey).rawKey;
 * const evidence = 'please pay the invoice';
 * const evidenceHash = 'u' + createHash('sha256').update(evidence).digest('base64url');
 * const justification = { intent: { action: 'pay', target: 'account:9911' }, evidenceAnchors: [{ type: 'record', claim: 'the owner asked', ref: 'urn:msg:42', evidenceHash }], commitmentLevel: 2 };
 * const credential = signReasonedAction({ seed, issuerDid: signer.did, verificationMethod: signer.verificationMethod, intent: justification.intent, justification, validFrom: '2026-01-01T00:00:00Z', credentialId: 'urn:uuid:1', mldsaSecretKey: mldsa.privateKey, mldsaPublicKey });
 * const publicKey = Buffer.from(JSON.parse(keys.publicKeyJwk).x, 'base64url').toString('base64');
 * const answer = await verifyJustification({ justification, credential, publicKey, mldsaPublicKey }, () => ({ text: evidence }));
 * console.log(answer.reason); // null: it holds up
 * ```
 */
export async function verifyJustification(
  params: Params & Pick<RecordCheckKeys, 'mldsaPublicKey' | 'requirePostQuantum'>,
  resolve?: (ref: string) => unknown,
): Promise<Answer> {
  if ('artifacts' in params) throw new Error('the request holds a member this function fills in');
  const request = checking(params);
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

/** An issuer's key, or both its keys, or null when you do not know it. */
type IssuerKeys = string | RecordKeys | null | undefined;

/**
 * Whether a chain of limited permissions allows an action: {chain, context,
 * now?, clockSkewSeconds?, rootIssuer? or trustedRoot?, maxCaveats?}. `keyOf`
 * gives an issuer's two keys, `{ ed25519, mldsa }` (a did:key may leave out
 * `ed25519`). An Ed25519 key alone checks links with one signature, with
 * `requirePostQuantum: false`. `revoked` says whether a link id or a DID is revoked. A lookup that
 * fails refuses.
 *
 * @example
 * ```ts
 * import { generateIdentity, buildCapability, verifyCapability } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const { document: link } = buildCapability({ signer, to: 'did:web:helper.example', attenuation: { action: ['pay'] }, validFrom: '2026-01-01T00:00:00Z', now: '2026-01-01T00:00:00Z' });
 * const request = { chain: [link], context: { action: 'pay' }, rootIssuer: signer.did, now: '2026-01-01T00:10:00Z' };
 * console.log((await verifyCapability(request, () => ({ ed25519: keys.publicKeyMultikey, mldsa: mldsa.publicKey }))).ok); // true
 * ```
 */
export async function verifyCapability(
  params: Params,
  keyOf?: (did: string) => IssuerKeys | Promise<IssuerKeys>,
  revoked?: (id: string) => boolean | Promise<boolean>,
): Promise<Answer> {
  if ('answers' in params) throw new Error('the request holds a member this function fills in');
  const request: Params = { now: new Date().toISOString().replace(/\.\d+Z$/, 'Z'), ...params };
  const keys = new Map<string, unknown>();
  const gone = new Map<string, boolean>();
  for (let round = 0; round < 4; round++) {
    const answers = { keys: Object.fromEntries(keys), revoked: Object.fromEntries(gone) };
    const answer = strict('verifyCapability', { ...request, answers });
    const ask = answer.ask as { keys?: string[]; revoked?: string[] } | undefined;
    if (!ask) return answer;
    for (const did of ask.keys ?? []) {
      try {
        keys.set(did, pinMember((await keyOf?.(did)) || null));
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * console.log(verifyIntent({ credential: intentCredential, publicKey: keys.publicKeyMultikey, mldsaPublicKey: mldsa.publicKey }).ok); // true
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * const executed = execute({ signer, intentCredential, closedAt: '2026-01-01T01:00:00Z' });
 * ```
 */
export function execute(params: Params): Answer {
  return strict('execute', params);
}

/** The post-quantum members of a {@link checkExecution} request. */
export interface ExecutionCheckKeys {
  /**
   * The escrow's ML-DSA public key: a Multikey (`u...`) or the raw bytes.
   * Given, the escrow's receipt needs both proofs, the ML-DSA one under this
   * key.
   */
  escrowMldsaPublicKey?: Uint8Array | string;
  /**
   * `false` accepts an escrow receipt with the Ed25519 proof alone, when no
   * `escrowMldsaPublicKey` is given. By default the receipt needs both proofs.
   */
  requirePostQuantum?: boolean;
}

/**
 * May the action run? {"ok", "reason"}. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule.
 *
 * An escrow's receipt needs both proofs by default, the ML-DSA one under
 * `escrowMldsaPublicKey`. With `requirePostQuantum: false` and no
 * `escrowMldsaPublicKey`, a receipt with the Ed25519 proof alone is taken.
 * A receipt that does not hold up gives `escrow_receipt_invalid`.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitIntent, execute, checkExecution } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const { document: intentCredential } = commitIntent({ signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' }, reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z' });
 * const { document: executeCredential } = execute({ signer, intentCredential, closedAt: '2026-01-01T01:00:00Z' });
 * const answer = checkExecution({ executeCredential, intentCredential, executorPublicKey: keys.publicKeyMultikey, executorMldsaPublicKey: mldsa.publicKey, seenAt: '2026-01-01T00:00:00Z', now: '2026-01-01T01:00:00Z' });
 * console.log(answer.ok); // true
 * ```
 */
export function checkExecution(params: Params & ExecutionCheckKeys): Answer {
  const request: Params = { ...params };
  // Left out (or null), the default; anything else goes to the core, which
  // refuses it in its own words.
  const given = params.requirePostQuantum as unknown;
  request.requirePostQuantum = given === undefined || given === null ? requiresPostQuantum(undefined) : given;
  if ('escrowMldsaPublicKey' in request) request.escrowMldsaPublicKey = mldsaCheckKey(request.escrowMldsaPublicKey);
  return strict('checkExecution', request);
}
