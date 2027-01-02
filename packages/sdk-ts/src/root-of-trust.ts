/**
 * Root of Trust for Machine Identity (Vouch Protocol, TypeScript).
 *
 * Lets Vouch Protocol act as the trust anchor for AI agent and robot identity.
 * A verifier pins ONE Vouch root, then verifies any agent offline by walking:
 *
 *     action credential  ->  authority-issued identity credential
 *         ->  recognized-issuer credential  ->  Vouch root
 *
 * Three credential types compose this chain. Each carries two proofs by
 * default, as every Vouch Protocol credential does: the `eddsa-jcs-2022`
 * proof (Ed25519) and the ML-DSA proof beside it. `postQuantum: false` signs
 * with the Ed25519 key alone:
 *
 *   1. Root of Trust credential      self-issued by the root (issuer == subject)
 *   2. Recognized-issuer credential  issued by the root, naming an issuer that
 *                                    may attest agent or robot identity
 *   3. Agent identity credential     issued by a recognized issuer, binding an
 *                                    agent key to real attributes (issuer != subject)
 *
 * The credential shapes and the chain walk run in the Rust core
 * (`rootOfTrustRules`), the reference's rules; this module keeps the host's
 * jobs: key resolution, the revocation callback, the verifier for the action
 * credential and its replay store.
 */

import { checkValidSeconds } from './lifetime';
import { b64, ruleCall, toJsonText, unb64 } from './core';
import { jsonText } from './jcs';
import { isWellFormedText, nestingTooDeep } from './pycompat';
import { proofCall } from './proof-rules';
import type { Signer } from './signer';
import type { CredentialPassport } from './types';
import type { ReplayStore } from './replay';
import { codeFor, type RefusalCode } from './help';
import { checkClockSkew, resolveNowNs, tryParseProtocolTimeNs } from './timefmt';
import {
  chooseReplayStore,
  REASON_WINDOW_MALFORMED,
  rememberOnce,
  statusRefusal,
  verifyOnClock,
} from './verifier';
import { refuseRenamed } from './renamed';
import { requiresPostQuantum, signsPostQuantum } from './pq-defaults';
import { pinnedMldsaKeys, type MldsaKeyMap } from './mldsa-pins';
import { MLDSA44_CRYPTOSUITE_ID, mldsaSuiteOfPublic } from './data-integrity-hybrid';

// Credential type identifiers (the second entry in each `type` array).
export const ROOT_OF_TRUST_TYPE = 'VouchRootOfTrust';
export const RECOGNIZED_ISSUER_TYPE = 'RecognizedIssuerCredential';
export const AGENT_IDENTITY_TYPE = 'AgentIdentityCredential';

// Actions an issuer can be recognized to perform.
export const ACTION_ISSUE_AGENT_IDENTITY = 'issueAgentIdentity';
export const ACTION_ISSUE_ROBOT_IDENTITY = 'issueRobotIdentity';

/** Outcome of {@link verifyIdentityChain}. */
export interface IdentityChainResult {
  /** True only if every link verified and anchored to the pinned root. */
  ok: boolean;
  /** Structured failure reason when `ok` is false, else undefined. */
  reason?: string;
  /** The subject DID of the identity credential (the agent). */
  agentDid?: string;
  /** The recognized issuer that attested the agent identity. */
  issuerDid?: string;
  /** The pinned Vouch root the chain anchored to. */
  rootDid?: string;
  /** The identity attributes bound to the agent. */
  attributes?: Record<string, unknown>;
  /** The verified action passport when an action credential was supplied. */
  action?: CredentialPassport;
  /**
   * The fixed code of the refusal, such as `nonce_replay` for an action credential that was already used. Left out
   * when `ok`, or when the refusal has no code. For showing, logging and testing: read `ok` to decide.
   */
  code?: RefusalCode;
}

/** A refused identity chain, with the code of its reason when it has one. */
function chainRefused(reason: string | undefined): IdentityChainResult {
  const out: IdentityChainResult = { ok: false, reason };
  const code = codeFor(reason);
  if (code !== undefined) out.code = code;
  return out;
}

export interface BuildRootOfTrustOptions {
  /** Human-readable name of the root. */
  name: string;
  /** What the root anchors. Defaults to ["ai-agent", "robot"]. */
  scope?: string[];
  /** Validity window. Defaults to ten years. */
  validSeconds?: number;
  /** Override the issued-at moment (default: now). */
  validFrom?: Date;
  /** Override the proof timestamp (for reproducible test vectors). */
  created?: Date;
  /** Optional credential id. Defaults to a fresh UUID URN. */
  credentialId?: string;
  /**
   * Sign with the ML-DSA key too (default true): two proofs, Ed25519 and
   * ML-DSA. `false` signs with the Ed25519 key alone.
   */
  postQuantum?: boolean;
}

export interface BuildRecognizedIssuerOptions {
  /** The DID being recognized as an issuer. */
  issuerDid: string;
  /** Actions the issuer may perform. Defaults to [ACTION_ISSUE_AGENT_IDENTITY]. */
  recognizedActions?: string[];
  /** Validity window. Defaults to one year. */
  validSeconds?: number;
  validFrom?: Date;
  created?: Date;
  /** Optional W3C `credentialStatus` entry for revocation. */
  credentialStatus?: Record<string, unknown>;
  credentialId?: string;
  /**
   * Sign with the ML-DSA key too (default true): two proofs, Ed25519 and
   * ML-DSA. `false` signs with the Ed25519 key alone.
   */
  postQuantum?: boolean;
}

export interface BuildAgentIdentityCredentialOptions {
  /** The agent's DID (the subject of this credential). */
  subjectDid: string;
  /** Identity attributes to bind (owner, model, capabilityClass, and so on). */
  attributes: Record<string, unknown>;
  /** Validity window. Defaults to one year. */
  validSeconds?: number;
  validFrom?: Date;
  created?: Date;
  /** Optional W3C `credentialStatus` entry for revocation. */
  credentialStatus?: Record<string, unknown>;
  credentialId?: string;
  /**
   * Sign with the ML-DSA key too (default true): two proofs, Ed25519 and
   * ML-DSA. `false` signs with the Ed25519 key alone.
   */
  postQuantum?: boolean;
}

export interface VerifyIdentityChainOptions {
  /** The Vouch Protocol root DID the verifier pins: the one root you trust. */
  trustedRoot: string;
  /** Optional agent action credential to bind to the identity. */
  actionCredential?: Record<string, unknown>;
  /** Optional Root of Trust credential to check for self-consistency. */
  rootCredential?: Record<string, unknown>;
  /** Action the issuer must be recognized for. Defaults to issueAgentIdentity. */
  requiredAction?: string;
  /** Allow network did:web resolution. Defaults false. */
  allowDidResolution?: boolean;
  /**
   * Keys you already hold: a map of DID -> public key, so nothing is fetched
   * for those DIDs. Default: none. JWK JSON is read by every check here; the
   * identity credentials also take a Multikey. It goes together with
   * `trustedRoot`, which names the one root you trust. A pinned key only
   * says which key checks a DID's signature: it never makes that DID
   * trusted. When the action credential carries a chain of grants, the chain
   * must start at `trustedRoot`; a chain that starts at a DID that is only
   * pinned is refused (`action_chain_untrusted_root`). This is separate from
   * a guard policy's `trust.keys`, where a kept key does make a trusted
   * caller. This option has the same name in every Vouch Protocol SDK.
   */
  pinnedKeys?: Record<string, string>;
  /** Allowed clock drift for temporal checks. */
  clockSkewSeconds?: number;
  /** Optional callback returning true if a credential is revoked. */
  isRevoked?: (credential: Record<string, unknown>) => boolean;
  /**
   * Where the action credential is remembered so it is accepted once (the
   * default store `verify()` uses; `false` turns this off).
   */
  replayStore?: ReplayStore | false | null;
  /**
   * Every credential of the chain, and the action credential, must carry
   * its ML-DSA proof (default true). `false` takes credentials signed with
   * the Ed25519 key alone, unless the issuer's ML-DSA key is pinned in
   * `mldsaKeys`: a pinned key always asks for its proof.
   */
  requirePostQuantum?: boolean;
  /**
   * The ML-DSA public keys you pinned, by DID (raw bytes or a "u" Multikey).
   * A did:key names only its Ed25519 key, so each issuer's ML-DSA key, and
   * the agent's for its action credential, comes from here.
   */
  mldsaKeys?: MldsaKeyMap;
}

// ---------------------------------------------------------------------------
// Credential builders
// ---------------------------------------------------------------------------

/**
 * The unsigned credential of one kind for `issuerDid` (the core's shape),
 * signed by `signer` with its own key and verification method.
 */
export async function buildTrustCredential(
  signer: Signer,
  request: Record<string, unknown> & {
    validFrom?: Date;
    created?: Date;
    credentialId?: string;
    postQuantum?: boolean;
  }
): Promise<Record<string, unknown>> {
  const { created, validFrom, credentialId, postQuantum, ...rest } = request;
  const withMldsa = signsPostQuantum(postQuantum);
  // The SDK's one lifetime rule (its own wording, as every TS builder).
  checkValidSeconds(rest.validSeconds);
  const { credential } = ruleCall<{ credential: Record<string, unknown> }>('rootOfTrustRules', {
    ...rest,
    op: 'build',
    issuerDid: signer.getDid(),
    credentialId: credentialId ?? newUuidUrn(),
    validFrom: iso(validFrom ?? new Date()),
  });
  if (!withMldsa) return signer.attachProof(credential, { created });
  // Two proofs, each standing on its own: Ed25519 (#key-1) and ML-DSA
  // (#key-2), at the level of the key the signer holds. A signer whose key
  // is held elsewhere, or that holds no ML-DSA key, refuses here and says
  // how to sign with postQuantum: false.
  const suite = signer.hasMLDSAKey() ? mldsaSuiteOfPublic(signer.publicKeyMLDSA()) : MLDSA44_CRYPTOSUITE_ID;
  return signer.attachProofSet(credential, { created, suites: [suite] });
}

/**
 * Self-issue the Vouch Root of Trust credential.
 *
 * Issuer and subject are both the root's own DID. Verifiers pin the root DID
 * and MAY keep this credential to display what the root anchors.
 */
export async function buildRootOfTrust(
  rootSigner: Signer,
  opts: BuildRootOfTrustOptions
): Promise<Record<string, unknown>> {
  return buildTrustCredential(rootSigner, {
    kind: 'root',
    name: opts.name,
    scope: opts.scope,
    validSeconds: opts.validSeconds,
    validFrom: opts.validFrom,
    created: opts.created,
    credentialId: opts.credentialId,
    postQuantum: opts.postQuantum,
  });
}

/**
 * Issue a recognized-issuer credential from the root.
 *
 * The root attests that `issuerDid` may issue the given identity actions.
 * `recognizedIn` chains back to the root DID so a verifier can trace the
 * recognition to the anchor it pinned.
 */
export async function buildRecognizedIssuer(
  rootSigner: Signer,
  opts: BuildRecognizedIssuerOptions
): Promise<Record<string, unknown>> {
  return buildTrustCredential(rootSigner, {
    kind: 'recognizedIssuer',
    subjectDid: opts.issuerDid,
    recognizedActions: opts.recognizedActions,
    validSeconds: opts.validSeconds,
    validFrom: opts.validFrom,
    created: opts.created,
    credentialStatus: opts.credentialStatus,
    credentialId: opts.credentialId,
    postQuantum: opts.postQuantum,
  });
}

/**
 * Issue an authority-issued identity credential for an agent.
 *
 * Here the issuer differs from the subject: a recognized issuer binds the
 * agent's DID to real attributes. This turns a self-asserted agent DID into an
 * identity a third party stands behind.
 *
 * By default the credential carries two proofs, the issuer's Ed25519 proof
 * and its ML-DSA proof. `postQuantum: false` signs with the Ed25519 key
 * alone.
 */
export async function buildAgentIdentityCredential(
  issuerSigner: Signer,
  opts: BuildAgentIdentityCredentialOptions
): Promise<Record<string, unknown>> {
  return buildTrustCredential(issuerSigner, {
    kind: 'agentIdentity',
    subjectDid: opts.subjectDid,
    attributes: opts.attributes,
    validSeconds: opts.validSeconds,
    validFrom: opts.validFrom,
    created: opts.created,
    credentialStatus: opts.credentialStatus,
    credentialId: opts.credentialId,
    postQuantum: opts.postQuantum,
  });
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/** What a chain walk needs from this host besides the credentials. */
export interface ChainHostOptions {
  pinnedKeys?: Record<string, string>;
  /** Whether the chain's credentials need their ML-DSA proof (default true). */
  requirePostQuantum?: boolean;
  /** The ML-DSA keys the verifier pinned, by DID. */
  mldsaKeys?: MldsaKeyMap;
  isRevoked?: (credential: Record<string, unknown>) => boolean | Promise<boolean>;
}

/** The core's answer when the walk is done. */
type ChainOutcome = Record<string, unknown> & { ok: boolean; reason?: string | null };

/**
 * Walk a chain in the core (`verifyChain` or `verifyRobotChain`), answering
 * each question it asks in the reference's order: an issuer's key (pinned in
 * `pinnedKeys`, or from a did:key), whether a credential is revoked, and,
 * for an action credential, `action()`'s verdict.
 */
/** The request members that carry a credential, and the slot the core names. */
const CREDENTIAL_SLOTS: Array<[string, string]> = [
  ['identity', 'identity'],
  ['authorityIdentity', 'identity'],
  ['recognized', 'recognized'],
  ['root', 'root'],
  ['hardwareCredential', 'hardwareCredential'],
];

/** The deepest nesting the reference canonicalizes. */
const MAX_CANONICAL_DEPTH = 500;
/** How deep the null copy of an unreadable credential keeps its values. */
const UNREADABLE_COPY_DEPTH = 64;

/**
 * True when the value goes over to the core exactly as it is: it has a
 * canonical form, every part of it has a JSON form (no bigint, function or
 * symbol, no value that writes as nothing), and it nests at most 500 levels.
 * A whole number outside the 64-bit range passes here: the request to the
 * core refuses it with the core's message.
 */
function hasCanonicalForm(value: unknown): boolean {
  try {
    toJsonText(value, false);
    const text = jsonText(value);
    return typeof text === 'string' && !nestingTooDeep(text, MAX_CANONICAL_DEPTH);
  } catch {
    return false;
  }
}

/**
 * The pinned root as the core reads it: text as given (text that is not
 * valid Unicode is no DID an issuer can name), and any other value by its
 * truthiness: a false one pins nothing, a true one pins a root no issuer
 * can be.
 */
function rootOfTrustPin(trustedRoot: unknown): unknown {
  if (typeof trustedRoot === 'string') return isWellFormedText(trustedRoot) ? trustedRoot : true;
  return trustedRoot ? true : '';
}

function readableCopy(value: unknown, depth: number): unknown {
  if (depth > UNREADABLE_COPY_DEPTH) return null;
  if (Array.isArray(value)) return value.map((v) => (v === undefined ? null : readableCopy(v, depth + 1)));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined && isWellFormedText(k)) out[k] = readableCopy(v, depth + 1);
    }
    return out;
  }
  if (typeof value === 'string') return isWellFormedText(value) ? value : null;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'boolean') return value;
  return null;
}

export async function walkChain(
  request: Record<string, unknown>,
  credentials: { recognized: Record<string, unknown>; identity: Record<string, unknown> },
  host: ChainHostOptions,
  action?: () => Promise<{ valid: boolean; issuer: string | null; reason?: string | null }>
): Promise<ChainOutcome> {
  const keys: Array<{ did: string; vm: string; publicKey: string | null }> = [];
  const revoked: Record<string, boolean> = {};
  // The verifier's refusal goes with the verdict, so the core can tell a chain
  // that does not start at the trusted root from a bad signature.
  let actionVerdict: { valid: boolean; issuer: string | null; reason?: string | null } | undefined;
  // A credential with no canonical form (an infinity, a lone surrogate,
  // nesting deeper than 500) goes over as a copy with those values as null,
  // and its slot is named unreadable: its proof is malformed, as the
  // reference finds when it cannot canonicalize it.
  request = { ...request };
  const unreadable: string[] = [];
  for (const [member, slot] of CREDENTIAL_SLOTS) {
    const value = request[member];
    if (value === undefined || value === null) continue;
    // A value that writes as null (a toJSON answering null) was still
    // given: it goes over named unreadable, so the core checks it.
    if (!hasCanonicalForm(value) || toJsonText(value, false) === 'null') {
      request[member] = readableCopy(value, 1);
      unreadable.push(slot);
    }
  }
  // A required action with no JSON form is one no issuer holds, as the
  // reference's `in` finds it.
  if ('requiredAction' in request && !hasCanonicalForm(request.requiredAction)) {
    request.requiredAction = null;
    unreadable.push('requiredAction');
  }
  if ('trustedRoot' in request) request.trustedRoot = rootOfTrustPin(request.trustedRoot);
  request.requirePostQuantum = requiresPostQuantum(host.requirePostQuantum);
  const mldsaKeys = pinnedMldsaKeys(host.mldsaKeys);
  if (mldsaKeys !== undefined) request.mldsaKeys = mldsaKeys;
  if (unreadable.length) request.unreadable = unreadable;
  for (;;) {
    const out = ruleCall<{ ask?: { kind: string; did?: string; vm?: string; which?: string }; result?: ChainOutcome }>(
      'rootOfTrustRules',
      {
        ...request,
        now: request.now ?? new Date().toISOString(),
        keys,
        checkRevoked: host.isRevoked !== undefined,
        revoked,
        action: actionVerdict,
      }
    );
    if (out.result) return out.result;
    const ask = out.ask ?? { kind: '' };
    if (ask.kind === 'key' && ask.did && ask.vm) {
      const key = resolveKey(ask.did, host.pinnedKeys);
      keys.push({ did: ask.did, vm: ask.vm, publicKey: key ? b64(key) : null });
    } else if (ask.kind === 'revoked' && host.isRevoked) {
      const which = ask.which === 'recognized' ? 'recognized' : 'identity';
      // Revoked when the answer is true in any form, as the reference reads
      // it; an answer that is a promise is awaited first.
      revoked[which] = Boolean(await host.isRevoked(credentials[which]));
    } else if (ask.kind === 'action' && action) {
      actionVerdict = await action();
    } else {
      throw new Error(`the root of trust walk asked for something this host cannot answer: ${ask.kind}`);
    }
  }
}

/**
 * The core's refusal (`<prefix>expired`) for the first credential of `held`
 * whose validUntil, plus the clock skew, is past now, else null. The walk has
 * read every one of them, so an unreadable time counts as ended.
 */
function trustEnded(held: Array<[string, unknown]>, clockSkewSeconds: number): string | null {
  const nowNs = resolveNowNs();
  const skew = BigInt(checkClockSkew(clockSkewSeconds)) * 1_000_000_000n;
  for (const [prefix, credential] of held) {
    if (credential === undefined || credential === null) continue;
    const until =
      typeof credential === 'object' ? tryParseProtocolTimeNs((credential as Record<string, unknown>).validUntil) : null;
    if (until === null || nowNs - until > skew) return `${prefix}expired`;
  }
  return null;
}

/**
 * Verify an agent identity against a pinned Vouch root.
 *
 * Walks the chain (in the core): the recognized-issuer credential must be
 * signed by the pinned root and grant `requiredAction`; the identity
 * credential must be signed by that recognized issuer; the optional action
 * credential must be signed by the agent the identity describes. Everything
 * anchors at `trustedRoot`, the ONE DID the verifier trusts up front.
 *
 * With did:key identities this runs fully offline; other issuers need their
 * keys given in `pinnedKeys`.
 *
 * Post-quantum by default: each credential in the chain needs its issuer's
 * Ed25519 proof and its ML-DSA proof, checked with the ML-DSA key pinned for
 * the issuer in `mldsaKeys`. A proof set whose issuer has no pinned ML-DSA
 * key is refused (`<slot>mldsa_key_missing`), and so is a credential with
 * the Ed25519 proof alone (`<slot>post_quantum_required`), unless
 * `requirePostQuantum: false` and no ML-DSA key is pinned for its issuer.
 * The action credential is checked as `verify` checks it, with the agent's
 * pinned ML-DSA key and the same rule.
 *
 * @throws Error when `clockSkewSeconds` is not a whole number from 0 to 120.
 * @throws TypeError `requirePostQuantum` is not true or false, or
 *   `mldsaKeys` does not map each DID to an ML-DSA public key.
 */
export async function verifyIdentityChain(
  identityCredential: Record<string, unknown>,
  recognizedIssuerCredential: Record<string, unknown>,
  opts: VerifyIdentityChainOptions
): Promise<IdentityChainResult> {
  refuseRenamed(opts, { trustedRoots: 'pinnedKeys' });
  const pinnedKeys = opts.pinnedKeys;
  const clockSkew = opts.clockSkewSeconds ?? 30;
  // Read once, before anything is checked: a bad value is a TypeError.
  const requirePostQuantum = requiresPostQuantum(opts.requirePostQuantum);
  const mldsaKeys = pinnedMldsaKeys(opts.mldsaKeys);
  const hasAction = opts.actionCredential !== undefined && opts.actionCredential !== null;
  let actionPassport: CredentialPassport | undefined;
  // The last moment each status list the action was checked with still
  // counts: judged again before the mark and after the store answers.
  const actionListEnds = new Map<string, bigint>();
  const out = await walkChain(
    {
      op: 'verifyChain',
      identity: identityCredential,
      recognized: recognizedIssuerCredential,
      trustedRoot: opts.trustedRoot ?? '',
      root: opts.rootCredential ?? null,
      hasAction,
      requiredAction: opts.requiredAction === undefined ? ACTION_ISSUE_AGENT_IDENTITY : opts.requiredAction,
      clockSkewSeconds: clockSkew,
    },
    { recognized: recognizedIssuerCredential, identity: identityCredential },
    { pinnedKeys, isRevoked: opts.isRevoked, requirePostQuantum, mldsaKeys },
    async () => {
      // Checked without marking: the action is marked as used only once every
      // check of the binding has passed, so a refused binding does not use it up.
      const { passport, error } = await verifyActionCredential(
        opts.actionCredential as Record<string, unknown>,
        opts.trustedRoot ?? '',
        pinnedKeys,
        opts.allowDidResolution === true,
        clockSkew,
        actionListEnds,
        { requirePostQuantum, mldsaKeys }
      );
      actionPassport = passport ?? undefined;
      return {
        valid: passport !== null,
        issuer: passport ? passport.issuer : null,
        reason: passport ? null : (error ?? null),
      };
    }
  );
  if (!out.ok) return chainRefused(out.reason ?? undefined);
  // The walk answers one question at a time, and each answer takes time: a
  // credential of the chain that ended meanwhile no longer counts, and neither
  // does one that ends while the store answers below.
  const held: Array<[string, unknown]> = [
    ['recognized_issuer_', recognizedIssuerCredential],
    ['identity_', identityCredential],
    ['root_', opts.rootCredential],
  ];
  // What checking it now would say: a credential of the chain that ended, or
  // a status list the action was checked with that stopped counting.
  const chainEnded = (): string | null => {
    const late = trustEnded(held, clockSkew);
    if (late !== null || !actionPassport) return late;
    const action = opts.actionCredential as Record<string, unknown>;
    return statusRefusal(action, actionListEnds, resolveNowNs()) === null ? null : 'action_proof_invalid';
  };
  const ended = chainEnded();
  if (ended !== null) return chainRefused(ended);
  if (hasAction && actionPassport) {
    const marked = await rememberOnce(
      chooseReplayStore(opts.replayStore),
      opts.actionCredential as Record<string, unknown>,
      actionPassport.issuer,
      clockSkew
    );
    if (marked !== null) {
      return chainRefused(marked === REASON_WINDOW_MALFORMED ? 'action_proof_invalid' : marked);
    }
    const late = chainEnded();
    if (late !== null) return chainRefused(late);
  }
  const attributes = out.attributes;
  return {
    ok: true,
    agentDid: out.agentDid as string,
    issuerDid: out.issuerDid as string,
    rootDid: out.rootDid as string,
    attributes:
      attributes && typeof attributes === 'object' && !Array.isArray(attributes)
        ? (attributes as Record<string, unknown>)
        : undefined,
    action: actionPassport,
  };
}

/**
 * Consume a recognized-issuer credential into a Vouch Shield TrustRegistry.
 *
 * The caller should verify the credential first (via {@link verifyIdentityChain}).
 * This adds the recognized issuer DID to the registry's trusted set and returns
 * it.
 */
export function registerRecognizedIssuer(
  registry: { trust: (did: string) => void },
  recognizedIssuerCredential: Record<string, unknown>
): string {
  const subject = recognizedIssuerCredential.credentialSubject;
  const issuerDid =
    subject && typeof subject === 'object' && !Array.isArray(subject)
      ? (subject as Record<string, unknown>).id
      : undefined;
  if (!issuerDid || typeof issuerDid !== 'string') {
    throw new Error('recognized-issuer credential has no subject id');
  }
  registry.trust(issuerDid);
  return issuerDid;
}

// ---------------------------------------------------------------------------
// Module-private helpers
// ---------------------------------------------------------------------------

/**
 * Verify the agent's own action credential and return its passport, or null on
 * failure. The pinned keys only find keys (a did:key resolves offline). A chain
 * of grants the action carries must start at `trustedRoot`, never at a DID
 * that is only pinned; an action with no chain is the agent's own and needs none.
 */
async function verifyActionCredential(
  actionCredential: Record<string, unknown>,
  trustedRoot: string,
  pinnedKeys: Record<string, string> | undefined,
  allowDidResolution: boolean,
  clockSkew: number,
  listEnds: Map<string, bigint>,
  postQuantum: { requirePostQuantum: boolean; mldsaKeys: Record<string, string> | undefined }
): Promise<{ passport: CredentialPassport | null; error?: string }> {
  // The agent's ML-DSA key, and those of the issuers of its grants, come
  // from the keys the verifier pinned.
  const keys = postQuantum.mldsaKeys;
  const has = (map: Record<string, string> | undefined, did: string): map is Record<string, string> =>
    map !== undefined && Object.prototype.hasOwnProperty.call(map, did);
  try {
    const res = await verifyOnClock(
      actionCredential,
      undefined,
      clockSkew,
      {
        replayStore: false,
        trustedRoot: [trustedRoot],
        // The core binds the action's issuer to the agent the identity names,
        // so the agent's did:key is pinned by the root.
        requirePinnedDidKey: false,
        chainRequiredOutsideRoots: false,
        allowDidResolution,
        keyResolver: (did: string) => (has(pinnedKeys, did) ? pinnedKeys[did] : null),
        requirePostQuantum: postQuantum.requirePostQuantum,
        mldsaKeyResolver: (did: string) => (has(keys, did) ? keys[did] : null),
      },
      [],
      undefined,
      listEnds
    );
    return { passport: res.valid && res.passport ? res.passport : null, error: res.reason };
  } catch {
    return { passport: null };
  }
}

/** A key as a caller wrote it (Multikey or JWK text), read by the core; null when unusable. */
function keyFrom(key: unknown): Uint8Array | null {
  const out = proofCall<{ publicKey: string | null }>({ op: 'keyFrom', key });
  return out.publicKey === null ? null : unb64(out.publicKey);
}

function sameKey(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * Resolve an issuer's Ed25519 public key, the reference's way: a did:key
 * that does not decode has no key; a key pinned in `pinnedKeys` for the DID
 * is the only one used (and must be the did:key's own key for a did:key);
 * otherwise a did:key resolves offline from the identifier. did:web
 * resolution over the network is not done here; pin the key instead.
 */
function resolveKey(did: string, pinnedKeys: Record<string, string> | undefined): Uint8Array | null {
  const didKey = did.startsWith('did:key:') ? keyFrom(did.slice('did:key:'.length)) : null;
  if (did.startsWith('did:key:') && didKey === null) return null;
  if (pinnedKeys && Object.prototype.hasOwnProperty.call(pinnedKeys, did)) {
    const pinned = keyFrom(pinnedKeys[did]);
    if (pinned === null || (didKey !== null && !sameKey(pinned, didKey))) return null;
    return pinned;
  }
  return didKey;
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function newUuidUrn(): string {
  const webCrypto: Crypto | undefined = (globalThis as { crypto?: Crypto }).crypto;
  if (webCrypto && typeof webCrypto.randomUUID === 'function') {
    return `urn:uuid:${webCrypto.randomUUID()}`;
  }
  throw new Error(
    'No Web Crypto RNG available to generate a credential id. Pass ' +
      '`credentialId` explicitly.'
  );
}
