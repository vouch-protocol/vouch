/**
 * The `AgentIdentity` wrapper: one object that holds an identity and signs/verifies.
 *
 * ```typescript
 * const agent = await AgentIdentity.create('agent.example');
 * const signed = await agent.sign({
 *   action: 'read', target: 'did:web:files', resource: 'https://files/x',
 * });
 * const { valid, passport } = await agent.verify(signed);
 * agent.did; agent.publicKeyJwk;
 * ```
 *
 * Construction is via the async `AgentIdentity.create` factory (key generation and
 * persistence are async). With a `domain` the identity is `did:web:<domain>`;
 * without one it is a self-certifying `did:key`.
 *
 * Storage is secure by default: a minted identity is persisted to the best
 * available store (or the caller is warned that it is memory-only). The raw
 * private key is not handed back unless `allowKeyExport: true` is set; signing
 * always works through the AgentIdentity.
 *
 * Post-quantum by default: a new identity holds an ML-DSA key (ML-DSA-44, or
 * ML-DSA-65 with `postQuantumSuite: 'mldsa65-jcs-2024'`) from the start, saved
 * with the identity, and `sign` and `delegate` add an ML-DSA proof next to the
 * Ed25519 proof: two separate proofs in a `proof` array. `postQuantum: false`
 * signs with Ed25519 alone. An identity with no post-quantum key refuses to
 * sign by default and says how to add one. `verify` refuses a credential with
 * the Ed25519 proof alone unless asked not to (`requirePostQuantum: false`).
 */

import { hideFields, inspectCustom, printed } from './printed';
import * as crypto from 'crypto';

import {
  EncryptedFileKeyStore,
  IdentityError,
  IdentityExistsError,
  IdentityNotFoundError,
  KeyStore,
  isMlDsaAlgorithm,
  NoVaultError,
  openKeystore,
  SLHDSA128,
  StoredIdentity,
} from './keystore';
import { DID_ENV, PASSPHRASE_ENV, didKeyFor, furtherKeysOf, keySpec, loadPrivateKey } from './keysource';
import { MLDSA44_CRYPTOSUITE_ID, mldsaLevelOfSuite } from './data-integrity-hybrid';
import { ed25519KeyFromDidKey } from './did-resolve';
import { agentLine, delegateeMembers, grantChain, grantResourceProblem } from './grant-chain';
import { cardRule } from './guard/cards';
import { POST_QUANTUM_DEFAULTS, signsPostQuantum } from './pq-defaults';
import { callMcpTool, type McpCallOptions, type McpClient } from './mcp-call';
import {
  heartbeat as makeHeartbeat,
  jobPassOf,
  livePassOf,
  sessionProofOf,
  startHeartbeats as startBeats,
  stopHeartbeats as stopBeats,
  type HeartbeatTarget,
} from './heartbeat';
import { grantFor, grantedIntent, heldChainOf, holdChain, signChecked } from './operator-grant';
import { vouchDebug } from './debug';
import { Signer, generateIdentity, makesNoKeyOfItsOwn } from './signer';
import type { VerifyOutcome, SignOptions } from './types';
import type { VouchCredential } from './vc';
import { Verifier, verify, type VerifyOptions } from './verifier';
import {
  issueJobCard,
  jobRule,
  reviewJobCard,
  showJobCard,
  signJobApproval,
  signJobStop,
  suggestJobCard,
  type JobCardBody,
  type JobContact,
  type JobRequest,
  type JobStore,
  type JobSuggestRequest,
  type JobTool,
} from './job';

export interface AgentCreateOptions {
  defaultExpirySeconds?: number;
  /** Explicit key store. Omit to auto-resolve; pass null to disable persistence. */
  store?: KeyStore | null;
  /** Persist the minted identity (default true). */
  persist?: boolean;
  /** Password for the default encrypted file store. */
  password?: string;
  /** Allow reading the raw private key back (default false). */
  allowKeyExport?: boolean;
  /**
   * The level of the identity's ML-DSA key, by its suite:
   * `mldsa44-jcs-2024` (ML-DSA-44, the default) or `mldsa65-jcs-2024`
   * (ML-DSA-65). `mldsa87-jcs-2024` is refused while it is switched off.
   */
  postQuantumSuite?: string;
}

/** Options for {@link AgentIdentity.delegate}. */
export interface AgentDelegateOptions {
  action: string;
  target: string;
  resource: string;
  /**
   * The agent the grant is for: its {@link AgentIdentity.agentLine} (what
   * `vouch whoami --keys` prints there), or the agent itself when it is in this
   * program. The grant then names its post-quantum key, and a server that
   * trusts this owner takes the agent's calls with nothing more to set up. A
   * DID alone works too: a server must then have the agent's ML-DSA key in its
   * policy.
   */
  to?: string | AgentIdentity;
  /** The most one action under the grant may spend. */
  maxSpend?: number;
  validSeconds?: number;
  reputationScore?: number;
  /** The grant (or grant chain) this agent holds, to pass on part of it. */
  parentCredential?: VouchCredential | VouchCredential[];
  /**
   * Add the post-quantum proof (true by default), like `sign`. `false` signs
   * the grant with Ed25519 alone (a verifier then needs `requirePostQuantum: false`).
   */
  postQuantum?: boolean;
}

/** Options for {@link AgentIdentity.signAgentCard}. */
export interface AgentCardOptions {
  /**
   * The grant (or grant chain) to sign under. Left out, the card is signed
   * under none: the one `VOUCH_GRANT` names is for calls.
   */
  parentCredential?: VouchCredential | VouchCredential[];
  /**
   * How long the credential lasts. Left out, 30 days for a card that lists the
   * extension (the most a guard takes by default), and the agent's own default for any
   * other card.
   */
  validSeconds?: number;
  /** Add the post-quantum proof (true by default), like `sign`. */
  postQuantum?: boolean;
}

/** A grant, or a grant chain (root first). */
type ParentCredential = VouchCredential | VouchCredential[];

/** One call signed with {@link AgentIdentity.signCall}: send it as it is; `guard.checkCall` decides it. */
export interface SignedCall {
  action: string;
  arguments: Record<string, unknown>;
  credential: VouchCredential;
}

/** Tool arguments as plain JSON values, read once. */
function jsonReady(args: unknown): Record<string, unknown> {
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    throw new Error('the arguments must be an object of argument names and values');
  }
  let copy: unknown;
  try {
    copy = JSON.parse(JSON.stringify(args));
  } catch {
    throw new Error('an argument has no JSON form');
  }
  return copy as Record<string, unknown>;
}

/** How many identities were made in memory only, in this process. */
let mintedCount = 0;

/**
 * Say once that identities made with `persist: false` are not saved, and
 * count the rest: a lead with 20 helpers prints one line, and one summary
 * when the program ends. With NODE_DEBUG=vouch each one is listed.
 */
function mintedInMemory(did: string): void {
  mintedCount += 1;
  if (mintedCount === 1) {
    console.warn(
      `vouch: AgentIdentity minted identity ${did} (in memory only, not persisted). It is lost when ` +
        'this process exits; call agent.save() or pass a password to keep it. More identities made in ' +
        'memory are counted, not listed (set NODE_DEBUG=vouch to list each).',
    );
    if (typeof process !== 'undefined' && typeof process.once === 'function') process.once('exit', sayMinted);
  } else if (vouchDebug()) {
    console.warn(`vouch: AgentIdentity minted identity ${did} (in memory only)`);
  }
}

/**
 * The one summary line at exit, when more than one was made.
 *
 * @internal
 */
export function sayMinted(): void {
  if (mintedCount > 1) {
    console.warn(`vouch: AgentIdentity: ${mintedCount} identities made in memory only in this run; none were saved.`);
  }
}

/**
 * How many identities this process made in memory only.
 *
 * @internal
 */
export function mintedInMemoryCount(): number {
  return mintedCount;
}

/** Options for {@link AgentIdentity.verify}: every option of `verify()` is accepted. */
export interface AgentVerifyOptions extends VerifyOptions {
  publicKey?: crypto.KeyObject | string | Record<string, unknown>;
  clockSkewSeconds?: number;
}

/**
 * One object that holds an identity and signs and verifies with it.
 *
 * @example
 * ```ts
 * import { AgentIdentity } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false }); // a did:key, in memory only
 * const credential = await agent.sign({
 *   intent: { action: 'read', target: 'reports-api', resource: 'reports/q3' },
 * });
 * const result = await agent.verify(credential);
 * console.log(result.valid); // true
 * ```
 */
export class AgentIdentity {
  private readonly identity: StoredIdentity;
  private readonly signerInstance: Signer;
  private readonly allowKeyExport: boolean;
  private store?: KeyStore;
  /** Where the identity was persisted, if it was. */
  storedAt?: string;

  private constructor(
    identity: StoredIdentity,
    defaultExpirySeconds: number | undefined,
    allowKeyExport: boolean
  ) {
    this.identity = identity;
    // It signs with the keys the identity holds, and makes none of its own.
    this.signerInstance = Signer.fromKeypair(identity, { defaultExpirySeconds });
    makesNoKeyOfItsOwn(this.signerInstance, () => {
      throw new IdentityError(noPostQuantumKey(this.did, this.store));
    });
    this.allowKeyExport = allowKeyExport;
    hideFields(this, ['identity', 'signerInstance', 'store']);
  }

  /**
   * Mint a fresh identity and (by default) persist it securely.
   *
   * When the store already holds the identity for this domain, that identity
   * is loaded and kept, as `vouch init` keeps an existing identity: running
   * the same program twice signs with the same key.
   */
  static async create(domain?: string, opts?: AgentCreateOptions): Promise<AgentIdentity> {
    const persist = opts?.persist ?? true;
    const resolved =
      opts?.store !== undefined ? opts.store : persist ? openKeystore(opts?.password) : null;
    if (domain && persist && resolved) {
      const did = `did:web:${domain}`;
      const saved = await loadSaved(resolved, did);
      if (saved) return AgentIdentity.fromSaved(saved, resolved, opts);
    }

    // The level is checked before anything is made.
    mldsaLevelOfSuite(opts?.postQuantumSuite ?? MLDSA44_CRYPTOSUITE_ID);
    const gen = await generateIdentity(domain, {
      postQuantum: POST_QUANTUM_DEFAULTS.newIdentity,
      postQuantumSuite: opts?.postQuantumSuite,
    });
    const did = gen.did ?? `did:key:${gen.publicKeyMultikey}`;
    // The identity holds its post-quantum key from the start, so it is saved with it.
    const identity: StoredIdentity = {
      privateKeyJwk: gen.privateKeyJwk,
      publicKeyJwk: gen.publicKeyJwk,
      did,
    };
    if (gen.additionalKeys.length > 0) identity.additionalKeys = gen.additionalKeys;
    const agent = new AgentIdentity(identity, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? false);

    let kept = false;
    if (persist && resolved) {
      try {
        agent.storedAt = await resolved.save(identity);
        agent.store = resolved;
        kept = true;
      } catch (e) {
        // No OS vault and no passphrase, in a store picked here: memory only,
        // and the warning below says how to keep it.
        if (e instanceof NoVaultError && opts?.store === undefined && !opts?.password) {
          // Falls through to the warning.
        } else {
          // Another run saved this identity first: use the one it saved.
          if (!(e instanceof IdentityExistsError) || !domain) throw e;
          const winner = await loadSaved(resolved, did);
          if (!winner) throw e;
          return AgentIdentity.fromSaved(winner, resolved, opts);
        }
      }
    }
    if (!kept && !persist) {
      mintedInMemory(did);
    } else if (!kept) {
      console.warn(
        `vouch: AgentIdentity minted identity ${did} (in memory only, not persisted). ` +
        'It is lost when this process exits. To keep it, install the vouch-sidecar binary ' +
        '(`npx vouch-sidecar-ts` gets it) so its lock goes to the OS vault, or pass a password.'
      );
    }
    return agent;
  }

  /** An AgentIdentity for an identity already saved in `store`. */
  private static async fromSaved(
    saved: StoredIdentity,
    store: KeyStore,
    opts?: AgentCreateOptions
  ): Promise<AgentIdentity> {
    const agent = new AgentIdentity(saved, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? false);
    agent.storedAt = await store.save(saved);
    agent.store = store;
    return agent;
  }

  /**
   * Open an existing identity (no new identity is minted).
   *
   * With no arguments, it opens this computer's identity, as Python's
   * `AgentIdentity.load()` does: the key `VOUCH_KEY` names (a key file or an
   * inline key), signing as `VOUCH_DID` or the DID the key file names; else
   * the identity `VOUCH_DID` names among those `vouch init` saved, else the
   * only one saved. A locked identity opens with `VOUCH_KEY_PASSPHRASE`. The
   * raw key stays gated. This is how an agent that `vouch job` starts finds
   * the identity made for it.
   *
   * With a key, it opens that key as `did`. The keys must belong together: a
   * `publicKeyJwk`, when given, must be the public half of `privateKeyJwk`,
   * and a did:key DID must name that same key (a did:web DID names a
   * document, so it cannot be checked offline).
   *
   * @example
   * ```ts
   * import { AgentIdentity } from '@vouch-protocol-official/sdk';
   *
   * process.env.VOUCH_KEY = 'ephemeral';
   * await AgentIdentity.load().catch((e) => console.log(e.message)); // names no saved identity
   * delete process.env.VOUCH_KEY;
   * // In an agent `vouch job` started: its own identity, from VOUCH_KEY.
   * ```
   *
   * @throws IdentityError the key is not an Ed25519 private key, or the public
   *   key or the did:key does not belong to it; with no arguments, no saved
   *   identity can be used (the message says why and what to run).
   * @throws KeySourceError `VOUCH_KEY` names no usable key.
   */
  static load(): Promise<AgentIdentity>;
  static load(
    privateKeyJwk: string,
    did: string,
    opts?: {
      publicKeyJwk?: string;
      defaultExpirySeconds?: number;
      allowKeyExport?: boolean;
    }
  ): AgentIdentity;
  static load(
    privateKeyJwk?: string,
    did?: string,
    opts?: {
      publicKeyJwk?: string;
      defaultExpirySeconds?: number;
      allowKeyExport?: boolean;
    }
  ): AgentIdentity | Promise<AgentIdentity> {
    if (privateKeyJwk === undefined) {
      if (did !== undefined || opts !== undefined) {
        return Promise.reject(new TypeError('AgentIdentity.load: a DID or options need the private key with them'));
      }
      return AgentIdentity.loadSaved();
    }
    if (did === undefined) throw new TypeError('AgentIdentity.load: a private key needs its DID');
    let derived: string;
    try {
      derived = publicJwkFromPrivate(privateKeyJwk);
    } catch {
      throw new IdentityError('AgentIdentity.load: the private key is not an Ed25519 private JWK');
    }
    const derivedX = (JSON.parse(derived) as { x: string }).x;
    if (opts?.publicKeyJwk !== undefined) {
      let statedX: unknown;
      try {
        const stated = JSON.parse(opts.publicKeyJwk) as Record<string, unknown>;
        statedX = stated.kty === 'OKP' && stated.crv === 'Ed25519' ? stated.x : undefined;
      } catch {
        statedX = undefined;
      }
      if (statedX !== derivedX) {
        throw new IdentityError('AgentIdentity.load: the public key does not belong to the private key');
      }
    }
    if (typeof did !== 'string' || !did.startsWith('did:')) {
      throw new IdentityError('AgentIdentity.load: the DID is not a DID');
    }
    if (did.startsWith('did:key:')) {
      let named: string | undefined;
      try {
        const k = ed25519KeyFromDidKey(did).export({ format: 'jwk' }) as { x?: string };
        named = k.x;
      } catch {
        named = undefined;
      }
      if (named !== derivedX) {
        throw new IdentityError(`AgentIdentity.load: ${did} does not name this private key`);
      }
    }
    const publicKeyJwk = opts?.publicKeyJwk ?? derived;
    const identity: StoredIdentity = { privateKeyJwk, publicKeyJwk, did };
    return new AgentIdentity(identity, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? true);
  }

  /** `load()` with no arguments: `VOUCH_KEY`, else the saved identity. */
  private static async loadSaved(): Promise<AgentIdentity> {
    const spec = keySpec(process.env);
    if (spec !== null && spec.kind === 'ephemeral') {
      throw new IdentityError(
        'VOUCH_KEY=ephemeral names no saved identity: make one with AgentIdentity.create(undefined, { persist: false })'
      );
    }
    if (spec !== null) {
      const key = loadPrivateKey(spec);
      const did = (process.env[DID_ENV] ?? '').trim() || key.did || didKeyFor(key.privateKeyJwk);
      const opened = AgentIdentity.load(key.privateKeyJwk, did, { allowKeyExport: false });
      const additionalKeys = furtherKeysOf(key);
      if (additionalKeys.length === 0) return opened;
      return new AgentIdentity({ ...opened.identity, additionalKeys }, undefined, false);
    }
    const store = new EncryptedFileKeyStore({ password: process.env[PASSPHRASE_ENV] || undefined });
    const saved = store.identities();
    if (saved.length === 0) {
      throw new IdentityError(
        `no identity is saved in ${store.directory} and VOUCH_KEY is not set. Run: vouch init`
      );
    }
    const named = (process.env[DID_ENV] ?? '').trim();
    const wanted = named || (saved.length === 1 ? saved[0].did : undefined);
    if (wanted === undefined) {
      throw new IdentityError(
        `${saved.length} identities are saved in ${store.directory}. Set VOUCH_DID to the one to open`
      );
    }
    if (!saved.some((entry) => entry.did === wanted)) {
      throw new IdentityError(`no identity ${wanted} is saved in ${store.directory}`);
    }
    return AgentIdentity.fromStore(wanted, store, { allowKeyExport: false });
  }

  /**
   * Load a previously persisted identity from a store (key stays gated).
   *
   * @throws IdentityError the store gave back the identity of another DID.
   */
  static async fromStore(
    did: string,
    store: KeyStore,
    opts?: { defaultExpirySeconds?: number; allowKeyExport?: boolean }
  ): Promise<AgentIdentity> {
    const identity = await store.load(did);
    if (identity.did !== did) {
      throw new IdentityError(`the store's entry for ${did} names a different identity`);
    }
    const agent = new AgentIdentity(identity, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? false);
    agent.store = store;
    return agent;
  }

  get did(): string {
    return this.identity.did;
  }

  /**
   * What this agent hands to whoever gives it permission: its DID and, for a
   * `did:key`, every post-quantum key it signs with, as public text
   * (`did:key:z6Mk...=uZg...`). `vouch whoami --keys` prints the same line.
   * Whoever gives a grant passes it on as it is. A server that trusts the owner
   * then needs to be told nothing about this agent. New in 6.1.0.
   *
   * @example
   * ```ts
   * import { AgentIdentity } from '@vouch-protocol-official/sdk';
   *
   * const owner = await AgentIdentity.create(undefined, { persist: false });
   * const agent = await AgentIdentity.create(undefined, { persist: false });
   * const grant = await owner.delegate({ to: agent.agentLine, action: 'read', target: 'acme', resource: 'reports' });
   * console.log((grant as { issuer: string }).issuer === owner.did); // true
   * ```
   */
  get agentLine(): string {
    const signer = this.signerInstance;
    return agentLine(this.did, {
      mldsa: signer.hasMLDSAKey() ? signer.publicKeyMLDSAMultikey() : undefined,
      slhdsa128: signer.hasSLHDSA128Key() ? signer.publicKeySLHDSA128Multikey() : undefined,
    });
  }

  get publicKeyJwk(): string {
    return this.identity.publicKeyJwk;
  }

  /** The DID and the public key, for JSON.stringify. No secret key. */
  toJSON(): { did: string; publicKeyJwk: string } {
    return { did: this.did, publicKeyJwk: this.publicKeyJwk };
  }

  /** What console.log and util.inspect show: the DID and no secret key. */
  [inspectCustom](): string {
    return printed('AgentIdentity', { did: this.did });
  }

  get signer(): Signer {
    return this.signerInstance;
  }

  /**
   * One signed heartbeat for the vitals service `to` (its DID, or the DIDs
   * of several). Send it to the service: `vitals.check(heartbeat)` gives the
   * live pass. With `retry: true`, the last heartbeat again with a fresh time
   * (after a failed send or a lost answer).
   *
   * It has both signatures, and the service checks the second one with this
   * agent's ML-DSA key, which it was given beforehand. `postQuantum: false`
   * signs with the Ed25519 key alone, for a service on an older version.
   *
   * @throws Error `to` names this agent, or another vitals service than the
   *   first call named (call `stopHeartbeats()` first to move).
   */
  heartbeat(opts: { to: string | string[]; retry?: boolean; postQuantum?: boolean }): Promise<Record<string, unknown>> {
    return makeHeartbeat(this, opts);
  }

  /**
   * Send a heartbeat to `to` now and then every `every` seconds (60 by
   * default), until `stopHeartbeats()`. `agent.livePass` is the latest live
   * pass. `onProblem` hears each refusal or failed send in plain words.
   * With `card`, a job card counted at that vitals service, `jobPass()` and
   * `sessionProof()` give what each call under the card needs.
   * `postQuantum: false` signs all of it with one signature, for a service on
   * an older version.
   */
  startHeartbeats(
    to: HeartbeatTarget,
    opts?: { every?: number; onProblem?: (problem: string) => void; card?: Record<string, unknown>; postQuantum?: boolean },
  ): Promise<void> {
    return startBeats(this, to, opts);
  }

  /** Stop the heartbeats. The next session follows the one that ended. */
  stopHeartbeats(): void {
    stopBeats(this);
  }

  /** The latest live pass the heartbeat timer got, while it is valid, or null. */
  get livePass(): Record<string, unknown> | null {
    return livePassOf(this);
  }

  /**
   * The job pass for the card given to `startHeartbeats`, when that card is
   * counted at a vitals service (`countedAt.vitals`) and the target can ask
   * it (`vitalsAt`), or null. A new one is asked for when there is none or
   * it has less than 10 seconds left. It names this agent's session key,
   * which lives in memory only, and lasts 30 seconds at most. Send it with
   * each call under the card, together with `sessionProof(credential)`.
   */
  jobPass(): Promise<Record<string, unknown> | null> {
    return jobPassOf(this);
  }

  /**
   * The session proof of a signed call `credential`: a proof by this
   * agent's session keys (a list of two: Ed25519 and ML-DSA), which a call under a card counted at a vitals
   * service needs beside its job pass. Send it as `sessionProof` in the
   * call, the `Vouch-Session-Proof` header, or the MCP `_meta` key
   * `com.vouch-protocol/session-proof`. Null before `startHeartbeats`.
   */
  sessionProof(credential: Record<string, unknown>): Record<string, unknown> | null {
    return sessionProofOf(this, credential);
  }

  /** The raw private key. Gated: requires `allowKeyExport: true`. */
  privateKeyJwk(): string {
    this.requireExport('privateKeyJwk');
    return this.identity.privateKeyJwk;
  }

  private requireExport(what: string): void {
    if (!this.allowKeyExport) {
      throw new Error(
        `Access to ${what} is disabled for this AgentIdentity. The private key is meant ` +
        'to stay inside the AgentIdentity and sign on your behalf. If you really need the ' +
        'raw key, create the AgentIdentity with allowKeyExport: true.'
      );
    }
  }

  /**
   * Call a tool on a guarded MCP server: sign exactly what the server
   * publishes for it, then send it. The same as {@link callMcpTool}.
   *
   * @throws CallNotSent the call was not sent; the message says why.
   */
  call<C extends McpClient>(
    client: C,
    tool: string,
    args: Record<string, unknown> = {},
    options: McpCallOptions = {},
  ): Promise<Awaited<ReturnType<C['callTool']>>> {
    return callMcpTool(this, client, tool, args, options);
  }

  /**
   * Sign an intent as a Vouch Credential. Without a `parentCredential` it is
   * signed under the grant the environment variable `VOUCH_GRANT` names, when
   * there is one. What comes back is checked as the tool helpers check it:
   * a credential for this very intent, signed by this agent's key, valid now
   * and never given before.
   */
  async sign(opts: SignOptions): Promise<VouchCredential> {
    return (await grantFor(this.signerInstance, this.under(opts?.parentCredential))).sign(this.signerInstance, opts);
  }

  /**
   * Sign an A2A Agent Card, as it will be served: the `AgentCard` of
   * `@a2a-js/sdk`, or an object of your own. Give the server what comes back. It is
   * a copy of the card with this agent's credential on it: in the extension
   * `A2A_EXTENSION_URI` when the card declares it, else as its
   * `vouchCredential`. Whoever receives it checks it with `checkAgentCard`.
   *
   * @throws Error an address in the card is not a plain https address, or does
   *   not belong to this agent. The message says which one, and what to do.
   *
   * @example
   * ```ts
   * import { AgentIdentity } from '@vouch-protocol-official/sdk';
   *
   * const agent = await AgentIdentity.create(undefined, { persist: false });
   * const card = await agent.signAgentCard({ name: 'Billing agent', url: 'https://agents.example.com/a2a' });
   * console.log('vouchCredential' in card); // true
   * ```
   */
  async signAgentCard<C extends object>(card: C, opts: AgentCardOptions = {}): Promise<C> {
    const given = card as Record<string, unknown>;
    const { parentCredential, validSeconds, postQuantum } = opts;
    const asked = cardRule<{ intent: SignOptions['intent']; validSeconds: number | null }>('signCard', given, {
      issuer: this.did,
      parentCredential,
    });
    const credential = await this.signerInstance.sign({
      intent: asked.intent,
      parentCredential,
      validSeconds: validSeconds ?? asked.validSeconds ?? undefined,
      postQuantum,
    });
    const signed = cardRule<{ card: Record<string, unknown> }>('signedCard', given, { credential }).card;
    // The AgentCard of @a2a-js/sdk has an empty list, and its server reads that. The
    // credential leaves it out.
    if (Array.isArray(given.signatures) && given.signatures.length === 0) signed.signatures = [];
    return signed as C;
  }

  /**
   * The grant (chain) a call is signed under: the one given, else the chain
   * this identity was made with (by {@link helper} or as a replica), else
   * none (then `VOUCH_GRANT`).
   */
  private under(given: ParentCredential | undefined): ParentCredential | undefined {
    return given ?? heldChainOf(this);
  }

  /**
   * The whole chain this identity works under, root first: the one given,
   * the one it was made with, or the one `VOUCH_GRANT` names.
   *
   * @throws Error it holds none.
   */
  private async heldChain(given: ParentCredential | undefined): Promise<VouchCredential[]> {
    const held = (await grantFor(this.signerInstance, this.under(given))).parent;
    if (held === undefined || (Array.isArray(held) && held.length === 0)) {
      throw new Error(
        'this agent holds no job card. Give the card the owner signed for it once, as parentCredential, ' +
          'or run it under: vouch job',
      );
    }
    return Array.isArray(held) ? [...held] : [held];
  }

  /**
   * Make a helper: a new identity, kept in memory, with a grant from this
   * agent for `actions` under the job card this agent holds. The helper's
   * calls count against the card's limits with the whole family's. It may do
   * only what this agent may, and only the actions named; a helper may make
   * helpers of its own the same way.
   *
   * The card is the one this agent was made with, or the one `VOUCH_GRANT`
   * names (`vouch job` sets it). In one program where you signed the card
   * yourself, give it once: `parentCredential: card`.
   *
   * @throws Error this agent holds no grant, or the actions are not ones it may hand on.
   *
   * @example
   * ```ts
   * import { AgentIdentity, Guard, MemoryJobStore, policyFromObject } from '@vouch-protocol-official/sdk';
   *
   * const owner = await AgentIdentity.create(undefined, { persist: false });
   * const lead = await AgentIdentity.create(undefined, { persist: false });
   * const store = new MemoryJobStore();
   * const tools = [{ name: 'crm_lookup', arguments: ['customer_id'] }];
   * const card = await owner.jobCard('Look up 20 customers', { to: lead, tools, target: 'shop', store, approve: () => true });
   * // The guard pins the owner's keys and no other: the card names the lead's
   * // key, and each grant its helper's.
   * const owned = { ed25519: await owner.signer.getPublicKeyMultikey(), mldsa: owner.signer.publicKeyMLDSAMultikey() };
   * const guard = new Guard(policyFromObject({
   *   version: 1, target: 'shop', trust: { roots: [owner.did], keys: { [owner.did]: owned } },
   *   rules: [{ did: '*', allow: [{ action: 'crm_lookup', resource: '**' }] }],
   * }), { jobStore: store, audit: false });
   * const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
   * const second = await lead.helper({ actions: ['crm_lookup'] }); // the lead keeps the card
   * const request = await helper.signCall('crm_lookup', { customer_id: 'C1' });
   * console.log((await guard.checkCall(request)).allowed); // true
   * ```
   */
  async helper(opts: {
    actions: string[];
    parentCredential?: ParentCredential;
    /**
     * Sign the helper's grant with both keys, Ed25519 and ML-DSA (the default).
     * The grant names the helper's own ML-DSA key, so no guard has to be told
     * of it. `false` signs the grant with Ed25519 alone and names no key. Such a
     * helper's calls need `postQuantum: false` too, and a guard whose policy
     * sets `requirePostQuantum: false`.
     */
    postQuantum?: boolean;
  }): Promise<AgentIdentity> {
    const actions = (opts as { actions?: unknown } | undefined)?.actions;
    if (
      !Array.isArray(actions) ||
      actions.length === 0 ||
      actions.some((name) => typeof name !== 'string' || name === '')
    ) {
      throw new Error('actions must be a list of tool names, such as ["crm_lookup"]');
    }
    const chain = await this.heldChain(opts.parentCredential);
    const postQuantum = signsPostQuantum(opts.postQuantum);
    const rootPolicy = (chain[0]?.credentialSubject as { intent?: { policy?: unknown } } | undefined)?.intent
      ?.policy;
    if (typeof rootPolicy !== 'object' || rootPolicy === null || !('job' in rootPolicy)) {
      throw new Error(
        'this agent holds no job card: the first grant of its chain is not one. ' +
          'A helper is made under a job card (vouch job, or owner.jobCard(...))',
      );
    }
    const own = grantedIntent(chain);
    const made = await AgentIdentity.create(undefined, { persist: false });
    const intent = {
      action: [...new Set(actions as string[])].sort(),
      target: own.target,
      resource: own.resource,
      ...delegateeMembers(postQuantum ? made : made.did),
    };
    const grant = await signChecked(
      this.signerInstance,
      { intent: intent as never, parentCredential: chain, postQuantum },
      chain,
    );
    holdChain(made, grantChain(chain, grant));
    this.keep(chain, opts.parentCredential);
    return made;
  }

  /** Remember the card given once, so later calls need no `parentCredential`. */
  private keep(chain: VouchCredential[], given: ParentCredential | undefined): void {
    if (given !== undefined && heldChainOf(this) === undefined) holdChain(this, chain, false);
  }

  /**
   * Sign one tool call under the job card this agent holds. `args` are the
   * tool's arguments; `target` is the guard's target (left out, it is the
   * card's). What comes back is the signed call, `{action, arguments,
   * credential}`: send it to the tool's server as it is, which checks it with
   * `guard.checkCall(request)` and then runs the tool with exactly these
   * arguments. The card is found as {@link helper} finds it. The call is
   * signed with both keys, Ed25519 and ML-DSA. `postQuantum: false` signs with
   * the Ed25519 key alone, for a guard whose policy sets
   * `requirePostQuantum: false` and a card or grant that names no key.
   *
   * @throws Error this agent holds no job card, the action is not on the card
   *   or not in this agent's grant, or an argument has no JSON form.
   *
   * @example
   * ```ts
   * import { AgentIdentity, Guard, MemoryJobStore, policyFromObject } from '@vouch-protocol-official/sdk';
   *
   * const owner = await AgentIdentity.create(undefined, { persist: false });
   * const lead = await AgentIdentity.create(undefined, { persist: false });
   * const store = new MemoryJobStore();
   * const tools = [{ name: 'crm_lookup', arguments: ['customer_id'] }];
   * const card = await owner.jobCard('Look up 20 customers', { to: lead, tools, target: 'shop', store, approve: () => true });
   * // The guard pins the owner's keys and no other: the card names the lead's
   * // key, and each grant its helper's.
   * const owned = { ed25519: await owner.signer.getPublicKeyMultikey(), mldsa: owner.signer.publicKeyMLDSAMultikey() };
   * const guard = new Guard(policyFromObject({
   *   version: 1, target: 'shop', trust: { roots: [owner.did], keys: { [owner.did]: owned } },
   *   rules: [{ did: '*', allow: [{ action: 'crm_lookup', resource: '**' }] }],
   * }), { jobStore: store, audit: false });
   * const request = await lead.signCall('crm_lookup', { customer_id: 'C1' }, { parentCredential: card });
   * console.log(request.arguments); // { customer_id: 'C1' }
   * console.log((await guard.checkCall(request)).allowed); // true
   * ```
   */
  async signCall(
    action: string,
    args: Record<string, unknown> = {},
    opts: { target?: string; parentCredential?: ParentCredential; postQuantum?: boolean } = {},
  ): Promise<SignedCall> {
    const chain = await this.heldChain(opts.parentCredential);
    let given: Record<string, unknown>;
    let intent: Record<string, unknown>;
    try {
      given = jsonReady(args);
      const asked: Record<string, unknown> = { chain, action, arguments: given };
      if (opts.target !== undefined) asked.target = opts.target;
      intent = jobRule<{ intent: Record<string, unknown> }>('job.callIntent', asked).intent;
    } catch (error) {
      throw new Error(`cannot sign '${action}': ${error instanceof Error ? error.message : String(error)}`);
    }
    const credential = await this.sign({
      intent: intent as never,
      parentCredential: chain,
      postQuantum: signsPostQuantum(opts.postQuantum),
    });
    this.keep(chain, opts.parentCredential);
    return { action, arguments: given, credential };
  }

  /**
   * Sign a job card for the agent `to`, with this identity as the owner: one
   * grant for a whole job, which the agent and every helper it makes work
   * under, with one set of limits counted at `store`. For owners who run a
   * service; from a terminal, `vouch job` does this.
   *
   * The prompt and the tools become the card with no model (the core's
   * suggester). With `suggest`, your own model proposes the body instead,
   * and the core puts it through the same floor. The card's screen goes to
   * `approve(screen, body)`, and only `true` signs. With no `approve` nothing
   * is signed: a library never waits for someone to type.
   *
   * @throws Error there is no `approve`, the owner said no, or the card is
   *   not one the core takes.
   *
   * @example
   * ```ts
   * import { AgentIdentity, MemoryJobStore } from '@vouch-protocol-official/sdk';
   *
   * const owner = await AgentIdentity.create(undefined, { persist: false });
   * const agent = await AgentIdentity.create(undefined, { persist: false });
   * const store = new MemoryJobStore();
   * const card = await owner.jobCard('Look up 20 customers', {
   *   to: agent,
   *   tools: [{ name: 'crm_lookup', arguments: ['customer_id'] }],
   *   target: 'acme-dev',
   *   store,
   *   approve: (screen) => { console.log(screen); return true; },
   * });
   * ```
   */
  async jobCard(
    prompt: string,
    opts: {
      /**
       * The agent the card is for: the agent itself, or its
       * {@link AgentIdentity.agentLine} (what `vouch whoami --keys` prints). The
       * card then names its post-quantum key, so no guard has to pin it. A DID
       * alone works too: a guard must then have the agent's ML-DSA key.
       */
      to: string | AgentIdentity;
      tools: JobTool[];
      target: string;
      store: JobStore;
      approve?: (screen: string, body: JobCardBody) => boolean | Promise<boolean>;
      suggest?: (request: JobSuggestRequest) => JobCardBody | Promise<JobCardBody>;
      contacts?: JobContact[];
      endsIn?: number;
      workspace?: string;
      /**
       * Your guard's policy (JSON text or an object). A draft never goes past it: a tool it
       * does not allow is left off, a critical tier asks first, and a sensitive tier is at
       * most limited.
       */
      policy?: string | Record<string, unknown>;
      keyLocked?: boolean;
    }
  ): Promise<VouchCredential> {
    if (opts.approve === undefined) {
      throw new Error(
        'nobody can say yes to this job card here. Pass approve (a function that shows the card and ' +
          'returns true on yes), or run: vouch job'
      );
    }
    const agentDid = delegateeMembers(opts.to).delegatee;
    const request: JobSuggestRequest = { prompt, tools: opts.tools };
    if (opts.contacts !== undefined) request.contacts = opts.contacts;
    if (opts.workspace !== undefined) request.workspace = opts.workspace;
    if (opts.policy !== undefined) {
      request.policy = opts.policy;
      request.agentDid = agentDid;
      request.target = opts.target;
    }
    const body =
      opts.suggest === undefined
        ? suggestJobCard(request).body
        : reviewJobCard(await opts.suggest(request), request).body;
    if (opts.endsIn !== undefined) body.endsIn = opts.endsIn;
    const labels: Record<string, string> = {};
    for (const tool of opts.tools) if (tool.label) labels[tool.name] = tool.label;
    const screen = showJobCard({ body, agentDid, labels, fence: 'off', keyLocked: opts.keyLocked ?? false });
    if ((await opts.approve(screen, body)) !== true) {
      throw new Error('the owner said no, so no job card was signed');
    }
    return issueJobCard(this, opts.to, body, { storeId: opts.store.storeId, target: opts.target });
  }

  /**
   * Sign your yes, as the card's owner, to one request a job counter filed
   * (`store.read().requests`). A yes to a request a device filed on its own
   * names that device, so only it may spend it, and lasts until the card ends
   * by default; any other yes lasts 300 seconds by default and at most 900.
   * Keep it at the counter with `store.approve(request.n, yes, card)`.
   *
   * @throws Error this identity is not the card's owner, or the request is not one the core takes.
   */
  async signJobApproval(
    card: VouchCredential | Record<string, unknown>,
    request: JobRequest | Record<string, unknown>,
    seconds?: number
  ): Promise<Record<string, unknown>> {
    return signJobApproval(this, card, request, seconds);
  }

  /**
   * Sign your stop of a card, as its owner: a file every counter of that card
   * honours (`store.stop(stop, card)`), for the card's whole window. It stops
   * that card and no other.
   *
   * @throws Error this identity is not the card's owner.
   */
  async signJobStop(card: VouchCredential | Record<string, unknown>): Promise<Record<string, unknown>> {
    return signJobStop(this, card);
  }

  /**
   * Issue a delegation grant from this agent (the principal side).
   *
   * Give `to` the agent's own line (`agentLine`), and the grant names the
   * agent's post-quantum key: the company pins its own keys at a server, and no
   * agent's.
   *
   * Hand the returned grant to a delegatee and pass it as `parentCredential`
   * to its `sign` calls; the resource-narrowing rule (Specification §9.3) then
   * constrains what it can sign.
   *
   * To pass on part of a grant this agent holds, give that grant (or the grant
   * chain it was handed) as `parentCredential`. The result is a sub-grant that
   * names its parent grant by digest; hand the delegatee
   * `grantChain(parentCredential, subGrant)`.
   *
   * `maxSpend` is the most one action under the grant may spend. The delegatee
   * then states what each action spends, as `amount` on `sign`.
   *
   * When the environment variable `VOUCH_GRANT` names the grant this agent
   * holds, leave `parentCredential` out: what comes back is then the whole
   * grant chain (a list), ready to hand to the delegatee.
   */
  async delegate(
    opts: AgentDelegateOptions & { parentCredential: VouchCredential | VouchCredential[] },
  ): Promise<VouchCredential>;
  async delegate(opts: AgentDelegateOptions): Promise<VouchCredential | VouchCredential[]>;
  async delegate(opts: AgentDelegateOptions): Promise<VouchCredential | VouchCredential[]> {
    const starred = grantResourceProblem(opts.resource);
    if (starred !== undefined) throw new Error(starred);
    const intent: Record<string, unknown> = {
      action: opts.action,
      target: opts.target,
      resource: opts.resource,
    };
    if (opts.to) Object.assign(intent, delegateeMembers(opts.to));
    if (opts.maxSpend !== undefined) {
      if (typeof opts.maxSpend !== 'number' || !Number.isFinite(opts.maxSpend) || opts.maxSpend < 0) {
        throw new TypeError('maxSpend must be a finite number of zero or more');
      }
      if (opts.maxSpend > Number.MAX_SAFE_INTEGER) {
        throw new TypeError(`maxSpend must be at most ${Number.MAX_SAFE_INTEGER}`);
      }
      intent.policy = { maxSpend: opts.maxSpend };
    }
    const under = await grantFor(this.signerInstance, this.under(opts.parentCredential));
    if (under.path !== undefined && !opts.to) throw new Error('a grant needs to, the DID of the agent it is for');
    try {
      return under.handOn(
        await signChecked(
          this.signerInstance,
          {
            intent: intent as never,
            validSeconds: opts.validSeconds,
            reputationScore: opts.reputationScore,
            parentCredential: under.parent,
            postQuantum: signsPostQuantum(opts.postQuantum),
          },
          under.parent,
        ),
      );
    } catch (error) {
      throw under.refusal(error);
    }
  }

  /**
   * Verify a credential. Uses this agent's own keys for its own credentials,
   * otherwise resolves by DID (did:key) or uses an explicit key.
   *
   * Post-quantum by default: a credential with the Ed25519 proof alone is
   * refused. `requirePostQuantum: false` accepts one, unless the issuer's
   * ML-DSA key is known (given, held by this agent, looked up, or published
   * in its DID document): a known key always requires its proof. So this
   * agent's own credential cut down to the Ed25519 proof is always refused.
   */
  async verify(
    credential: VouchCredential | Record<string, unknown> | string,
    opts?: AgentVerifyOptions
  ): Promise<VerifyOutcome> {
    const { publicKey, clockSkewSeconds, ...rest } = opts ?? {};
    const skew = clockSkewSeconds ?? 30;
    const rows = this.identity.additionalKeys ?? [];
    const ownMl = rows.find((row) => isMlDsaAlgorithm(row.alg))?.publicKey;
    const ownSlh = rows.find((row) => row.alg === SLHDSA128)?.publicKey;
    const options: VerifyOptions = { ...rest };
    // The grants in a chain that this agent issued are checked with the keys
    // it holds, so a grant of its own cut down to the Ed25519 proof is refused.
    // With a key given, the caller has said whose key to use: none is added.
    const asked = rest.mldsaKeyResolver;
    if (ownMl !== undefined && publicKey === undefined) {
      options.mldsaKeyResolver = (did) => (did === this.did ? ownMl : asked?.(did));
    }
    if (publicKey === undefined && issuerOf(credential) === this.did) {
      // Each key this agent holds is known, so its proof is required: a
      // credential of its own with the Ed25519 proof alone is refused.
      if (ownMl !== undefined) options.mldsaPublicKey ??= ownMl;
      if (ownSlh !== undefined) options.slhdsa128PublicKey ??= ownSlh;
      return Verifier.verify(credential, this.identity.publicKeyJwk, skew, options);
    }
    return verify(credential, publicKey, { ...options, clockSkewSeconds: skew });
  }

  /**
   * Persist this identity and return where it was saved. Saving it where it
   * is already saved changes nothing; a different identity saved under the
   * same DID is never replaced.
   */
  async save(
    store?: KeyStore,
    opts?: { password?: string; keyDir?: string }
  ): Promise<string> {
    const target =
      store ?? new EncryptedFileKeyStore({ password: opts?.password, keyDir: opts?.keyDir });
    const location = await target.save(this.identity);
    this.store = target;
    this.storedAt = location;
    return location;
  }
}

/**
 * The identity `store` holds for `did`, or null when it holds none. The file
 * found under the DID's name must name this DID: a copy of another identity,
 * or a different DID that maps to the same file name, is refused rather than
 * used.
 */
async function loadSaved(store: KeyStore, did: string): Promise<StoredIdentity | null> {
  // A store of the caller's own may throw a plain Error for a missing
  // identity (the stores of 3.0.0 did), so its list is asked first, as 3.0.0
  // asked it. The file store says IdentityNotFoundError itself.
  if (!(store instanceof EncryptedFileKeyStore) && !(await store.list()).includes(did)) return null;
  let saved: StoredIdentity;
  try {
    saved = await store.load(did);
  } catch (e) {
    if (e instanceof IdentityNotFoundError) return null;
    throw e;
  }
  if (saved.did !== did) {
    throw new IdentityError(`the keystore file for ${did} names a different identity`);
  }
  return saved;
}

function issuerOf(
  credential: VouchCredential | Record<string, unknown> | string
): string | null {
  try {
    const cred =
      typeof credential === 'string'
        ? (JSON.parse(credential) as Record<string, unknown>)
        : (credential as Record<string, unknown>);
    const issuer = cred.issuer;
    if (Array.isArray(issuer)) return (issuer[0] as string) ?? null;
    return (issuer as string) ?? null;
  } catch {
    return null;
  }
}

/**
 * Why an identity cannot sign post-quantum, and what to do. The command works
 * on key files, so an identity kept anywhere else is saved to one first. Each
 * way keeps the DID.
 */
function noPostQuantumKey(did: string, store: KeyStore | undefined): string {
  const command = `\`vouch init --did ${did} --add-post-quantum-key\``;
  const add =
    store instanceof EncryptedFileKeyStore
      ? `Add one to the saved identity with ${command} (set VOUCH_DIR when the keys are in another ` +
        'folder), then open it again with AgentIdentity.fromStore.'
      : `To keep this DID, save it to a key file with agent.save(), add one with ${command}, then ` +
        'open it again with AgentIdentity.fromStore.';
  return `${did} holds no post-quantum key, so it cannot sign with one. ${add} ` +
    'A new identity made with AgentIdentity.create() holds one from the start. Or sign with postQuantum: false.';
}

function publicJwkFromPrivate(privateKeyJwk: string): string {
  const priv = crypto.createPrivateKey({
    key: JSON.parse(privateKeyJwk) as crypto.JsonWebKey,
    format: 'jwk',
  });
  if (priv.asymmetricKeyType !== 'ed25519') throw new Error('not an Ed25519 private key');
  const pub = crypto.createPublicKey(priv);
  const jwk = pub.export({ format: 'jwk' });
  return JSON.stringify(jwk);
}
