/**
 * The `AgentIdentity` wrapper: one object that holds an identity and signs/verifies.
 *
 * `AgentIdentity` and `Agent` are two names for the same class. `Agent` is the
 * older name and keeps working everywhere, with no warning.
 *
 * ```typescript
 * const agent = await AgentIdentity.create('agent.example');
 * const signed = await agent.sign({
 *   action: 'read', target: 'did:web:files', resource: 'https://files/x',
 * });
 * const { isValid, passport } = await agent.verify(signed);
 * agent.did; agent.publicKeyJwk;
 * ```
 *
 * Construction is via the async `Agent.create` factory (key generation and
 * persistence are async). With a `domain` the identity is `did:web:<domain>`;
 * without one it is a self-certifying `did:key`.
 *
 * Storage is secure by default: a minted identity is persisted to the best
 * available store (or the caller is warned that it is memory-only). The raw
 * private key is not handed back unless `allowKeyExport: true` is set; signing
 * always works through the Agent.
 *
 * Post-quantum proofs (`agent.signer.signHybrid`) are made with the ML-DSA-44
 * key the identity holds, so verifiers that know the identity can check them. A
 * new identity holds one from the start, and it is saved with the identity. An
 * identity loaded without one says how to get one.
 */

import * as crypto from 'crypto';

import {
  EncryptedFileKeyStore,
  IdentityError,
  IdentityExistsError,
  IdentityNotFoundError,
  KeyStore,
  MLDSA44,
  MLDSA44_KEY_ID,
  NoVaultError,
  openKeystore,
  SLHDSA128,
  StoredIdentity,
  type StoredKey,
} from './keystore';
import { DID_ENV, PASSPHRASE_ENV, didKeyFor, keySpec, loadPrivateKey } from './keysource';
import { generateMLDSA44KeyPair, isMlDsaCryptosuite, SLHDSA128_CRYPTOSUITE_ID } from './data-integrity-hybrid';
import { ed25519KeyFromDidKey } from './did-resolve';
import { grantChain, grantResourceProblem } from './grant-chain';
import { encodeMLDSA44Public } from './multikey';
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
import { grantFor, grantedIntent, signChecked } from './operator-grant';
import { vouchDebug } from './debug';
import { Signer, generateIdentity, makesNoKeyOfItsOwn } from './signer';
import type { CredentialVerificationResult, SignOptions } from './types';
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
}

/** Options for {@link Agent.delegate}. */
export interface AgentDelegateOptions {
  action: string;
  target: string;
  resource: string;
  /** The DID of the agent the grant is for. */
  to?: string;
  /** The most one action under the grant may spend. */
  maxSpend?: number;
  validSeconds?: number;
  reputationScore?: number;
  /** The grant (or grant chain) this agent holds, to pass on part of it. */
  parentCredential?: VouchCredential | VouchCredential[];
}

/** A grant, or a grant chain (root first). */
type ParentCredential = VouchCredential | VouchCredential[];

/** One call signed with {@link Agent.signCall}: send it as it is; `guard.checkCall` decides it. */
export interface SignedCall {
  action: string;
  arguments: Record<string, unknown>;
  credential: VouchCredential;
}

/**
 * The grant chain each identity works under (root first), when it was made by
 * `helper` or as a replica. Kept here so no one can change it on the object.
 */
const heldChains = new WeakMap<Agent, VouchCredential[]>();

/**
 * Let `agent` work under `chain` (root first) from now on: its `sign`,
 * `signCall` and `helper` need no `parentCredential`. For `issueReplicaIdentity`.
 *
 * @internal
 */
export function holdChain(agent: Agent, chain: VouchCredential[]): void {
  heldChains.set(agent, [...chain]);
}

/**
 * The chain `agent` works under, when it was made with one.
 *
 * @internal
 */
export function heldChainOf(agent: Agent): VouchCredential[] | undefined {
  const held = heldChains.get(agent);
  return held === undefined ? undefined : [...held];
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

/** Options for {@link Agent.verify}: every option of `verify()` is accepted. */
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
 * console.log(result.isValid); // true
 * ```
 */
export class Agent {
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
  }

  /**
   * Mint a fresh identity and (by default) persist it securely.
   *
   * When the store already holds the identity for this domain, that identity
   * is loaded and kept, as `vouch init` keeps an existing identity: running
   * the same program twice signs with the same key.
   */
  static async create(domain?: string, opts?: AgentCreateOptions): Promise<Agent> {
    const persist = opts?.persist ?? true;
    const resolved =
      opts?.store !== undefined ? opts.store : persist ? openKeystore(opts?.password) : null;
    if (domain && persist && resolved) {
      const did = `did:web:${domain}`;
      const saved = await loadSaved(resolved, did);
      if (saved) return Agent.fromSaved(saved, resolved, opts);
    }

    const gen = await generateIdentity(domain);
    const did = gen.did ?? `did:key:${gen.publicKeyMultikey}`;
    // The identity holds its post-quantum key from the start, so it is saved with it.
    const made = generateMLDSA44KeyPair();
    const identity: StoredIdentity = {
      privateKeyJwk: gen.privateKeyJwk,
      publicKeyJwk: gen.publicKeyJwk,
      did,
      additionalKeys: [
        { id: MLDSA44_KEY_ID, alg: MLDSA44, publicKey: encodeMLDSA44Public(made.publicKey), privateKey: made.secretKey },
      ],
    };
    const agent = new Agent(identity, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? false);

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
          return Agent.fromSaved(winner, resolved, opts);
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

  /** An Agent for an identity already saved in `store`. */
  private static async fromSaved(
    saved: StoredIdentity,
    store: KeyStore,
    opts?: AgentCreateOptions
  ): Promise<Agent> {
    const agent = new Agent(saved, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? false);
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
  static load(): Promise<Agent>;
  static load(
    privateKeyJwk: string,
    did: string,
    opts?: {
      publicKeyJwk?: string;
      defaultExpirySeconds?: number;
      allowKeyExport?: boolean;
    }
  ): Agent;
  static load(
    privateKeyJwk?: string,
    did?: string,
    opts?: {
      publicKeyJwk?: string;
      defaultExpirySeconds?: number;
      allowKeyExport?: boolean;
    }
  ): Agent | Promise<Agent> {
    if (privateKeyJwk === undefined) {
      if (did !== undefined || opts !== undefined) {
        return Promise.reject(new TypeError('Agent.load: a DID or options need the private key with them'));
      }
      return Agent.loadSaved();
    }
    if (did === undefined) throw new TypeError('Agent.load: a private key needs its DID');
    let derived: string;
    try {
      derived = publicJwkFromPrivate(privateKeyJwk);
    } catch {
      throw new IdentityError('Agent.load: the private key is not an Ed25519 private JWK');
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
        throw new IdentityError('Agent.load: the public key does not belong to the private key');
      }
    }
    if (typeof did !== 'string' || !did.startsWith('did:')) {
      throw new IdentityError('Agent.load: the DID is not a DID');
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
        throw new IdentityError(`Agent.load: ${did} does not name this private key`);
      }
    }
    const publicKeyJwk = opts?.publicKeyJwk ?? derived;
    const identity: StoredIdentity = { privateKeyJwk, publicKeyJwk, did };
    return new Agent(identity, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? true);
  }

  /** `load()` with no arguments: `VOUCH_KEY`, else the saved identity. */
  private static async loadSaved(): Promise<Agent> {
    const spec = keySpec(process.env);
    if (spec !== null && spec.kind === 'ephemeral') {
      throw new IdentityError(
        'VOUCH_KEY=ephemeral names no saved identity: make one with AgentIdentity.create(undefined, { persist: false })'
      );
    }
    if (spec !== null) {
      const key = loadPrivateKey(spec);
      const did = (process.env[DID_ENV] ?? '').trim() || key.did || didKeyFor(key.privateKeyJwk);
      const opened = Agent.load(key.privateKeyJwk, did, { allowKeyExport: false });
      if (key.mldsa44 === undefined) return opened;
      const extra: StoredKey = {
        id: MLDSA44_KEY_ID,
        alg: MLDSA44,
        publicKey: encodeMLDSA44Public(key.mldsa44.publicKey),
        privateKey: key.mldsa44.secretKey,
      };
      return new Agent({ ...opened.identity, additionalKeys: [extra] }, undefined, false);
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
    return Agent.fromStore(wanted, store, { allowKeyExport: false });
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
  ): Promise<Agent> {
    const identity = await store.load(did);
    if (identity.did !== did) {
      throw new IdentityError(`the store's entry for ${did} names a different identity`);
    }
    const agent = new Agent(identity, opts?.defaultExpirySeconds, opts?.allowKeyExport ?? false);
    agent.store = store;
    return agent;
  }

  get did(): string {
    return this.identity.did;
  }

  get publicKeyJwk(): string {
    return this.identity.publicKeyJwk;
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
   * @throws Error `to` names this agent, or another vitals service than the
   *   first call named (call `stopHeartbeats()` first to move).
   */
  heartbeat(opts: { to: string | string[]; retry?: boolean }): Promise<Record<string, unknown>> {
    return makeHeartbeat(this, opts);
  }

  /**
   * Send a heartbeat to `to` now and then every `every` seconds (60 by
   * default), until `stopHeartbeats()`. `agent.livePass` is the latest live
   * pass. `onProblem` hears each refusal or failed send in plain words.
   * With `card`, a job card counted at that vitals service, `jobPass()` and
   * `sessionProof()` give what each call under the card needs.
   */
  startHeartbeats(
    to: HeartbeatTarget,
    opts?: { every?: number; onProblem?: (problem: string) => void; card?: Record<string, unknown> },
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
   * agent's session key, which a call under a card counted at a vitals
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
        `Access to ${what} is disabled for this Agent. The private key is meant ` +
        'to stay inside the Agent and sign on your behalf. If you really need the ' +
        'raw key, create the Agent with allowKeyExport: true.'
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
   * The grant (chain) a call is signed under: the one given, else the chain
   * this identity was made with (by {@link helper} or as a replica), else
   * none (then `VOUCH_GRANT`).
   */
  private under(given: ParentCredential | undefined): ParentCredential | undefined {
    return given ?? heldChains.get(this);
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
   * const card = await owner.jobCard('Look up 20 customers', { to: lead.did, tools, target: 'shop', store, approve: () => true });
   * const guard = new Guard(policyFromObject({
   *   version: 1, target: 'shop', trust: { roots: [owner.did] },
   *   rules: [{ did: '*', allow: [{ action: 'crm_lookup', resource: '**' }] }],
   * }), { jobStore: store, audit: false });
   * const helper = await lead.helper({ actions: ['crm_lookup'], parentCredential: card });
   * const second = await lead.helper({ actions: ['crm_lookup'] }); // the lead keeps the card
   * const request = await helper.signCall('crm_lookup', { customer_id: 'C1' });
   * console.log((await guard.checkCall(request)).allowed); // true
   * ```
   */
  async helper(opts: { actions: string[]; parentCredential?: ParentCredential }): Promise<Agent> {
    const actions = (opts as { actions?: unknown } | undefined)?.actions;
    if (
      !Array.isArray(actions) ||
      actions.length === 0 ||
      actions.some((name) => typeof name !== 'string' || name === '')
    ) {
      throw new Error('actions must be a list of tool names, such as ["crm_lookup"]');
    }
    const chain = await this.heldChain(opts.parentCredential);
    const rootPolicy = (chain[0]?.credentialSubject as { intent?: { policy?: unknown } } | undefined)?.intent
      ?.policy;
    if (typeof rootPolicy !== 'object' || rootPolicy === null || !('job' in rootPolicy)) {
      throw new Error(
        'this agent holds no job card: the first grant of its chain is not one. ' +
          'A helper is made under a job card (vouch job, or owner.jobCard(...))',
      );
    }
    const own = grantedIntent(chain);
    const made = await Agent.create(undefined, { persist: false });
    const intent = {
      action: [...new Set(actions as string[])].sort(),
      target: own.target,
      resource: own.resource,
      delegatee: made.did,
    };
    const grant = await signChecked(
      this.signerInstance,
      { intent: intent as never, parentCredential: chain },
      chain,
    );
    heldChains.set(made, grantChain(chain, grant));
    this.keep(chain, opts.parentCredential);
    return made;
  }

  /** Remember the card given once, so later calls need no `parentCredential`. */
  private keep(chain: VouchCredential[], given: ParentCredential | undefined): void {
    if (given !== undefined && !heldChains.has(this)) heldChains.set(this, [...chain]);
  }

  /**
   * Sign one tool call under the job card this agent holds. `args` are the
   * tool's arguments; `target` is the guard's target (left out, it is the
   * card's). What comes back is the signed call, `{action, arguments,
   * credential}`: send it to the tool's server as it is, which checks it with
   * `guard.checkCall(request)` and then runs the tool with exactly these
   * arguments. The card is found as {@link helper} finds it.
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
   * const card = await owner.jobCard('Look up 20 customers', { to: lead.did, tools, target: 'shop', store, approve: () => true });
   * const guard = new Guard(policyFromObject({
   *   version: 1, target: 'shop', trust: { roots: [owner.did] },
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
    opts: { target?: string; parentCredential?: ParentCredential } = {},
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
    const credential = await this.sign({ intent: intent as never, parentCredential: chain });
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
   *   to: agent.did,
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
      to: string;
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
    const request: JobSuggestRequest = { prompt, tools: opts.tools };
    if (opts.contacts !== undefined) request.contacts = opts.contacts;
    if (opts.workspace !== undefined) request.workspace = opts.workspace;
    if (opts.policy !== undefined) {
      request.policy = opts.policy;
      request.agentDid = opts.to;
      request.target = opts.target;
    }
    const body =
      opts.suggest === undefined
        ? suggestJobCard(request).body
        : reviewJobCard(await opts.suggest(request), request).body;
    if (opts.endsIn !== undefined) body.endsIn = opts.endsIn;
    const labels: Record<string, string> = {};
    for (const tool of opts.tools) if (tool.label) labels[tool.name] = tool.label;
    const screen = showJobCard({ body, agentDid: opts.to, labels, fence: 'off', keyLocked: opts.keyLocked ?? false });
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
    if (opts.to) intent.delegatee = opts.to;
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
          },
          under.parent,
        ),
      );
    } catch (error) {
      throw under.refusal(error);
    }
  }

  /**
   * Verify a credential. Uses this agent's own key for its own credentials,
   * and the post-quantum keys it holds for the post-quantum proofs they carry,
   * otherwise resolves by DID (did:key) or uses an explicit key.
   */
  async verify(
    credential: VouchCredential | Record<string, unknown> | string,
    opts?: AgentVerifyOptions
  ): Promise<CredentialVerificationResult> {
    const { publicKey, clockSkewSeconds, ...rest } = opts ?? {};
    const skew = clockSkewSeconds ?? 30;
    if (publicKey === undefined && issuerOf(credential) === this.did) {
      // A key that is handed over makes its proof required, so only for the
      // proofs the credential carries.
      const carried = suitesOf(credential);
      const held = (alg: string) => this.identity.additionalKeys?.find((row) => row.alg === alg)?.publicKey;
      const own: VerifyOptions = { ...rest };
      if (carried.some(isMlDsaCryptosuite)) own.mldsa44PublicKey ??= held(MLDSA44);
      if (carried.includes(SLHDSA128_CRYPTOSUITE_ID)) own.slhdsa128PublicKey ??= held(SLHDSA128);
      return Verifier.verify(credential, this.identity.publicKeyJwk, skew, own);
    }
    return verify(credential, publicKey, { ...rest, clockSkewSeconds: skew });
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
 * Another name for {@link Agent}, and the clearer one: it holds an identity and
 * signs with it. It is the same class, not a copy, so `instanceof`, saved keys
 * and every method and option are the same under both names.
 *
 * @example
 * ```ts
 * import { AgentIdentity } from '@vouch-protocol-official/sdk';
 *
 * const me = await AgentIdentity.create(undefined, { persist: false });
 * const credential = await me.sign({
 *   intent: { action: 'read', target: 'reports-api', resource: 'reports/q3' },
 * });
 * ```
 */
export const AgentIdentity = Agent;
/** Another name for {@link Agent}: the same class. */
export type AgentIdentity = Agent;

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

/** The cryptosuites a credential's proofs name, as far as it can be read. The verifier judges the proofs. */
function suitesOf(credential: VouchCredential | Record<string, unknown> | string): string[] {
  try {
    const cred = (typeof credential === 'string' ? JSON.parse(credential) : credential) as Record<string, unknown>;
    const proofs = Array.isArray(cred.proof) ? cred.proof : [cred.proof];
    return proofs
      .map((proof) => (proof as { cryptosuite?: unknown } | null | undefined)?.cryptosuite)
      .filter((suite): suite is string => typeof suite === 'string');
  } catch {
    return [];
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
        'folder), then open it again with Agent.fromStore.'
      : `To keep this DID, save it to a key file with agent.save(), add one with ${command}, then ` +
        'open it again with Agent.fromStore.';
  return `${did} holds no post-quantum key, so it cannot sign with one. ${add} ` +
    'A new identity made with Agent.create() holds one from the start.';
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
