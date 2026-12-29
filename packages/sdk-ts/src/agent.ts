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
import { MLDSA44_CRYPTOSUITE_ID, mldsaLevelOfSuite } from './data-integrity-hybrid';
import { ed25519KeyFromDidKey } from './did-resolve';
import { grantResourceProblem } from './grant-chain';
import { POST_QUANTUM_DEFAULTS, signsPostQuantum } from './pq-defaults';
import { callMcpTool, type McpCallOptions, type McpClient } from './mcp-call';
import {
  heartbeat as makeHeartbeat,
  livePassOf,
  startHeartbeats as startBeats,
  stopHeartbeats as stopBeats,
  type HeartbeatTarget,
} from './heartbeat';
import { grantFor, signChecked } from './operator-grant';
import { Signer, generateIdentity, makesNoKeyOfItsOwn } from './signer';
import type { VerifyOutcome, SignOptions } from './types';
import type { VouchCredential } from './vc';
import { Verifier, verify, type VerifyOptions } from './verifier';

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
  /** The DID of the agent the grant is for. */
  to?: string;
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
    if (!kept) {
      // eslint-disable-next-line no-console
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
   * Rehydrate an AgentIdentity from stored keys (no new identity is minted).
   *
   * The keys must belong together: a `publicKeyJwk`, when given, must be the
   * public half of `privateKeyJwk`, and a did:key DID must name that same key
   * (a did:web DID names a document, so it cannot be checked offline).
   *
   * @throws IdentityError the key is not an Ed25519 private key, or the public
   *   key or the did:key does not belong to it.
   */
  static load(
    privateKeyJwk: string,
    did: string,
    opts?: {
      publicKeyJwk?: string;
      defaultExpirySeconds?: number;
      allowKeyExport?: boolean;
    }
  ): AgentIdentity {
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
   */
  startHeartbeats(
    to: HeartbeatTarget,
    opts?: { every?: number; onProblem?: (problem: string) => void },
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
    return (await grantFor(this.signerInstance, opts?.parentCredential)).sign(this.signerInstance, opts);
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
    const under = await grantFor(this.signerInstance, opts.parentCredential);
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
