/**
 * DID revocation registry: which DIDs are revoked, from a store of your own and
 * from the list a domain publishes at `/.well-known/did-revocations.json`.
 * Mirrors vouch/status/registry.py (there is no Redis store here).
 *
 * A guard asks one through `GuardOptions.revocationRegistry`.
 */

import { parseDidWeb } from './did-resolve';
import { parseDidWebvh } from './did-webvh';
import { isJsonInteger, isJsonObject, nestingTooDeep, parsePyJson, PY_INT_MAX_DIGITS } from './pycompat';
import { safeFetchBytes, SafeFetchError } from './safe-fetch';

/**
 * Revocation status could not be established. Treat the DID as refused.
 *
 * @example
 * ```ts
 * import { HTTPRevocationStore, RevocationUnavailable } from '@vouch-protocol-official/sdk';
 *
 * const store = new HTTPRevocationStore();
 * await store.isRevoked('did:web:').catch((error) => {
 *   console.log(error instanceof RevocationUnavailable); // true: treat the DID as refused
 * });
 * ```
 */
export class RevocationUnavailable extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RevocationUnavailable';
  }
}

/** One key revocation. Times are seconds since 1970. */
export interface RevocationRecord {
  did: string;
  revokedAt: number;
  reason: string;
  revokedBy?: string | null;
  /** The second from which it counts. */
  effectiveFrom?: number | null;
}

/** A store of revocations. `isRevoked` throws when it cannot answer. */
export interface RevocationStore {
  addRevocation(record: RevocationRecord): Promise<void>;
  isRevoked(did: string): boolean | Promise<boolean>;
  getRevocation(did: string): Promise<RevocationRecord | undefined>;
  listRevocations(): Promise<RevocationRecord[]>;
  removeRevocation(did: string): Promise<boolean>;
}

function inEffect(record: RevocationRecord): boolean {
  return record.effectiveFrom === undefined || record.effectiveFrom === null || Date.now() / 1000 >= record.effectiveFrom;
}

/**
 * Revocations kept in memory.
 *
 * @example
 * ```ts
 * import { MemoryRevocationStore } from '@vouch-protocol-official/sdk';
 *
 * const store = new MemoryRevocationStore();
 * await store.addRevocation({ did: 'did:web:old.example.com', revokedAt: 1766000000, reason: 'key lost' });
 * console.log(await store.isRevoked('did:web:old.example.com')); // true
 * ```
 */
export class MemoryRevocationStore implements RevocationStore {
  private readonly records = new Map<string, RevocationRecord>();

  async addRevocation(record: RevocationRecord): Promise<void> {
    this.records.set(record.did, { ...record });
  }

  async isRevoked(did: string): Promise<boolean> {
    const record = this.records.get(did);
    return record !== undefined && inEffect(record);
  }

  async getRevocation(did: string): Promise<RevocationRecord | undefined> {
    return this.records.get(did);
  }

  async listRevocations(): Promise<RevocationRecord[]> {
    return [...this.records.values()];
  }

  async removeRevocation(did: string): Promise<boolean> {
    return this.records.delete(did);
  }
}

/** The body of a 200 answer, or null for 404. */
export type RegistryTransport = (url: string, timeoutMs: number, maxBytes: number) => Promise<Uint8Array | null>;

const MAX_REGISTRY_BYTES = 1024 * 1024;
const MAX_REGISTRY_DEPTH = 64;
const MAX_CACHED_DOMAINS = 1024;

const safeTransport: RegistryTransport = async (url, timeoutMs, maxBytes) => {
  try {
    return await safeFetchBytes(url, { timeoutMs, maxBytes, accept: 'application/json' });
  } catch (error) {
    // A 404 is the domain saying it publishes no revocations.
    if (error instanceof SafeFetchError && error.status === 404) return null;
    throw error;
  }
};

/**
 * The records in a did-revocations.json body. Anything malformed throws, and so
 * does a member named twice, or a number JSON does not have.
 */
function parseRegistry(body: Uint8Array): RevocationRecord[] {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
  if (nestingTooDeep(text, MAX_REGISTRY_DEPTH)) throw new Error('nested too deeply');
  const data = parsePyJson(text, { uniqueMembers: true, maxIntDigits: PY_INT_MAX_DIGITS });
  if (!isJsonObject(data) || !Array.isArray(data.revocations)) {
    throw new Error('revocation list must be an object with a revocations array');
  }
  return data.revocations.map((item: unknown): RevocationRecord => {
    if (!isJsonObject(item)) throw new Error('a revocation record is a JSON object');
    const { did, reason, revoked_at: at, revoked_by: by = null, effective_from: from = null } = item;
    if (typeof did !== 'string' || !did) throw new Error('did must be a non-empty string');
    if (!isJsonInteger(at)) throw new Error('revoked_at must be an integer');
    if (typeof reason !== 'string') throw new Error('reason must be a string');
    if (by !== null && typeof by !== 'string') throw new Error('revoked_by must be a string');
    if (from !== null && !isJsonInteger(from)) throw new Error('effective_from must be an integer');
    return { did, reason, revokedAt: Number(at), revokedBy: by, effectiveFrom: from === null ? null : Number(from) };
  });
}

/** `host[:port]` for a did:web or did:webvh DID, null for any other method. */
function authorityOf(did: string): string | null {
  if (typeof did !== 'string') return null;
  const webvh = did.startsWith('did:webvh:');
  if (!webvh && !did.startsWith('did:web:')) return null;
  try {
    const { host, port } = webvh ? parseDidWebvh(did) : parseDidWeb(did);
    return port === null ? host : `${host}:${port}`;
  } catch {
    throw new RevocationUnavailable(`not a well-formed ${webvh ? 'did:webvh' : 'did:web'} identifier`);
  }
}

export interface HTTPRevocationStoreOptions {
  /** Seconds a fetched list is reused (default 300). */
  cacheTtl?: number;
  /** The most seconds one whole fetch may take (default 10). */
  httpTimeout?: number;
  /** Replaces the SDK's safe fetch (tests). */
  transport?: RegistryTransport;
  /** The largest list accepted (default 1 MiB). */
  maxBytes?: number;
}

/**
 * The list each domain publishes. A 404 means the domain revokes nothing. Any
 * other failure, and any malformed list, throws {@link RevocationUnavailable},
 * and failures are never cached.
 *
 * @example
 * ```ts
 * import { HTTPRevocationStore } from '@vouch-protocol-official/sdk';
 *
 * const store = new HTTPRevocationStore({ cacheTtl: 60 });
 * // Only did:web and did:webvh publish a list, so this fetches nothing.
 * console.log(await store.isRevoked('did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd')); // false
 * ```
 */
export class HTTPRevocationStore implements RevocationStore {
  private readonly cache = new Map<string, { records: RevocationRecord[]; at: number }>();
  private readonly inflight = new Map<string, Promise<RevocationRecord[]>>();
  private readonly cacheTtl: number;
  private readonly timeout: number;
  private readonly transport: RegistryTransport;
  private readonly maxBytes: number;

  constructor(options: HTTPRevocationStoreOptions = {}) {
    this.cacheTtl = options.cacheTtl ?? 300;
    this.timeout = options.httpTimeout ?? 10;
    this.transport = options.transport ?? safeTransport;
    this.maxBytes = options.maxBytes ?? MAX_REGISTRY_BYTES;
  }

  private async fetched(authority: string): Promise<RevocationRecord[]> {
    let body: Uint8Array | null;
    try {
      body = await this.transport(
        `https://${authority}/.well-known/did-revocations.json`,
        this.timeout * 1000,
        this.maxBytes,
      );
    } catch {
      throw new RevocationUnavailable('revocation list could not be fetched');
    }
    if (body === null) return [];
    if (!(body instanceof Uint8Array) || body.length > this.maxBytes) {
      throw new RevocationUnavailable('revocation list could not be fetched');
    }
    try {
      return parseRegistry(body);
    } catch {
      throw new RevocationUnavailable('revocation list is malformed');
    }
  }

  private records(authority: string): Promise<RevocationRecord[]> {
    const cached = this.cache.get(authority);
    if (cached && performance.now() - cached.at < this.cacheTtl * 1000) return Promise.resolve(cached.records);
    // One fetch per domain at a time: later callers wait for it.
    let shared = this.inflight.get(authority);
    if (!shared) {
      shared = this.fetched(authority)
        .then((records) => {
          if (!this.cache.has(authority) && this.cache.size >= MAX_CACHED_DOMAINS) {
            this.cache.delete(this.cache.keys().next().value as string);
          }
          this.cache.delete(authority);
          this.cache.set(authority, { records, at: performance.now() });
          return records;
        })
        .finally(() => this.inflight.delete(authority));
      this.inflight.set(authority, shared);
    }
    return shared;
  }

  /** False for a DID of any other method than did:web and did:webvh. */
  async isRevoked(did: string): Promise<boolean> {
    const authority = authorityOf(did);
    if (authority === null) return false;
    return (await this.records(authority)).some((r) => r.did === did && inEffect(r));
  }

  async addRevocation(): Promise<void> {
    throw new Error('HTTP revocation store is read-only');
  }

  async getRevocation(did: string): Promise<RevocationRecord | undefined> {
    let authority: string | null;
    try {
      authority = authorityOf(did);
    } catch {
      return undefined;
    }
    return authority === null ? undefined : this.cache.get(authority)?.records.find((r) => r.did === did);
  }

  async listRevocations(): Promise<RevocationRecord[]> {
    return [...this.cache.values()].flatMap((entry) => entry.records);
  }

  async removeRevocation(): Promise<boolean> {
    throw new Error('HTTP revocation store is read-only');
  }
}

async function yesOrNo(store: RevocationStore, did: string): Promise<boolean> {
  const answer: unknown = await store.isRevoked(did);
  if (answer === true || answer === false) return answer;
  throw new RevocationUnavailable('a revocation store answered neither True nor False');
}

/**
 * A store of your own (revoke here) plus the lists domains publish.
 *
 * @example
 * ```ts
 * import { RevocationRegistry } from '@vouch-protocol-official/sdk';
 *
 * const registry = new RevocationRegistry({ checkRemote: false });
 * await registry.revoke('did:web:lost-laptop.example.com', 'device lost');
 * console.log(await registry.isRevoked('did:web:lost-laptop.example.com')); // true
 * ```
 */
export class RevocationRegistry {
  private readonly local: RevocationStore;
  private readonly remote: RevocationStore | undefined;

  constructor(options: { localStore?: RevocationStore; checkRemote?: boolean; remoteCacheTtl?: number } = {}) {
    this.local = options.localStore ?? new MemoryRevocationStore();
    this.remote =
      (options.checkRemote ?? true) ? new HTTPRevocationStore({ cacheTtl: options.remoteCacheTtl }) : undefined;
  }

  /** Revoke a DID in the local store. */
  async revoke(
    did: string,
    reason: string,
    options: { revokedBy?: string; effectiveFrom?: number } = {},
  ): Promise<RevocationRecord> {
    const record: RevocationRecord = {
      did,
      reason,
      revokedAt: Math.floor(Date.now() / 1000),
      revokedBy: options.revokedBy ?? null,
      effectiveFrom: options.effectiveFrom ?? null,
    };
    await this.local.addRevocation(record);
    return record;
  }

  /**
   * True when the local store or the DID's domain lists it.
   *
   * @throws RevocationUnavailable a store or the domain's list could not answer.
   */
  async isRevoked(did: string): Promise<boolean> {
    if (await yesOrNo(this.local, did)) return true;
    return this.remote ? yesOrNo(this.remote, did) : false;
  }

  async getRevocation(did: string): Promise<RevocationRecord | undefined> {
    return (await this.local.getRevocation(did)) ?? (await this.remote?.getRevocation(did));
  }

  /** Remove a local revocation. False when there was none. */
  async reinstate(did: string): Promise<boolean> {
    return this.local.removeRevocation(did);
  }

  async listLocalRevocations(): Promise<RevocationRecord[]> {
    return this.local.listRevocations();
  }

  /** The local revocations, as `/.well-known/did-revocations.json` holds them. */
  async exportForWellknown(): Promise<{ revocations: Array<Record<string, unknown>>; updated_at: number }> {
    const records = await this.local.listRevocations();
    return {
      revocations: records.map((r) => ({
        did: r.did,
        revoked_at: r.revokedAt,
        reason: r.reason,
        revoked_by: r.revokedBy ?? null,
        effective_from: r.effectiveFrom ?? null,
      })),
      updated_at: Math.floor(Date.now() / 1000),
    };
  }
}
