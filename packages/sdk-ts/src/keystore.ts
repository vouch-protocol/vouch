/**
 * Where a minted identity is saved, so it is not lost when the process exits.
 *
 * A freshly generated identity (DID, private key, public key) lives only in
 * memory until something persists it. This module gives a small, uniform
 * `KeyStore` interface and two backends:
 *
 *   - `MemoryKeyStore`        in-process only (explicitly ephemeral)
 *   - `EncryptedFileKeyStore` the identity files in ~/.vouch/keys, in the same
 *                             layout `vouch init` (Python `KeyManager`) writes,
 *                             with the private keys sealed under a passphrase
 *                             (scrypt + ChaCha20-Poly1305)
 *
 * Because the layout is shared, the TypeScript store opens identities made by
 * `vouch init`, and `vouch init`, `vouch sidecar` and the Go sidecar open the
 * ones this store makes. Files from earlier releases of this store, which used
 * their own layout, still open.
 *
 * The Python keystore takes an operating-system lock while it changes an
 * identity file. Node has no portable way to take that lock, so this store
 * never changes a saved file: it creates new identity files, and it refuses to
 * replace one that exists.
 *
 * `resolveDefaultStore()` picks the best available backend. The store keeps the
 * private key sealed; it is only returned to a caller on an explicit `load`.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { getMlDsa44, postQuantumAvailable } from './data-integrity-hybrid';
import { decode as decodeMultikey } from './multikey';
import { isJsonObject, pyB64Decode, pyB64Encode, pyJsonDumps, pyTruthy } from './pycompat';

/** The algorithm name of an identity's post-quantum key. */
export const MLDSA44 = 'ML-DSA-44';
/** The DID slot of an identity's post-quantum key, next to the Ed25519 "#key-1". */
export const MLDSA44_KEY_ID = '#key-2';
const MLDSA44_PUBLIC_KEY_SIZE = 1312;
const MLDSA44_SECRET_KEY_SIZE = 2560;

// The scrypt settings `vouch init` uses.
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

/** One further signing key of an identity, saved next to its Ed25519 key. */
export interface StoredKey {
  /** The key's slot on the identity's DID, such as "#key-2". */
  id: string;
  /** The algorithm, such as "ML-DSA-44". */
  alg: string;
  /** The public key as a Multikey string. */
  publicKey: string;
  /** The raw private key bytes. */
  privateKey: Uint8Array;
}

/** A stored agent identity. */
export interface StoredIdentity {
  privateKeyJwk: string;
  publicKeyJwk: string;
  did: string;
  /** Further keys of the identity, such as its ML-DSA-44 key in "#key-2". */
  additionalKeys?: StoredKey[];
  /**
   * Rows of key types this release does not know, kept as they were read so
   * that saving the identity again carries them through.
   */
  otherKeys?: Record<string, unknown>[];
}

/** A place identities can be saved to and loaded from. */
export interface KeyStore {
  readonly name: string;
  /** Persist an identity. Resolves to a human-readable location string. */
  save(identity: StoredIdentity): Promise<string>;
  /** Load a previously saved identity by DID. */
  load(did: string): Promise<StoredIdentity>;
  /** List the DIDs this store holds. */
  list(): Promise<string[]>;
  /** Remove a stored identity. */
  delete(did: string): Promise<void>;
}

// ---------------------------------------------------------------------------
// Errors (the same kinds the Python keystore raises)
// ---------------------------------------------------------------------------

/** A saved identity cannot be used as it is. */
export class IdentityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** The identity is locked with a passphrase and none was given. */
export class IdentityLockedError extends IdentityError {}

/** The passphrase does not open the identity, or one was given for an unlocked file. */
export class WrongPasswordError extends IdentityError {}

/** The identity file was altered or is broken. Nothing is replaced on its own. */
export class IdentityDamagedError extends IdentityError {}

/** An identity file is already saved under this name. */
export class IdentityExistsError extends IdentityError {}

/** No identity is saved for this DID. */
export class IdentityNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IdentityNotFoundError';
  }
}

function damaged(what: string): IdentityDamagedError {
  return new IdentityDamagedError(`identity file is damaged: ${what}`);
}

// ---------------------------------------------------------------------------
// In-memory store
// ---------------------------------------------------------------------------

/** In-process store. Explicitly ephemeral: nothing survives the process. */
export class MemoryKeyStore implements KeyStore {
  readonly name = 'memory';
  private items = new Map<string, StoredIdentity>();

  async save(identity: StoredIdentity): Promise<string> {
    if (!identity.did) throw new Error('Cannot store an identity without a DID');
    this.items.set(identity.did, identity);
    return 'memory (not persisted)';
  }

  async load(did: string): Promise<StoredIdentity> {
    const found = this.items.get(did);
    if (!found) throw new Error(`Identity ${did} not in memory store`);
    return found;
  }

  async list(): Promise<string[]> {
    return [...this.items.keys()];
  }

  async delete(did: string): Promise<void> {
    this.items.delete(did);
  }
}

// ---------------------------------------------------------------------------
// Reading JSON members the way Python's dict access does
// ---------------------------------------------------------------------------

function has(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/** `obj.get(key)`: the member, or undefined when it is absent. */
function get(obj: Record<string, unknown>, key: string): unknown {
  return has(obj, key) ? obj[key] : undefined;
}

/** `obj[key]`: the member, failing when `obj` is not an object or lacks it. */
function member(obj: unknown, key: string): unknown {
  if (!isJsonObject(obj) || !has(obj, key)) throw new Error(`no ${key}`);
  return obj[key];
}

/** True for a file without key lists: no "v", or "v" exactly the number 1. */
function isVersionOne(data: Record<string, unknown>): boolean {
  const version = has(data, 'v') ? data.v : 1;
  return typeof version === 'number' && version === 1;
}

/** Python's `json.dumps(..., sort_keys=True, separators=(",", ":"))`. */
function rowBinding(did: unknown, keyId: string, alg: string, publicKey: string): Buffer {
  return Buffer.from(
    pyJsonDumps(
      { did, id: keyId, alg, public_key: publicKey },
      { sortKeys: true, separators: [',', ':'] }
    ),
    'utf8'
  );
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function sameText(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305, laid out as Python's `cryptography` lays it out: the
// ciphertext followed by the 16-byte tag.
// ---------------------------------------------------------------------------

function seal(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Buffer {
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  if (aad) cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function open(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array, aad?: Uint8Array): Buffer {
  if (nonce.length !== 12) throw new Error('nonce must be 12 bytes');
  if (sealed.length < 16) throw new Error('ciphertext is too short');
  const body = sealed.subarray(0, sealed.length - 16);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  if (aad) decipher.setAAD(aad, { plaintextLength: body.length });
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

function deriveKey(password: string, salt: Uint8Array, n: unknown, r: unknown, p: unknown): Buffer {
  for (const value of [n, r, p]) {
    if (typeof value !== 'number' || !Number.isInteger(value)) {
      throw new Error('scrypt settings must be whole numbers');
    }
  }
  return crypto.scryptSync(password, salt, 32, { N: n as number, r: r as number, p: p as number });
}

// ---------------------------------------------------------------------------
// The post-quantum key
// ---------------------------------------------------------------------------

/**
 * Check that a saved key is whole and that its two halves belong together.
 *
 * The private key starts with the public key's seed (rho, bytes 0 to 31) and
 * holds the public key's hash (tr, bytes 64 to 127, SHAKE-256 of the public
 * key), so both are compared first; that needs no post-quantum package. Then
 * a probe is signed with the private key and verified with the public key,
 * which needs `@noble/post-quantum`; when it is missing that step is skipped.
 *
 * @throws IdentityDamagedError the key is the wrong size, or its public half
 *   does not belong to its private half.
 */
export function checkStoredKey(key: StoredKey): void {
  if (key.alg !== MLDSA44) return;
  let algorithm: string;
  let publicKey: Uint8Array;
  try {
    ({ algorithm, rawKey: publicKey } = decodeMultikey(key.publicKey));
  } catch {
    throw new IdentityDamagedError(`saved ${key.alg} public key is not a Multikey`);
  }
  if (algorithm !== MLDSA44 || publicKey.length !== MLDSA44_PUBLIC_KEY_SIZE) {
    throw new IdentityDamagedError(`saved ${key.alg} public key is not an ${MLDSA44} key`);
  }
  if (key.privateKey.length !== MLDSA44_SECRET_KEY_SIZE) {
    throw new IdentityDamagedError(`saved ${key.alg} private key is the wrong size`);
  }
  const rho = Buffer.from(key.privateKey.subarray(0, 32));
  const tr = Buffer.from(key.privateKey.subarray(64, 128));
  const publicHash = crypto.createHash('shake256', { outputLength: 64 }).update(publicKey).digest();
  if (!rho.equals(Buffer.from(publicKey.subarray(0, 32))) || !tr.equals(publicHash)) {
    throw new IdentityDamagedError(`saved ${key.alg} public key does not match its private key`);
  }
  if (!postQuantumAvailable()) return;
  const mlDsa44 = getMlDsa44();
  const probe = new TextEncoder().encode('vouch-protocol key check');
  let signature: Uint8Array;
  try {
    signature = mlDsa44.sign(key.privateKey, probe);
  } catch {
    throw new IdentityDamagedError(`saved ${key.alg} private key is damaged`);
  }
  let matches = false;
  try {
    matches = mlDsa44.verify(publicKey, probe, signature);
  } catch {
    matches = false;
  }
  if (!matches) {
    throw new IdentityDamagedError(`saved ${key.alg} public key does not match its private key`);
  }
}

/**
 * Read the further keys of an identity file and check each one, by the same
 * rules as the Python keystore. Returns the keys this release knows and the
 * rows of key types it does not know, unchanged. A row in the post-quantum
 * slot, or one that names the post-quantum algorithm, must be exactly that
 * key: anything else in it is damage, never an unknown key.
 *
 * @param key the key derived from the passphrase for a locked file, or null
 *   for an unlocked one.
 */
function readRows(
  data: Record<string, unknown>,
  key: Uint8Array | null
): { loaded: StoredKey[]; unknown: Record<string, unknown>[] } {
  const rows = get(data, 'keys');
  if (rows === undefined || rows === null) {
    if (has(data, 'keys') || !isVersionOne(data)) throw damaged('its key list is missing');
    return { loaded: [], unknown: [] };
  }
  if (!Array.isArray(rows)) throw damaged('its key list is not a list');

  const loaded: StoredKey[] = [];
  const unknown: Record<string, unknown>[] = [];
  for (const row of rows) {
    if (!isJsonObject(row)) throw damaged('a key entry is not an object');
    const alg = get(row, 'alg');
    const keyId = get(row, 'id');
    const publicKey = get(row, 'public_key');
    if (alg !== MLDSA44 && keyId !== MLDSA44_KEY_ID) {
      // A key type this release does not know. Keep it as it is.
      unknown.push(row);
      continue;
    }
    if (alg !== MLDSA44 || keyId !== MLDSA44_KEY_ID || typeof publicKey !== 'string') {
      throw damaged(`its ${MLDSA44} entry is malformed`);
    }
    if (loaded.length > 0) throw damaged(`it holds two ${MLDSA44} keys`);
    let privateKey: Uint8Array;
    try {
      if (key !== null) {
        // A locked file keeps every private key locked: a row that also
        // carries one in the clear has been altered.
        if (has(row, 'private_key') || has(row, 'private_key_sha256')) {
          throw new Error('unlocked key in a locked file');
        }
        const sealed = member(row, 'cipher');
        privateKey = new Uint8Array(
          open(
            key,
            pyB64Decode(member(sealed, 'nonce'), true),
            pyB64Decode(member(sealed, 'ciphertext'), true),
            rowBinding(member(data, 'id'), keyId, alg, publicKey)
          )
        );
      } else {
        if (has(row, 'cipher')) throw new Error('locked key in an unlocked file');
        const encoded = member(row, 'private_key');
        privateKey = pyB64Decode(encoded, true);
        if (pyB64Encode(privateKey) !== encoded) throw new Error('not canonical base64');
        const digest = member(row, 'private_key_sha256');
        if (typeof digest !== 'string' || !sameText(digest.toLowerCase(), sha256Hex(privateKey))) {
          throw new Error('check value does not match');
        }
      }
    } catch {
      throw damaged(`its ${MLDSA44} key cannot be read`);
    }
    const stored: StoredKey = { id: keyId, alg, publicKey, privateKey };
    checkStoredKey(stored);
    loaded.push(stored);
  }
  return { loaded, unknown };
}

/**
 * The further keys of an unlocked identity file (or a bare JWK file, which has
 * none), checked by the same rules as `load`. Used for a key file named on a
 * command line.
 *
 * @throws IdentityDamagedError the key list or a known row is malformed or altered.
 */
export function readUnlockedKeys(data: Record<string, unknown>): StoredKey[] {
  return readRows(data, null).loaded;
}

/** A JWK member as a JSON string: kept as written, or serialized if an object. */
function jwkText(value: unknown, what: string): string {
  if (typeof value === 'string') return value;
  if (isJsonObject(value)) return JSON.stringify(value);
  throw damaged(`its ${what} is not a JWK`);
}

// ---------------------------------------------------------------------------
// File-backed store
// ---------------------------------------------------------------------------

/**
 * The identity files under ~/.vouch/keys, in the layout `vouch init` writes.
 *
 * With a `password`, the private keys are sealed with scrypt +
 * ChaCha20-Poly1305. With no password they are written in plaintext and a
 * warning is logged; pass a password.
 */
export class EncryptedFileKeyStore implements KeyStore {
  readonly name = 'encrypted-file';
  private readonly keyDir: string;
  private readonly password?: string;

  constructor(opts?: { keyDir?: string; password?: string }) {
    this.keyDir = opts?.keyDir ?? path.join(os.homedir(), '.vouch', 'keys');
    this.password = opts?.password;
  }

  /** The folder the identity files live in. */
  get directory(): string {
    return this.keyDir;
  }

  /**
   * The file `vouch init` uses for a DID. Every character outside letters,
   * digits, dot, underscore and hyphen becomes a hyphen, so a crafted DID
   * cannot leave the key folder, and the resolved path must stay inside it.
   */
  filename(did: string): string {
    const safe = did.replace(/[^A-Za-z0-9._-]/gu, '-').replace(/^\.+|\.+$/g, '');
    if (!safe) throw new Error(`DID does not yield a safe filename: ${JSON.stringify(did)}`);
    const file = path.join(this.keyDir, `${safe}.json`);
    if (path.dirname(realpathLoose(file)) !== realpathLoose(this.keyDir)) {
      throw new Error(`unsafe key path for DID ${JSON.stringify(did)}`);
    }
    return file;
  }

  /**
   * Save a new identity. An identity file that already exists is never
   * replaced or changed: the save fails with IdentityExistsError instead.
   */
  async save(identity: StoredIdentity): Promise<string> {
    if (!identity.did) throw new Error('Cannot store an identity without a DID');
    const rows = identity.additionalKeys ?? [];
    const others = identity.otherKeys ?? [];
    if (
      new Set(rows.map((row) => row.alg)).size !== rows.length ||
      new Set(rows.map((row) => row.id)).size !== rows.length
    ) {
      throw new Error('an identity holds one key per algorithm and per key id');
    }
    for (const row of rows) checkStoredKey(row);

    fs.mkdirSync(this.keyDir, { recursive: true, mode: 0o700 });
    const file = this.filename(identity.did);
    if (fs.existsSync(file)) throw this.existsError(identity, file);

    const data = this.fileContents(identity, rows, others);
    if (!this.password) {
      // eslint-disable-next-line no-console
      console.warn(
        `vouch: saving identity ${identity.did} WITHOUT a password; the private ` +
        'key is stored in plaintext. Pass a password to encrypt it.'
      );
    }
    sweepTemporaryFiles(file);
    createExclusively(file, pyJsonDumps(data, { indent: 2 }), identity.did);
    return `${this.keyDir} (${this.password ? 'encrypted' : 'plaintext'})`;
  }

  private fileContents(
    identity: StoredIdentity,
    rows: StoredKey[],
    others: Record<string, unknown>[]
  ): Record<string, unknown> {
    const data: Record<string, unknown> = {
      v: rows.length > 0 || others.length > 0 ? 2 : 1,
      id: identity.did,
      algo: 'Ed25519',
      public_key: identity.publicKeyJwk,
      encrypted: false,
    };
    if (this.password) {
      const salt = crypto.randomBytes(16);
      const key = crypto.scryptSync(this.password, salt, 32, {
        N: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
      });
      const nonce = crypto.randomBytes(12);
      const ciphertext = seal(key, nonce, Buffer.from(identity.privateKeyJwk, 'utf8'));
      data.encrypted = true;
      data.kdf = {
        algo: 'scrypt',
        params: { n: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, salt: salt.toString('base64') },
      };
      data.cipher = {
        algo: 'chacha20-poly1305',
        nonce: nonce.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
      };
      // Each further key is sealed on its own, under the same derived key and
      // a fresh nonce, bound to this DID and to its own slot.
      const sealedRows = rows.map((row) => {
        const rowNonce = crypto.randomBytes(12);
        const sealed = seal(
          key,
          rowNonce,
          row.privateKey,
          rowBinding(identity.did, row.id, row.alg, row.publicKey)
        );
        return {
          id: row.id,
          alg: row.alg,
          public_key: row.publicKey,
          cipher: {
            algo: 'chacha20-poly1305',
            nonce: rowNonce.toString('base64'),
            ciphertext: sealed.toString('base64'),
          },
        };
      });
      if (sealedRows.length > 0 || others.length > 0) data.keys = [...sealedRows, ...others];
    } else {
      data.private_key = identity.privateKeyJwk;
      if (rows.length > 0 || others.length > 0) {
        data.keys = [
          ...rows.map((row) => ({
            id: row.id,
            alg: row.alg,
            public_key: row.publicKey,
            private_key: pyB64Encode(row.privateKey),
            private_key_sha256: sha256Hex(row.privateKey),
          })),
          ...others,
        ];
      }
    }
    return data;
  }

  /** Why a save cannot go ahead when a file is already there. */
  private existsError(identity: StoredIdentity, file: string): IdentityExistsError {
    const did = identity.did;
    const wantsPostQuantum = (identity.additionalKeys ?? []).some((row) => row.alg === MLDSA44);
    if (wantsPostQuantum) {
      const existing = readJson(file);
      const savedKeys = isJsonObject(existing) ? existing.keys : undefined;
      const hasPostQuantum =
        Array.isArray(savedKeys) &&
        savedKeys.some((row) => isJsonObject(row) && row.alg === MLDSA44);
      if (isJsonObject(existing) && existing.id === did && !hasPostQuantum) {
        return new IdentityExistsError(
          `the identity for ${did} is already saved, and this keystore never changes a saved ` +
          `identity. To add its post-quantum key, run \`vouch init --did ${did} ` +
          '--add-post-quantum-key`'
        );
      }
    }
    return new IdentityExistsError(`an identity is already saved for ${did}`);
  }

  /**
   * Load an identity, by the same rules as the Python keystore.
   *
   * @throws IdentityNotFoundError no identity is saved for `did`.
   * @throws IdentityLockedError the identity is locked and no password was given.
   * @throws WrongPasswordError the password does not open it, or a password
   *   was given for a file that is not locked (it may have been replaced).
   * @throws IdentityDamagedError the file or a saved key is damaged. A damaged
   *   key is never replaced with a new one.
   */
  async load(did: string): Promise<StoredIdentity> {
    const data = this.readFile(did);
    if (isLegacyLayout(data)) return this.readLegacy(did, data);

    let key: Buffer | null = null;
    let privateKey: unknown;
    if (pyTruthy(get(data, 'encrypted'))) {
      if (!this.password) throw new IdentityLockedError('Password required to decrypt identity');
      try {
        const params = member(member(data, 'kdf'), 'params');
        const salt = pyB64Decode(member(params, 'salt'), false);
        key = deriveKey(
          this.password,
          salt,
          member(params, 'n'),
          member(params, 'r'),
          member(params, 'p')
        );
        const sealed = member(data, 'cipher');
        const nonce = pyB64Decode(member(sealed, 'nonce'), false);
        const ciphertext = pyB64Decode(member(sealed, 'ciphertext'), false);
        privateKey = UTF8.decode(open(key, nonce, ciphertext));
      } catch {
        throw new WrongPasswordError('Decryption failed. Invalid password or corrupted file.');
      }
    } else {
      if (this.password) throw notLockedError(did);
      if (!has(data, 'private_key')) throw damaged('it has no private key');
      privateKey = data.private_key;
    }

    const { loaded, unknown } = readRows(data, key);
    if (!has(data, 'id')) throw damaged("it has no 'id' field");
    if (!has(data, 'public_key')) throw damaged("it has no 'public_key' field");
    if (typeof data.id !== 'string') throw damaged("its 'id' field is not a string");
    const identity: StoredIdentity = {
      did: data.id,
      publicKeyJwk: jwkText(data.public_key, 'public key'),
      privateKeyJwk: jwkText(privateKey, 'private key'),
      additionalKeys: loaded,
    };
    if (unknown.length > 0) identity.otherKeys = unknown;
    return identity;
  }

  /** A file from an earlier release of this store (its own layout). */
  private readLegacy(did: string, data: Record<string, unknown>): StoredIdentity {
    let privateKeyJwk: string;
    if (pyTruthy(get(data, 'encrypted'))) {
      if (!this.password) throw new IdentityLockedError('Password required to decrypt identity');
      try {
        const kdf = member(data, 'kdf');
        const key = deriveKey(
          this.password,
          base64Bytes(member(kdf, 'salt')),
          member(kdf, 'n'),
          member(kdf, 'r'),
          member(kdf, 'p')
        );
        const sealed = member(data, 'cipher');
        privateKeyJwk = UTF8.decode(
          open(
            key,
            base64Bytes(member(sealed, 'nonce')),
            Buffer.concat([
              base64Bytes(member(sealed, 'ciphertext')),
              base64Bytes(member(sealed, 'tag')),
            ])
          )
        );
      } catch {
        throw new WrongPasswordError('Decryption failed. Invalid password or corrupted file.');
      }
    } else {
      if (this.password) throw notLockedError(did);
      if (typeof get(data, 'privateKeyJwk') !== 'string') throw damaged('it has no private key');
      privateKeyJwk = data.privateKeyJwk as string;
    }
    if (typeof get(data, 'did') !== 'string') throw damaged("its 'did' field is not a string");
    if (typeof get(data, 'publicKeyJwk') !== 'string') {
      throw damaged("its 'publicKeyJwk' field is not a string");
    }
    return {
      did: data.did as string,
      publicKeyJwk: data.publicKeyJwk as string,
      privateKeyJwk,
      additionalKeys: [],
    };
  }

  private readFile(did: string): Record<string, unknown> {
    const file = this.filename(did);
    if (!fs.existsSync(file)) throw new IdentityNotFoundError(`Identity ${did} not found`);
    let data: unknown;
    try {
      data = JSON.parse(UTF8.decode(fs.readFileSync(file)));
    } catch {
      throw damaged('it is not valid JSON');
    }
    if (!isJsonObject(data)) throw damaged('it is not a JSON object');
    return data;
  }

  /**
   * The identity's saved post-quantum key, or throws: this store never adds a
   * key to a saved identity, so an identity without one is pointed at
   * `vouch init --did <DID> --add-post-quantum-key`.
   */
  async ensurePostQuantumKey(did: string): Promise<StoredIdentity> {
    const identity = await this.load(did);
    if ((identity.additionalKeys ?? []).some((row) => row.alg === MLDSA44)) return identity;
    throw new IdentityError(
      `the identity for ${did} has no saved post-quantum key, and this keystore never changes ` +
      `a saved identity. Run \`vouch init --did ${did} --add-post-quantum-key\` to add one`
    );
  }

  /** True when the identity file for `did` is locked with a passphrase. */
  isLocked(did: string): boolean {
    try {
      const data = this.readFile(did);
      return pyTruthy(get(data, 'encrypted'));
    } catch {
      return false;
    }
  }

  /**
   * The public key JWK saved for `did`, or null when this store does not hold
   * that identity. Different DIDs can map to the same file name, so the file
   * has to name this exact DID. No password is needed.
   */
  getPublicKey(did: string): string | null {
    let file: string;
    try {
      file = this.filename(did);
    } catch {
      return null;
    }
    const data = readJson(file);
    if (!isJsonObject(data)) return null;
    const named = isLegacyLayout(data) ? data.did : data.id;
    if (named !== did) return null;
    const publicKey = isLegacyLayout(data) ? data.publicKeyJwk : data.public_key;
    return typeof publicKey === 'string' && publicKey ? publicKey : null;
  }

  /** The DIDs of the saved identities, sorted. */
  async list(): Promise<string[]> {
    if (!fs.existsSync(this.keyDir)) return [];
    const dids = new Set<string>();
    for (const name of fs.readdirSync(this.keyDir)) {
      if (!name.endsWith('.json') || name.startsWith('.')) continue;
      const data = readJson(path.join(this.keyDir, name));
      if (!isJsonObject(data)) continue;
      const did = isLegacyLayout(data) ? data.did : data.id;
      if (typeof did === 'string' && did) dids.add(did);
    }
    return [...dids].sort();
  }

  /** Remove a stored identity. A file that names a different DID is left alone. */
  async delete(did: string): Promise<void> {
    const file = this.filename(did);
    if (!fs.existsSync(file)) return;
    const data = readJson(file);
    const named = isJsonObject(data) ? (isLegacyLayout(data) ? data.did : data.id) : undefined;
    if (named !== did) {
      throw new IdentityError(
        `the keystore file for ${did} does not name that identity, so it was left as it is`
      );
    }
    fs.rmSync(file);
  }
}

function notLockedError(did: string): WrongPasswordError {
  return new WrongPasswordError(
    `the identity file for ${did} is not locked, but a passphrase was given. ` +
    'If it was saved without a passphrase, unset VOUCH_KEY_PASSPHRASE. Otherwise ' +
    'it may have been replaced; check it before using it'
  );
}

/** Files from earlier releases of this store name the DID under "did". */
function isLegacyLayout(data: Record<string, unknown>): boolean {
  if (has(data, 'id') || has(data, 'public_key') || has(data, 'private_key') || has(data, 'keys')) {
    return false;
  }
  return has(data, 'did') || has(data, 'publicKeyJwk');
}

function base64Bytes(value: unknown): Buffer {
  if (typeof value !== 'string') throw new Error('not base64 text');
  return Buffer.from(value, 'base64');
}

function readJson(file: string): unknown {
  try {
    return JSON.parse(UTF8.decode(fs.readFileSync(file)));
  } catch {
    return undefined;
  }
}

/**
 * The real path of `p`, following symbolic links, the way Python's
 * `os.path.realpath` does: parts that do not exist yet are kept as written.
 */
function realpathLoose(p: string, depth = 0): string {
  const absolute = path.resolve(p);
  try {
    return fs.realpathSync(absolute);
  } catch {
    // Missing, or a link to something missing.
  }
  if (depth < 40) {
    try {
      if (fs.lstatSync(absolute).isSymbolicLink()) {
        const target = path.resolve(path.dirname(absolute), fs.readlinkSync(absolute));
        return realpathLoose(target, depth + 1);
      }
    } catch {
      // Does not exist.
    }
  }
  const parent = path.dirname(absolute);
  if (parent === absolute) return absolute;
  return path.join(realpathLoose(parent, depth + 1), path.basename(absolute));
}

/**
 * Remove temporary files a stopped save left behind. They hold private keys,
 * so they are not left lying around. A save takes milliseconds, so a temporary
 * file older than a minute belongs to no live save.
 */
function sweepTemporaryFiles(file: string): void {
  const dir = path.dirname(file);
  const prefix = path.basename(file) + '.';
  let names: string[];
  try {
    names = fs.readdirSync(dir);
  } catch {
    return;
  }
  for (const name of names) {
    if (!name.startsWith(prefix) || !name.endsWith('.tmp') || name.length <= prefix.length + 4) {
      continue;
    }
    try {
      const leftover = path.join(dir, name);
      if (Date.now() - fs.statSync(leftover).mtimeMs > 60_000) fs.rmSync(leftover);
    } catch {
      continue;
    }
  }
}

// Errors that mean the file system cannot make hard links.
const NO_HARD_LINKS = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EMLINK']);

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function writeAll(fd: number, bytes: Buffer): void {
  let offset = 0;
  while (offset < bytes.length) {
    offset += fs.writeSync(fd, bytes, offset, bytes.length - offset);
  }
}

/**
 * Create `file` with `text`, never replacing a file that is already there.
 *
 * The text goes to a temporary file created with mode 0600 (so there is no
 * moment when the keys are readable by others), is flushed to disk, and is
 * then hard-linked to its final name. A link fails when the name exists, so
 * two programs creating the same identity at once cannot overwrite each other.
 */
function createExclusively(file: string, text: string, did: string): void {
  const bytes = Buffer.from(text, 'utf8');
  const temporary = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const fd = fs.openSync(temporary, 'wx', 0o600);
  try {
    try {
      writeAll(fd, bytes);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.linkSync(temporary, file);
    } catch (error) {
      if (errorCode(error) === 'EEXIST') {
        throw new IdentityExistsError(`an identity is already saved for ${did}`);
      }
      if (!NO_HARD_LINKS.has(errorCode(error) ?? '')) throw error;
      writeNewFile(file, bytes, did);
    }
  } finally {
    try {
      fs.unlinkSync(temporary);
    } catch {
      // Already gone.
    }
  }
  fs.chmodSync(file, 0o600);
}

/** Where hard links are not available: create the file only if it is new. */
function writeNewFile(file: string, bytes: Buffer, did: string): void {
  let fd: number;
  try {
    fd = fs.openSync(file, 'wx', 0o600);
  } catch (error) {
    if (errorCode(error) === 'EEXIST') {
      throw new IdentityExistsError(`an identity is already saved for ${did}`);
    }
    throw error;
  }
  try {
    writeAll(fd, bytes);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
  } catch (error) {
    try {
      fs.closeSync(fd);
    } catch {
      // Already closed.
    }
    fs.rmSync(file, { force: true });
    throw error;
  }
}

/**
 * Pick the best available store for secure-by-default persistence.
 *
 * Order:
 *   1. `VOUCH_KEYSTORE` = `memory` | `file` (explicit).
 *   2. The encrypted file store, if a password is available (argument or
 *      `VOUCH_KEY_PASSWORD`).
 *   3. `null` (no secure persistence available; the caller should keep the
 *      identity in memory and tell the user).
 */
export function resolveDefaultStore(password?: string): KeyStore | null {
  const choice = (process.env.VOUCH_KEYSTORE ?? '').trim().toLowerCase();
  const pw = password ?? process.env.VOUCH_KEY_PASSWORD;

  if (choice === 'memory') return new MemoryKeyStore();
  if (choice === 'file') return new EncryptedFileKeyStore({ password: pw });

  if (pw) return new EncryptedFileKeyStore({ password: pw });
  return null;
}
