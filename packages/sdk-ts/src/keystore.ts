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
 *                             with the private keys sealed with ChaCha20-Poly1305
 *                             under a random lock the OS vault keeps, or under
 *                             a passphrase (scrypt)
 *
 * The OS vault is the macOS Keychain, Windows DPAPI, or systemd-creds or the
 * Secret Service on Linux. The TypeScript core runs as WASM and cannot reach
 * it, so this store asks the `vouch-sidecar` binary (`vouch-sidecar vault`),
 * the one `vouch-sidecar-ts` runs. It is found where that command looks, and
 * never downloaded here.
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
 * `openKeystore()` picks the best available backend. The store keeps the
 * private key sealed; it is only returned to a caller on an explicit `load`.
 */

import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { aboutIdentity, linkOwnerProblem, privateFileProblem } from './file-mode';
import { inFolder, realPath } from './paths';
import { shellQuote, vouchDir } from './readfile';
import { slhdsa128PublicKey } from './data-integrity-hybrid';
import { mldsa44KeysMatch } from './mldsa44-check';
import { findSidecarBinary } from './sidecar/launcher';
import { b58decode, decode as decodeMultikey, encodeMLDSA44Public, multicodecVarint } from './multikey';
import {
  allTextWellFormed,
  isJsonInteger,
  isJsonObject,
  nestingTooDeep,
  parsePyJson,
  PY_INT_MAX_DIGITS,
  PyNumberTooLong,
  PyRepeatedMember,
  pyB64Decode,
  pyB64Encode,
  pyJsonDumps,
  strictB64url,
} from './pycompat';

/** The algorithm name of an identity's post-quantum key. */
export const MLDSA44 = 'ML-DSA-44';
/** The DID slot of an identity's post-quantum key, next to the Ed25519 "#key-1". */
export const MLDSA44_KEY_ID = '#key-2';
const MLDSA44_PUBLIC_KEY_SIZE = 1312;
const MLDSA44_SECRET_KEY_SIZE = 2560;

/**
 * The algorithm name of an identity's optional second post-quantum key:
 * SLH-DSA-SHA2-128s, the stateless hash-based signature of FIPS 205.
 */
export const SLHDSA128 = 'SLH-DSA-SHA2-128s';
/** The DID slot of an identity's SLH-DSA key. */
export const SLHDSA128_KEY_ID = '#key-3';
const SLHDSA128_PUBLIC_KEY_SIZE = 32;
const SLHDSA128_SECRET_KEY_SIZE = 64;

/** The slot each further key of an identity is saved in. */
const KEY_SLOTS: Record<string, string> = {
  [MLDSA44]: MLDSA44_KEY_ID,
  [SLHDSA128]: SLHDSA128_KEY_ID,
};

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
  /**
   * Load a previously saved identity by DID. When the store holds none for
   * `did`, this should throw IdentityNotFoundError, so a caller can tell a
   * missing identity from one that cannot be read. (`Agent.create` asks a
   * store of its own kind for its `list()` first, so a store that throws
   * another error for a missing identity still works there.)
   */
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

/**
 * The identity file holds a private key that other users can read or change,
 * or it belongs to another user. It is not used.
 *
 * @example
 * ```ts
 * import { IdentityExposedError } from '@vouch-protocol-official/sdk';
 *
 * // openKeystore().load(did) throws this for a key file others can reach;
 * // the fix is to make the file private (chmod 600).
 * const refused = new IdentityExposedError('the key file can be read by other users');
 * console.log(refused instanceof IdentityExposedError); // true
 * ```
 */
export class IdentityExposedError extends IdentityError {}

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
    if (!found) throw new IdentityNotFoundError(`Identity ${did} not in memory store`);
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

/** True for a file without key lists: no "v", or "v" exactly the integer 1. */
function isVersionOne(data: Record<string, unknown>): boolean {
  const version = has(data, 'v') ? data.v : 1;
  return typeof version === 'number' && version === 1;
}

// Limits every reader of identity files shares (Python, Go, TypeScript).
const MAX_IDENTITY_FILE_BYTES = 1 << 20;
/** How deeply an identity, key or allow-list file may nest objects and lists. */
export const MAX_FILE_DEPTH = 64;
const MAX_SCRYPT_MEMORY = BigInt(256 * 1024 * 1024); // bytes: scrypt needs 128 * N * r
const MAX_SCRYPT_WORK = BigInt(1 << 24); // N * r * p

/** Whether a file is locked. "encrypted" must be absent, true or false. */
function isSealedData(data: Record<string, unknown>): boolean {
  const encrypted = has(data, 'encrypted') ? data.encrypted : false;
  if (typeof encrypted !== 'boolean') throw damaged("its 'encrypted' member is not true or false");
  return encrypted;
}

/** Whether the file is locked with a passphrase (a vault-locked file needs none). */
function isLockedData(data: Record<string, unknown>): boolean {
  return isSealedData(data) && !isVaultLocked(data);
}

/** The `kdf` algorithm of an identity file whose lock the OS vault keeps. */
export const VAULT_KDF = 'os-vault';

/** Whether the file's lock is kept in the OS vault. */
function isVaultLocked(data: Record<string, unknown>): boolean {
  const kdf = get(data, 'kdf');
  return data.encrypted === true && isJsonObject(kdf) && get(kdf, 'algo') === VAULT_KDF;
}

/** A lock the OS vault keeps for one identity. */
export interface VaultLock {
  /** The 32-byte key the identity file is sealed with. */
  key: Buffer;
  /** What the file's `kdf` says to find the lock again. */
  params: Record<string, unknown>;
  /** The vault, in plain words, such as "the macOS Keychain". */
  words: string;
}

/**
 * The OS vault did not give a lock back, or did not take one it was asked for by name.
 *
 * @example
 * ```ts
 * import { openKeystore, VaultError } from '@vouch-protocol-official/sdk';
 *
 * try {
 *   await openKeystore()?.load('did:web:agent.example');
 * } catch (e) {
 *   // For example a desktop keyring that is still locked: unlock it and try again.
 *   if (e instanceof VaultError) console.log(e.message);
 * }
 * ```
 */
export class VaultError extends IdentityError {}

/**
 * This computer has no OS vault for a new lock; the message says how to go on.
 *
 * @example
 * ```ts
 * import { EncryptedFileKeyStore, NoVaultError } from '@vouch-protocol-official/sdk';
 *
 * const store = new EncryptedFileKeyStore({ vault: null }); // a computer with no vault
 * try {
 *   await store.save({ did: 'did:web:agent.example', privateKeyJwk: '{}', publicKeyJwk: '{}' });
 * } catch (e) {
 *   // Pass a password to lock it with, or plain: true for no lock at all.
 *   console.log(e instanceof NoVaultError); // true
 * }
 * ```
 */
export class NoVaultError extends VaultError {}

/** The OS vault, as the store uses it. */
export interface Vault {
  /** A new lock for `did`, kept in the vault. Throws NoVaultError when there is none. */
  put(did: string): VaultLock;
  /** The lock kept for `did`, found by its file's `kdf` params. */
  get(did: string, params: unknown): Buffer;
  /** Take a lock that is no longer used out of the vault. */
  forget(params: unknown): void;
}

// One vault tool may wait for an unlock prompt; the core stops it after 60 s.
const VAULT_TIMEOUT_MS = 150_000;

/**
 * The OS vault reached through `vouch-sidecar vault` at `binary`: one JSON
 * request on stdin, the Rust core's answer on stdout.
 *
 * @example
 * ```ts
 * import { sidecarVault } from '@vouch-protocol-official/sdk';
 *
 * const vault = sidecarVault('/usr/local/bin/vouch-sidecar');
 * try {
 *   const lock = vault.put('did:web:agent.example');
 *   console.log(lock.words); // the macOS Keychain
 *   vault.forget(lock.params); // no file uses this lock
 * } catch (e) {
 *   // No sidecar there, or no vault on this computer: the message says which.
 *   console.log((e as Error).message);
 * }
 * ```
 */
export function sidecarVault(binary: string): Vault {
  const ask = (request: Record<string, unknown>): Record<string, unknown> => {
    const run = spawnSync(binary, ['vault'], {
      input: JSON.stringify(request),
      timeout: VAULT_TIMEOUT_MS,
      maxBuffer: 1024 * 1024,
      windowsHide: true,
    });
    if (run.error) throw new VaultError(`the OS vault could not be asked through ${binary}: ${run.error.message}`);
    if (run.status !== 0) {
      const said = (run.stderr ?? Buffer.alloc(0)).toString('utf8').trim().slice(0, 2000);
      throw new VaultError(said || `${binary} vault stopped with status ${run.status}`);
    }
    let answer: unknown;
    try {
      answer = JSON.parse(run.stdout.toString('utf8'));
    } catch {
      throw new VaultError(`${binary} vault gave an answer that is not JSON; is it an older vouch-sidecar?`);
    } finally {
      run.stdout.fill(0);
    }
    if (!isJsonObject(answer)) throw new VaultError(`${binary} vault gave an answer that is not a JSON object`);
    if (typeof answer.refusal === 'string') throw new VaultError(answer.refusal);
    return answer;
  };
  const keyOf = (text: unknown): Buffer => {
    const key = typeof text === 'string' ? Buffer.from(text, 'base64') : Buffer.alloc(0);
    if (key.length !== 32) throw new VaultError('the OS vault gave back a lock that is not 32 bytes');
    return key;
  };
  return {
    put(did: string): VaultLock {
      const answer = ask({ fn: 'vaultPut', did });
      const lock = answer.lock;
      if (!isJsonObject(lock)) {
        throw new NoVaultError(typeof answer.why === 'string' ? answer.why : 'this computer has no OS vault');
      }
      if (!isJsonObject(lock.params) || typeof lock.words !== 'string') {
        throw new VaultError('the OS vault gave an answer this release cannot read');
      }
      return { key: keyOf(lock.keyB64), params: lock.params, words: lock.words };
    },
    get(did: string, params: unknown): Buffer {
      return keyOf(ask({ fn: 'vaultGet', did, params }).keyB64);
    },
    forget(params: unknown): void {
      try {
        ask({ fn: 'vaultForget', params });
      } catch {
        // The lock is no longer used either way.
      }
    },
  };
}

/** The vault a file's `kdf` names, in plain words. */
function vaultWords(kdf: unknown): string {
  const params = isJsonObject(kdf) ? get(kdf, 'params') : undefined;
  const name = isJsonObject(params) ? get(params, 'vault') : undefined;
  const words: Record<string, string> = {
    keychain: 'the macOS Keychain',
    dpapi: 'Windows (DPAPI)',
    'systemd-creds': 'the TPM (systemd-creds)',
    'secret-service': 'the Secret Service (your desktop keyring)',
  };
  return typeof name === 'string' && Object.prototype.hasOwnProperty.call(words, name) ? words[name] : 'the OS vault';
}

/** Why a vault-locked file cannot be opened without the sidecar binary. */
const NO_SIDECAR =
  "the TypeScript SDK reaches the OS vault through the vouch-sidecar binary, and none was found. Install it (the first `npx vouch-sidecar-ts` run downloads it), or set VOUCH_SIDECAR_BIN to its path";

/**
 * The OS vault through the vouch-sidecar binary, or null when there is no binary. Never downloads.
 *
 * @example
 * ```ts
 * import { findVault } from '@vouch-protocol-official/sdk';
 *
 * if (findVault() === null) console.log('install vouch-sidecar to keep identities in the OS vault');
 * ```
 */
export function findVault(env: NodeJS.ProcessEnv = process.env): Vault | null {
  try {
    return sidecarVault(findSidecarBinary(env));
  } catch (error) {
    if (error instanceof VaultError) throw error;
    return null;
  }
}

/** Standard, padded base64 written the one canonical way, else damage. */
function canonicalB64(text: unknown, what: string): Uint8Array {
  if (typeof text !== 'string') throw damaged(what);
  let raw: Uint8Array;
  try {
    raw = pyB64Decode(text, true);
  } catch {
    throw damaged(what);
  }
  if (pyB64Encode(raw) !== text) throw damaged(what);
  return raw;
}

interface ScryptSettings {
  salt: Uint8Array;
  n: number;
  r: number;
  p: number;
}

/**
 * The salt and scrypt cost a locked file names, refused when they are
 * malformed or would take too much memory or time. Checked before scrypt runs.
 */
function scryptSettings(params: unknown): ScryptSettings {
  const malformed = 'its passphrase settings are malformed';
  if (!isJsonObject(params)) throw damaged(malformed);
  const values = [get(params, 'n'), get(params, 'r'), get(params, 'p')];
  if (!values.every(isJsonInteger)) throw damaged(malformed);
  const [n, r, p] = values.map((v) => BigInt(v as number | bigint));
  const one = BigInt(1);
  if (n < BigInt(2) || (n & (n - one)) !== BigInt(0) || r < one || p < one) throw damaged(malformed);
  // scrypt needs N < 2^(16r) (RFC 7914); OpenSSL and Node refuse a larger N.
  if (BigInt(16) * r < BigInt(64) && n >= BigInt(2) ** (BigInt(16) * r)) throw damaged(malformed);
  // scrypt keeps 128 * N * r bytes for its table and 128 * r * p for its
  // blocks; both are limited, and so is the work N * r * p.
  if (
    BigInt(128) * n * r > MAX_SCRYPT_MEMORY ||
    BigInt(128) * r * p > MAX_SCRYPT_MEMORY ||
    n * r * p > MAX_SCRYPT_WORK
  ) {
    throw damaged('its passphrase settings ask for too much memory or time');
  }
  const salt = canonicalB64(get(params, 'salt'), malformed);
  return { salt, n: Number(n), r: Number(r), p: Number(p) };
}

function deriveKey(password: string, s: ScryptSettings): Buffer {
  // Room for scrypt's two buffers; the settings were bounded above.
  const maxmem = 128 * s.r * (s.n + 2) + 128 * s.r * s.p + (1 << 20);
  return crypto.scryptSync(password, s.salt, 32, { N: s.n, r: s.r, p: s.p, maxmem });
}

function ed25519PublicX(seed: Uint8Array): string {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed)]),
    format: 'der',
    type: 'pkcs8',
  });
  return crypto.createPublicKey(key).export({ format: 'jwk' }).x as string;
}

/** Why a JSON text cannot be read, in the words a damaged file is described with. */
export class JsonTextProblem extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JsonTextProblem';
  }
}

export const NOT_JSON_TEXT = 'it is not valid JSON';
export const TOO_DEEP_TEXT = `it is nested too deeply (more than ${MAX_FILE_DEPTH} levels)`;
export const NUMBER_TOO_LONG_TEXT = 'it holds a number that is too long';

/**
 * Parse JSON text the strict way every identity reader shares (Python's
 * `_load_json_text`): depth first, from the raw text, then a parse that
 * refuses NaN and Infinity, integers longer than 4300 digits and, with
 * `uniqueMembers`, repeated member names. The first problem met in the text
 * decides.
 *
 * Used for identity files, `--key` files, the JWK texts inside them and
 * allow-list files.
 *
 * @throws JsonTextProblem with the reason.
 */
export function loadJsonText(text: string, uniqueMembers = false): unknown {
  if (nestingTooDeep(text, MAX_FILE_DEPTH)) throw new JsonTextProblem(TOO_DEEP_TEXT);
  try {
    return parsePyJson(text, { uniqueMembers, maxIntDigits: PY_INT_MAX_DIGITS });
  } catch (e) {
    if (e instanceof PyNumberTooLong) throw new JsonTextProblem(NUMBER_TOO_LONG_TEXT);
    if (e instanceof PyRepeatedMember) throw new JsonTextProblem('it repeats a member name');
    throw new JsonTextProblem(NOT_JSON_TEXT);
  }
}

/**
 * The private JWK text with its "d" written without padding (Python's
 * `_unpadded_private_jwk`). A "d" with the padding its length needs is read,
 * and handed on the one canonical way; text without padding is handed on
 * exactly as saved. Called after `checkEd25519Halves` has read it.
 */
function unpaddedPrivateJwk(privateJwk: string): string {
  const priv = loadJsonText(privateJwk) as Record<string, unknown>;
  const d = priv.d as string;
  if (!d.endsWith('=')) return privateJwk;
  priv.d = d.replace(/=+$/, '');
  return pyJsonDumps(priv, { sortKeys: true, separators: [',', ':'] });
}

/** The stated public key must be the one the private key makes. */
export function checkEd25519Halves(privateJwk: unknown, publicJwk: unknown): void {
  let priv: unknown;
  let pub: unknown;
  let x: string;
  try {
    if (typeof privateJwk !== 'string' || typeof publicJwk !== 'string') throw new Error('not text');
    // The JWK texts are read as strictly as the file around them.
    priv = loadJsonText(privateJwk);
    pub = loadJsonText(publicJwk);
    const seed = strictB64url(member(priv, 'd'));
    if (seed.length !== 32) throw new Error('not a 32-byte seed');
    x = ed25519PublicX(seed);
  } catch (e) {
    if (e instanceof JsonTextProblem && e.message !== NOT_JSON_TEXT) throw damaged(e.message);
    throw damaged('its Ed25519 key cannot be read');
  }
  const privateObj = priv as Record<string, unknown>;
  if (
    !isJsonObject(pub) ||
    get(pub, 'kty') !== 'OKP' ||
    get(pub, 'crv') !== 'Ed25519' ||
    get(pub, 'x') !== x ||
    (has(privateObj, 'x') && privateObj.x !== x)
  ) {
    throw damaged('its public key does not match its private key');
  }
}

/**
 * Read an identity file: a regular file of at most 1 MiB, holding UTF-8 JSON
 * text that is an object, nested at most 64 levels, with no repeated member
 * name, no integer longer than 4300 digits and no lone surrogate in any
 * string. The file is opened without following a link and without waiting on
 * a FIFO, and the opened file is what is checked, so it cannot be swapped in
 * between (Python's `_read_json_file`).
 *
 * Files found in the keystore are never read through a link. A path the user
 * names (`followLinks`), such as a Kubernetes Secret volume where every file
 * is a link, is resolved first; the file it leads to gets the same checks,
 * and must still be that file when it is opened.
 *
 * @throws NodeJS.ErrnoException with code ENOENT when there is no file, or
 *   another system error when it cannot be opened.
 * @throws IdentityDamagedError for anything else wrong with it.
 */
export function readIdentityFile(
  file: string,
  opts: { followLinks?: boolean; ownerOnly?: boolean } = {}
): { data: Record<string, unknown>; raw: Buffer } {
  if (opts.ownerOnly && opts.followLinks) {
    const link = linkOwnerProblem(file);
    if (link) throw new IdentityExposedError(link);
  }
  const flags =
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  // A path named explicitly (--key) may be a link, as Kubernetes Secret
  // volumes are: it is resolved first, and the strict rules apply to the
  // target, which must still be the same file when it is opened.
  let target = file;
  let resolved: fs.Stats | undefined;
  if (opts.followLinks) {
    try {
      // The operating system's realpath follows each link before it applies
      // "..", as Python and Go do (the JavaScript one tidies ".." first). A
      // trailing slash is dropped first, as Python's realpath drops it.
      target = fs.realpathSync.native(withoutTrailingSlashes(file));
    } catch (e) {
      // A loop of links leads to no file; Python's realpath gives the link
      // back, which is not a regular file.
      if ((e as NodeJS.ErrnoException).code === 'ELOOP') throw damaged('it is not a regular file');
      throw e;
    }
    resolved = fs.lstatSync(target);
    // Not even opened: opening a device or a FIFO can have effects.
    if (!resolved.isFile()) throw damaged('it is not a regular file');
  }
  let fd: number;
  try {
    fd = fs.openSync(target, flags);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') throw e;
    let isLink = false;
    try {
      isLink = fs.lstatSync(target).isSymbolicLink();
    } catch {
      isLink = false;
    }
    if (isLink) throw damaged('it is not a regular file');
    throw e;
  }
  let raw: Buffer;
  try {
    const info = fs.fstatSync(fd);
    if (!info.isFile()) throw damaged('it is not a regular file');
    if (resolved && (info.dev !== resolved.dev || info.ino !== resolved.ino)) {
      throw damaged('it was replaced while it was being read');
    }
    if (opts.ownerOnly) {
      // The file holds a private key: only its owner may read or change it.
      const problem = privateFileProblem(info);
      if (problem) throw new IdentityExposedError(opts.followLinks ? problem : aboutIdentity(problem, file));
    }
    if (info.size > MAX_IDENTITY_FILE_BYTES) throw damaged('it is too large');
    const buffer = Buffer.alloc(MAX_IDENTITY_FILE_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const got = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (got === 0) break;
      length += got;
    }
    raw = buffer.subarray(0, length);
  } finally {
    fs.closeSync(fd);
  }
  if (raw.length > MAX_IDENTITY_FILE_BYTES) throw damaged('it is too large');
  // Depth first, from the raw text, whatever else is wrong with it.
  if (nestingTooDeep(raw, MAX_FILE_DEPTH)) throw damaged(TOO_DEEP_TEXT);
  let text: string;
  try {
    text = UTF8.decode(raw);
  } catch {
    throw damaged('it is not UTF-8 text');
  }
  let data: unknown;
  try {
    data = loadJsonText(text, true);
  } catch (e) {
    throw damaged((e as JsonTextProblem).message);
  }
  if (!isJsonObject(data)) throw damaged('it is not a JSON object');
  if (!allTextWellFormed(data)) throw damaged('it holds text that is not valid Unicode');
  return { data, raw: Buffer.from(raw) };
}

/** `readIdentityFile`, or undefined when the file is missing or cannot be used. */
function tryReadIdentityFile(file: string): Record<string, unknown> | undefined {
  try {
    return readIdentityFile(file).data;
  } catch {
    return undefined;
  }
}

/** Same Ed25519 public key in two public JWK strings. */
function samePublicKey(a: unknown, b: unknown): boolean {
  try {
    const x = parsePyJson(a as string) as Record<string, unknown>;
    const y = parsePyJson(b as string) as Record<string, unknown>;
    return (
      isJsonObject(x) && isJsonObject(y) && typeof x.x === 'string' && x.x === y.x &&
      x.kty === y.kty && x.crv === y.crv
    );
  } catch {
    return false;
  }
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

// ---------------------------------------------------------------------------
// The post-quantum key
// ---------------------------------------------------------------------------

/**
 * Check a saved SLH-DSA-SHA2-128s key: the sizes, and that the public key is
 * the one the secret key makes (the Rust core derives it again).
 */
function checkSlhDsa128Key(key: StoredKey): void {
  let algorithm: string;
  let publicKey: Uint8Array;
  try {
    ({ algorithm, rawKey: publicKey } = decodeMultikey(key.publicKey));
  } catch {
    throw new IdentityDamagedError(`saved ${key.alg} public key is not a Multikey`);
  }
  if (algorithm !== SLHDSA128 || publicKey.length !== SLHDSA128_PUBLIC_KEY_SIZE) {
    throw new IdentityDamagedError(`saved ${key.alg} public key is not an ${SLHDSA128} key`);
  }
  if (key.privateKey.length !== SLHDSA128_SECRET_KEY_SIZE) {
    throw new IdentityDamagedError(`saved ${key.alg} private key is the wrong size`);
  }
  let made: Uint8Array;
  try {
    made = slhdsa128PublicKey(key.privateKey);
  } catch {
    made = new Uint8Array(0);
  }
  if (made.length !== publicKey.length || !made.every((b, i) => b === publicKey[i])) {
    throw new IdentityDamagedError(`saved ${key.alg} public key does not match its private key`);
  }
}

/**
 * Check that a saved key is whole and that its two halves belong together.
 *
 * An ML-DSA-44 private key must be exactly the one key generation makes for
 * its public key: the shared, deterministic check in `./mldsa44-check` (a
 * port of `vouch/mldsa_check.py`, which the Rust core and the Go sidecar
 * follow too). It needs no post-quantum package and makes no signature, so
 * every reader gives the same answer for every key.
 *
 * @throws IdentityDamagedError the key is the wrong size, or its public half
 *   does not belong to its private half.
 */
export function checkStoredKey(key: StoredKey): void {
  if (key.alg === SLHDSA128) {
    checkSlhDsa128Key(key);
    return;
  }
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
  if (!mldsa44KeysMatch(publicKey, key.privateKey)) {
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
    const knownAlg = typeof alg === 'string' && Object.prototype.hasOwnProperty.call(KEY_SLOTS, alg);
    if (!knownAlg && keyId !== MLDSA44_KEY_ID) {
      // A key type this release does not know. Keep it as it is. (A row in
      // "#key-3" that names another algorithm than SLH-DSA-SHA2-128s is
      // still an unknown key, as it was before that slot had an owner.)
      unknown.push(row);
      continue;
    }
    // The algorithm the row is read as: the one it names, else ML-DSA-44 (a
    // row in its slot). A row in the ML-DSA-44 slot, or one that names a
    // post-quantum algorithm, must be exactly that algorithm's key in its
    // own slot.
    const name = knownAlg ? (alg as string) : MLDSA44;
    if (!knownAlg || KEY_SLOTS[alg as string] !== keyId || typeof publicKey !== 'string') {
      throw damaged(`its ${name} entry is malformed`);
    }
    if (loaded.some((key) => key.alg === alg)) throw damaged(`it holds two ${name} keys`);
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
            canonicalB64(member(sealed, 'nonce'), 'bad nonce'),
            canonicalB64(member(sealed, 'ciphertext'), 'bad ciphertext'),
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
      throw damaged(`its ${name} key cannot be read`);
    }
    const stored: StoredKey = {
      id: keyId as string,
      alg: alg as string,
      publicKey: alg === MLDSA44 ? currentMlDsa44Multikey(publicKey) : publicKey,
      privateKey,
    };
    checkStoredKey(stored);
    loaded.push(stored);
  }
  return { loaded, unknown };
}

// The ML-DSA-44 public-key code this package wrote before it moved to the
// registered mldsa-44-pub code (0x1210): 0x1207, as a varint.
const RETIRED_MLDSA44_PUB_PREFIX = multicodecVarint(0x1207);

/**
 * The saved ML-DSA-44 public key, written under the current multicodec.
 *
 * Identity files saved before the move to the registered ML-DSA-44 code hold
 * the key under the retired code. Only this reader of saved files translates
 * it (the row was still checked and opened under the text it was saved with);
 * a key written that way is refused everywhere else, and the next save writes
 * the current form. Mirrors `vouch.keys._current_mldsa44_multikey`.
 */
export function currentMlDsa44Multikey(publicKey: string): string {
  let raw: Uint8Array;
  try {
    raw = publicKey.startsWith('z') ? b58decode(publicKey.slice(1)) : new Uint8Array();
  } catch {
    return publicKey;
  }
  if (
    raw.length === 2 + MLDSA44_PUBLIC_KEY_SIZE &&
    raw[0] === RETIRED_MLDSA44_PUB_PREFIX[0] &&
    raw[1] === RETIRED_MLDSA44_PUB_PREFIX[1]
  ) {
    return encodeMLDSA44Public(raw.slice(2));
  }
  return publicKey;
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

// ---------------------------------------------------------------------------
// File-backed store
// ---------------------------------------------------------------------------

/** One saved identity, as `identities()` lists it. */
export interface SavedIdentityEntry {
  did: string;
  /** True when its private key is locked with a passphrase. */
  locked: boolean;
  /** "current" for the layout `vouch init` writes, "earlier" for files from earlier releases of this store. */
  layout: 'current' | 'earlier';
  file: string;
}

/**
 * The identity files under ~/.vouch/keys (or `keys` in `$VOUCH_DIR`), in the
 * layout `vouch init` writes.
 *
 * With a `password`, the private keys are sealed with scrypt +
 * ChaCha20-Poly1305. With no password they are written in plaintext and a
 * warning is logged; pass a password.
 */
export class EncryptedFileKeyStore implements KeyStore {
  readonly name = 'encrypted-file';
  private readonly keyDir: string;
  private readonly password?: string;
  /** The OS vault for files sealed under a lock it keeps; undefined: find it when needed. */
  private vaultChoice?: Vault | null;
  /** Save with no lock at all (plaintext). */
  private readonly plain: boolean;
  /** Where this store looked before release 5.4, if that is another folder. */
  private readonly formerDir?: string;

  /**
   * @param opts.password lock new files with this passphrase.
   * @param opts.vault the OS vault to keep a new file's lock in, and to open
   *   vault-locked files with; null for none. By default the vouch-sidecar
   *   binary is found when it is first needed.
   * @param opts.plain save new files with no lock at all, readable by anyone
   *   who can read the file.
   */
  constructor(opts?: { keyDir?: string; password?: string; vault?: Vault | null; plain?: boolean }) {
    this.keyDir = opts?.keyDir ?? inFolder(vouchDir(), 'keys');
    if (opts?.keyDir === undefined) this.formerDir = inFolder(vouchDir({}), 'keys');
    this.password = opts?.password;
    this.vaultChoice = opts?.vault;
    this.plain = opts?.plain ?? false;
  }

  private vault(): Vault | null {
    if (this.vaultChoice === undefined) this.vaultChoice = findVault();
    return this.vaultChoice;
  }

  /** The passphrase a passphrase-locked file opens with: the one given, else VOUCH_KEY_PASSPHRASE. */
  private openPassphrase(): string | undefined {
    return this.password || process.env.VOUCH_KEY_PASSPHRASE || undefined;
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
    const file = inFolder(this.keyDir, `${safe}.json`);
    if (isLink(file)) {
      const opens = (() => {
        try {
          fs.accessSync(file, fs.constants.R_OK);
          return true;
        } catch {
          return false;
        }
      })();
      throw new IdentityError(
        opens
          ? `the identity file ${file} is a link, and links are not followed there. Put the file itself in its place`
          : `the identity file ${file} is a link that leads to no file that can be opened. Put the file itself in its place, or remove the link`
      );
    }
    if (path.dirname(realPath(file)) !== realPath(this.keyDir)) {
      throw new Error(`unsafe key path for DID ${JSON.stringify(did)}`);
    }
    return file;
  }

  /**
   * The name the first release of this store gave a DID's file: one hyphen
   * per UTF-16 unit, so a character above U+FFFF became two. Null when it is
   * the same as `filename(did)` or not usable.
   */
  private earlierFilename(did: string): string | null {
    const safe = did.replace(/[^A-Za-z0-9._-]/g, '-').replace(/^\.+|\.+$/g, '');
    if (!safe) return null;
    const file = inFolder(this.keyDir, `${safe}.json`);
    if (file === this.filename(did)) return null;
    if (path.dirname(realPath(file)) !== realPath(this.keyDir)) return null;
    return file;
  }

  /**
   * The file that holds `did`: the one named for it, or, when there is none,
   * a file the first release of this store saved for it under the name it
   * used then, provided that file names this DID.
   */
  private locate(did: string): string {
    const file = this.filename(did);
    if (pathExists(file)) return file;
    const earlier = this.earlierFilename(did);
    if (earlier !== null && pathExists(earlier)) {
      const data = tryReadIdentityFile(earlier);
      if (data !== undefined && (isLegacyLayout(data) ? data.did : data.id) === did) return earlier;
    }
    return file;
  }

  private location(locked: boolean | string): string {
    const how = typeof locked === 'string' ? `locked by ${locked}` : locked ? 'encrypted' : 'plaintext';
    return `${this.keyDir} (${how})`;
  }

  /**
   * Save an identity as a new file.
   *
   * Saving an identity that is already saved (the same DID and the same
   * keys) changes nothing and resolves to where it is. A different identity
   * is never written over a saved file: the save fails with
   * IdentityExistsError instead. It also fails while the DID's identity is
   * still where an earlier release put it.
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

    const elsewhere = pathExists(this.locate(identity.did)) ? null : this.missing(identity.did);
    if (elsewhere instanceof IdentityError) throw elsewhere;
    fs.mkdirSync(this.keyDir, { recursive: true, mode: 0o700 });
    const file = this.filename(identity.did);
    const held = this.locate(identity.did);
    if (pathExists(held)) return this.alreadySaved(identity, held);

    // The lock, in the order every SDK uses: the passphrase given; none at
    // all when asked for; a random lock the OS vault keeps;
    // VOUCH_KEY_PASSPHRASE; else nothing is saved. A vault that VOUCH_VAULT
    // names and that refuses is an error, never passed over.
    let lock: VaultLock | undefined;
    let passphrase = this.password || undefined;
    if (!passphrase && !this.plain) {
      try {
        const vault = this.vault();
        if (vault === null) {
          throw new NoVaultError(
            `the identity ${identity.did} was not saved: ${NO_SIDECAR}. Or pass a password to lock it with`
          );
        }
        lock = vault.put(identity.did);
      } catch (error) {
        const fromEnv = process.env.VOUCH_KEY_PASSPHRASE;
        if (!(error instanceof NoVaultError) || !fromEnv) throw error;
        passphrase = fromEnv;
      }
    }
    try {
      const data = this.fileContents(identity, rows, others, lock, passphrase);
      if (lock === undefined && !passphrase) {
        // eslint-disable-next-line no-console
        console.warn(
          `vouch: saving identity ${identity.did} WITHOUT a lock; the private ` +
          'key is stored in plaintext. Leave plain unset to keep its lock in the OS vault.'
        );
      }
      sweepTemporaryFiles(file);
      createExclusively(file, pyJsonDumps(data, { indent: 2 }), identity.did);
    } catch (error) {
      if (lock !== undefined) this.vault()?.forget(lock.params);
      throw error;
    } finally {
      lock?.key.fill(0);
    }
    return this.location(lock !== undefined ? lock.words : Boolean(passphrase));
  }

  private fileContents(
    identity: StoredIdentity,
    rows: StoredKey[],
    others: Record<string, unknown>[],
    lock?: VaultLock,
    passphrase: string | undefined = this.password
  ): Record<string, unknown> {
    const data: Record<string, unknown> = {
      v: rows.length > 0 || others.length > 0 ? 2 : 1,
      id: identity.did,
      algo: 'Ed25519',
      public_key: identity.publicKeyJwk,
      encrypted: false,
    };
    if (passphrase || lock !== undefined) {
      let key: Buffer;
      if (lock !== undefined) {
        key = lock.key;
        data.kdf = { algo: VAULT_KDF, params: lock.params };
      } else {
        const salt = crypto.randomBytes(16);
        key = crypto.scryptSync(passphrase as string, salt, 32, {
          N: SCRYPT_N,
          r: SCRYPT_R,
          p: SCRYPT_P,
        });
        data.kdf = {
          algo: 'scrypt',
          params: { n: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, salt: salt.toString('base64') },
        };
      }
      const nonce = crypto.randomBytes(12);
      const ciphertext = seal(key, nonce, Buffer.from(identity.privateKeyJwk, 'utf8'));
      data.encrypted = true;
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

  /**
   * A file is already saved under this identity's name. Resolve when it holds
   * this same identity; otherwise say why the save cannot go ahead.
   */
  private alreadySaved(identity: StoredIdentity, file: string): string {
    const did = identity.did;
    const existing = tryReadIdentityFile(file);
    const legacy = existing !== undefined && isLegacyLayout(existing);
    const named = existing === undefined ? undefined : legacy ? existing.did : existing.id;
    const savedPublic = existing === undefined ? undefined : legacy ? existing.publicKeyJwk : existing.public_key;
    if (existing !== undefined && named === did && samePublicKey(savedPublic, identity.publicKeyJwk)) {
      const savedRows = !legacy && Array.isArray(existing.keys) ? existing.keys : [];
      const missing = (identity.additionalKeys ?? []).filter(
        (key) =>
          !savedRows.some(
            (row) =>
              isJsonObject(row) && row.alg === key.alg && row.id === key.id && row.public_key === key.publicKey
          )
      );
      if (missing.length === 0) {
        let locked: boolean | string = false;
        try {
          locked = isVaultLocked(existing) ? vaultWords(get(existing, 'kdf')) : isLockedData(existing);
        } catch {
          locked = false;
        }
        return this.location(locked);
      }
      const savedPostQuantum = savedRows.some((row) => isJsonObject(row) && row.alg === MLDSA44);
      if (missing.some((key) => key.alg === MLDSA44) && !savedPostQuantum) {
        throw new IdentityExistsError(
          `the identity for ${did} is already saved, and this keystore never changes a saved ` +
          `identity. To add its post-quantum key, run \`vouch init --did ${did} ` +
          '--add-post-quantum-key`'
        );
      }
    }
    throw new IdentityExistsError(`an identity is already saved for ${did}`);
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
   * @throws IdentityError the file names another DID than `did`.
   */
  async load(did: string): Promise<StoredIdentity> {
    const { data } = this.readFile(did);
    if (isLegacyLayout(data)) return this.readLegacy(did, data);
    return this.identityFromData(did, data);
  }

  /** Open the keys of a file in the layout `vouch init` writes (Python's `_identity_from_data`). */
  private identityFromData(did: string, data: Record<string, unknown>): StoredIdentity {
    const publicKey = get(data, 'public_key');
    if (typeof publicKey !== 'string' || !publicKey) throw damaged('it has no public key');
    let key: Buffer | null = null;
    let privateKey: unknown;
    if (isVaultLocked(data)) {
      // A file whose lock the OS vault keeps: a passphrase given is not used.
      const sealed = get(data, 'cipher');
      if (
        !isJsonObject(sealed) ||
        typeof get(sealed, 'nonce') !== 'string' ||
        typeof get(sealed, 'ciphertext') !== 'string'
      ) {
        throw damaged('its locked key is missing');
      }
      const nonce = canonicalB64(sealed.nonce, 'its locked key is malformed');
      const ciphertext = canonicalB64(sealed.ciphertext, 'its locked key is malformed');
      if (typeof data.id !== 'string') throw damaged("its 'id' is not a DID");
      const vault = this.vault();
      if (vault === null) throw new VaultError(`the identity ${did} cannot be opened: ${NO_SIDECAR}`);
      let lockKey: Buffer;
      try {
        lockKey = vault.get(data.id, get(get(data, 'kdf') as Record<string, unknown>, 'params'));
      } catch (error) {
        if (error instanceof VaultError && error.message.includes('malformed')) {
          throw damaged('its OS vault settings are malformed');
        }
        throw error;
      }
      key = lockKey;
      try {
        privateKey = UTF8.decode(open(key, nonce, ciphertext));
      } catch {
        throw damaged(
          'the lock the OS vault keeps does not open it, so it was changed, or its lock was replaced'
        );
      }
    } else if (isLockedData(data)) {
      const passphrase = this.openPassphrase();
      if (!passphrase) throw new IdentityLockedError('Password required to decrypt identity');
      // Check the cheap parts first, so a crafted file cannot make the reader
      // run scrypt before it can say no.
      const kdf = get(data, 'kdf');
      const settings = scryptSettings(isJsonObject(kdf) ? get(kdf, 'params') : undefined);
      const sealed = get(data, 'cipher');
      if (
        !isJsonObject(sealed) ||
        typeof get(sealed, 'nonce') !== 'string' ||
        typeof get(sealed, 'ciphertext') !== 'string'
      ) {
        throw damaged('its locked key is missing');
      }
      const nonce = canonicalB64(sealed.nonce, 'its locked key is malformed');
      const ciphertext = canonicalB64(sealed.ciphertext, 'its locked key is malformed');
      try {
        key = deriveKey(passphrase, settings);
        privateKey = UTF8.decode(open(key, nonce, ciphertext));
      } catch {
        throw new WrongPasswordError('Decryption failed. Invalid password or corrupted file.');
      }
    } else {
      if (this.password) throw notLockedError(did);
      if (!has(data, 'private_key')) throw damaged('it has no private key');
      privateKey = data.private_key;
    }

    checkEd25519Halves(privateKey, publicKey);
    const { loaded, unknown } = (() => {
      try {
        return readRows(data, key);
      } finally {
        if (isVaultLocked(data)) key?.fill(0);
      }
    })();
    if (!has(data, 'id')) throw damaged("it has no 'id' field");
    if (typeof data.id !== 'string') throw damaged("its 'id' is not a DID");
    const identity: StoredIdentity = {
      did: data.id,
      publicKeyJwk: publicKey,
      privateKeyJwk: unpaddedPrivateJwk(privateKey as string),
      additionalKeys: loaded,
    };
    if (unknown.length > 0) identity.otherKeys = unknown;
    return identity;
  }

  /** A file from an earlier release of this store (its own layout). */
  private readLegacy(did: string, data: Record<string, unknown>): StoredIdentity {
    const publicKey = get(data, 'publicKeyJwk');
    if (typeof publicKey !== 'string' || !publicKey) throw damaged('it has no public key');
    let privateKeyJwk: unknown;
    if (isLockedData(data)) {
      const passphrase = this.openPassphrase();
      if (!passphrase) throw new IdentityLockedError('Password required to decrypt identity');
      const settings = scryptSettings(get(data, 'kdf'));
      const sealed = get(data, 'cipher');
      if (!isJsonObject(sealed) || !['nonce', 'ciphertext', 'tag'].every((m) => typeof get(sealed, m) === 'string')) {
        throw damaged('its locked key is missing');
      }
      const nonce = canonicalB64(sealed.nonce, 'its locked key is malformed');
      const ciphertext = canonicalB64(sealed.ciphertext, 'its locked key is malformed');
      const tag = canonicalB64(sealed.tag, 'its locked key is malformed');
      try {
        const key = deriveKey(passphrase, settings);
        privateKeyJwk = UTF8.decode(open(key, nonce, Buffer.concat([ciphertext, tag])));
      } catch {
        throw new WrongPasswordError('Decryption failed. Invalid password or corrupted file.');
      }
    } else {
      if (this.password) throw notLockedError(did);
      if (!has(data, 'privateKeyJwk')) throw damaged('it has no private key');
      privateKeyJwk = data.privateKeyJwk;
    }
    checkEd25519Halves(privateKeyJwk, publicKey);
    if (typeof get(data, 'did') !== 'string') throw damaged("its 'did' is not a DID");
    return {
      did: data.did as string,
      publicKeyJwk: publicKey,
      privateKeyJwk: unpaddedPrivateJwk(privateKeyJwk as string),
      additionalKeys: [],
    };
  }

  /** The file saved for `did`. It has to name this exact DID. */
  private readFile(did: string): { data: Record<string, unknown>; raw: Buffer } {
    const file = this.locate(did);
    if (!pathExists(file)) throw this.missing(did);
    let found: { data: Record<string, unknown>; raw: Buffer };
    try {
      found = readIdentityFile(file, { ownerOnly: true });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') throw this.missing(did);
      throw e;
    }
    const member = isLegacyLayout(found.data) ? 'did' : 'id';
    if (has(found.data, member) && found.data[member] !== did) {
      throw new IdentityError(`the keystore file for ${did} names a different identity`);
    }
    return found;
  }

  /**
   * No identity is saved for this DID. One that is still where an earlier
   * release put it is another error, so nobody makes a new key in its place.
   */
  private missing(did: string): Error {
    if (this.formerDir !== undefined) {
      const former = new EncryptedFileKeyStore({ keyDir: this.formerDir }).locate(did);
      if (pathExists(former)) {
        return new IdentityError(
          `${did} is saved in ${this.formerDir}, and VOUCH_DIR now makes this SDK look in ` +
            `${this.keyDir}. Move it: mkdir -p ${shellQuote(this.keyDir)} && ` +
            `mv ${shellQuote(former)} ${shellQuote(this.keyDir)}`
        );
      }
    }
    return new IdentityNotFoundError(`Identity ${did} not found in ${this.keyDir}`);
  }

  /**
   * Rewrite an identity saved by an earlier release of this store in the
   * layout `vouch init` writes, so `vouch init`, `vouch sidecar`, the Go
   * sidecar and `vouch-sidecar-ts` can use it. The key stays the same: the
   * file is opened with this store's password, written again under it, and
   * moved into place in one step.
   *
   * Resolves to where it is saved. Throws as `load` does, or when the file is
   * already in the current layout.
   */
  async migrate(did: string): Promise<string> {
    const target = this.filename(did);
    const file = this.locate(did);
    const { data, raw } = this.readFile(did);
    if (!isLegacyLayout(data)) {
      throw new IdentityError(`the identity file for ${did} is already in the layout vouch init uses`);
    }
    const identity = this.readLegacy(did, data);
    const text = pyJsonDumps(this.fileContents(identity, [], []), { indent: 2 });
    const temporary = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    const fd = fs.openSync(temporary, 'wx', 0o600);
    try {
      try {
        writeAll(fd, Buffer.from(text, 'utf8'));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      // Replace the file only if it is still the one that was read.
      if (!fs.readFileSync(file).equals(raw)) {
        throw new IdentityError(`the identity file for ${did} changed while it was being converted; try again`);
      }
      if (file === target) {
        fs.renameSync(temporary, target);
      } else {
        // Saved under the first release's name: write the file under its
        // own name (never over another), then remove the old one.
        createExclusively(target, text, did);
        fs.rmSync(file);
      }
    } finally {
      fs.rmSync(temporary, { force: true });
    }
    fs.chmodSync(target, 0o600);
    return this.location(Boolean(this.password));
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
      return isLockedData(this.readFile(did).data);
    } catch {
      return false;
    }
  }

  /**
   * The public key JWK saved for `did` in the layout `vouch init` writes, or
   * null when this store does not hold that identity in that layout.
   * Different DIDs can map to the same file name, so the file has to name
   * this exact DID. No password is needed.
   */
  getPublicKey(did: string): string | null {
    let file: string;
    try {
      file = this.filename(did);
    } catch {
      return null;
    }
    const data = tryReadIdentityFile(file);
    if (data === undefined || isLegacyLayout(data) || data.id !== did) return null;
    const publicKey = data.public_key;
    return typeof publicKey === 'string' && publicKey ? publicKey : null;
  }

  /**
   * The saved identities, by the rules the Python keystore lists them: every
   * readable `*.json` file that is not hidden and names its DID. Files from
   * earlier releases of this store are listed with `layout: "earlier"`.
   */
  identities(): SavedIdentityEntry[] {
    let names: string[];
    try {
      names = fs.readdirSync(this.keyDir);
    } catch {
      return [];
    }
    const out: SavedIdentityEntry[] = [];
    for (const name of names.sort()) {
      if (!name.endsWith('.json') || name.startsWith('.')) continue;
      const file = inFolder(this.keyDir, name);
      const data = tryReadIdentityFile(file);
      if (data === undefined) continue;
      const legacy = isLegacyLayout(data);
      const did = legacy ? data.did : data.id;
      if (typeof did !== 'string' || !did) continue;
      let locked: boolean;
      try {
        locked = isLockedData(data);
      } catch {
        continue;
      }
      out.push({ did, locked, layout: legacy ? 'earlier' : 'current', file });
    }
    return out;
  }

  /** The DIDs of the saved identities, in either layout, sorted. */
  async list(): Promise<string[]> {
    return [...new Set(this.identities().map((entry) => entry.did))].sort();
  }

  /**
   * Remove a stored identity. A damaged file under its name is removed too;
   * a readable file that names a different identity is left alone, and so is
   * a file that cannot be read at all (no permission, say), since what it
   * holds is not known.
   *
   * @throws IdentityError for a folder or another identity's file, or the
   *   system error that stopped the file from being read.
   */
  async delete(did: string): Promise<void> {
    const safe = did.replace(/[^A-Za-z0-9._-]/gu, '-').replace(/^\.+|\.+$/g, '');
    if (safe && isLink(inFolder(this.keyDir, `${safe}.json`))) {
      fs.rmSync(inFolder(this.keyDir, `${safe}.json`)); // only the link goes
      return;
    }
    const file = this.locate(did);
    let info: fs.Stats;
    try {
      info = fs.lstatSync(file);
    } catch {
      return;
    }
    if (info.isDirectory()) {
      throw new IdentityError(`the keystore entry for ${did} is a folder, so it was left as it is`);
    }
    let data: Record<string, unknown> | undefined;
    try {
      data = readIdentityFile(file).data;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return;
      // Only a file that was read and found damaged is known to hold nothing usable.
      if (!(e instanceof IdentityDamagedError)) throw e;
    }
    if (data !== undefined) {
      const named = isLegacyLayout(data) ? data.did : data.id;
      if (named !== did) {
        throw new IdentityError(
          `the keystore file for ${did} holds a different identity, so it was left as it is`
        );
      }
    }
    fs.rmSync(file);
    // The lock the OS vault kept for it opens nothing any more.
    if (data !== undefined && isVaultLocked(data)) {
      this.vault()?.forget(get(get(data, 'kdf') as Record<string, unknown>, 'params'));
    }
  }
}

/** True when `file` is itself a link, wherever it leads. */
function isLink(file: string): boolean {
  try {
    return fs.lstatSync(file).isSymbolicLink();
  } catch {
    return false;
  }
}

/** True when something (even a broken link) is at `file`. */
function pathExists(file: string): boolean {
  try {
    fs.lstatSync(file);
    return true;
  } catch {
    return false;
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

/** `file` without the slashes at its end ("/" itself is kept). */
function withoutTrailingSlashes(file: string): string {
  const trimmed = file.replace(/\/+$/, '');
  return trimmed === '' && file.startsWith('/') ? '/' : trimmed;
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
      const leftover = inFolder(dir, name);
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
 *   1. `VOUCH_KEY=ephemeral` (or `ephemeral:<domain>`): memory only.
 *   2. The file store locked with a password given as the argument.
 *   3. The file store, when the vouch-sidecar binary is installed or
 *      `VOUCH_KEY_PASSPHRASE` is set. A new identity's lock goes to the OS
 *      vault, else `VOUCH_KEY_PASSPHRASE` locks it: the order every SDK
 *      saves in. A file saved before with a passphrase opens with
 *      `VOUCH_KEY_PASSPHRASE`. Nothing is asked of the vault until a save
 *      or a load needs it.
 *   4. `null` (no secure persistence available; the caller keeps the
 *      identity in memory and tells the user).
 */
export function openKeystore(password?: string): KeyStore | null {
  const key = (process.env.VOUCH_KEY ?? '').trim();
  if (key === 'ephemeral' || key.startsWith('ephemeral:')) return new MemoryKeyStore();
  if (password) return new EncryptedFileKeyStore({ password });
  const vault = findVault();
  if (vault !== null || process.env.VOUCH_KEY_PASSPHRASE) return new EncryptedFileKeyStore({ vault });
  return null;
}
