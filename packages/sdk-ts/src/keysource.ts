/**
 * Where the signing key is: `VOUCH_KEY`, and the key file format.
 *
 * A port of `vouch/keys/source.py` and `vouch/keys/keyfile.py` (the Python SDK
 * is the reference), so one `VOUCH_KEY` and one key file mean the same key in
 * every SDK and in the sidecar.
 *
 * `VOUCH_KEY` says where the key is, in one of these forms:
 *
 * - a file path: a key file (a JSON object with `id` and Multikey
 *   `verificationMethod` entries carrying `secretKeyMultibase`; `vouch init`
 *   and `vouch keys convert` write one), a private JWK file, or a text file
 *   holding a private Multikey;
 * - a private Multikey given inline (`z3u2...`), or a private JWK or a key
 *   file given inline (`{...}`);
 * - `ephemeral` or `ephemeral:<domain>`: a throwaway identity for one run;
 * - `kms:aws:<key>` / `kms:gcp:<key>`: read by the Python SDK and the
 *   sidecar. This SDK names them and refuses them plainly.
 *
 * `keyring:<did>` was removed and is refused with what to do.
 *
 * `VOUCH_DID` says which DID to sign as when the key does not name one. The
 * names release 4.0 removed (`VOUCH_PRIVATE_KEY` and the rest) are refused
 * by name. No message ever repeats a key.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { PrivateFileError, linkOwnerProblem, privateFileProblem, readPrivateFile } from './file-mode';
import { parseKeyJson } from './key-json';
import { slhdsa128PublicKey } from './data-integrity-hybrid';
import { loadJsonText, MLDSA_KEY_ID, SLHDSA128, SLHDSA128_KEY_ID, type StoredKey } from './keystore';
import { mldsaKeysMatch } from './mldsa-check';
import {
  ED25519_PRIV_PREFIX,
  MAX_BASE58_LEN,
  MLDSA_ALGORITHMS,
  REASON_PQ_KEY_NOT_BASE64URL,
  b58decode,
  decode as decodeMultikey,
  encodeEd25519Public,
  encodeMLDSAPublic,
  encodeSLHDSA128Public,
} from './multikey';
import { proofCall } from './proof-rules';
import { expandHome } from './readfile';
import { Signer } from './signer';

export const KEY_ENV = 'VOUCH_KEY';
export const DID_ENV = 'VOUCH_DID';
export const PASSPHRASE_ENV = 'VOUCH_KEY_PASSPHRASE';

/** Names release 4.0 removed, with what to use instead (as in Python). */
export const REMOVED_KEY_ENVS: Readonly<Record<string, string>> = Object.freeze({
  VOUCH_PRIVATE_KEY: 'VOUCH_KEY (the key inline, or a file path)',
  VOUCH_ED25519_SEED: 'VOUCH_KEY (a private Multikey inline, or a file path)',
  VOUCH_PRIVATE_SEED: 'VOUCH_KEY (a private Multikey inline, or a file path)',
  VOUCH_KEYSTORE: 'VOUCH_KEY with a file path',
  VOUCH_SIDECAR_KMS: 'VOUCH_KEY=kms:aws:<key-arn> or kms:gcp:<resource>',
  VOUCH_AUTO_IDENTITY: 'VOUCH_KEY=ephemeral or ephemeral:<domain>',
  VOUCH_AUTO_IDENTITY_DOMAIN: 'VOUCH_KEY=ephemeral:<domain>',
  VOUCH_KEY_PASSWORD: 'VOUCH_KEY_PASSPHRASE',
});

/** `VOUCH_KEY` does not name a usable key. */
export class KeySourceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeySourceError';
  }
}

/** A key file that cannot be used, with the reason. */
export class KeyFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeyFileError';
  }
}

/** What `VOUCH_KEY` names. */
export interface KeySpec {
  /**
   * `inline` (`value` is a private JWK or a key file, as JSON), `file`
   * (`value` is the path), `kms` (`value` is
   * `aws:<arn>` or `gcp:<resource>`) or `ephemeral` (`value` is the domain, or
   * empty).
   */
  kind: 'inline' | 'file' | 'kms' | 'ephemeral';
  value: string;
}

/** An identity's keys as a key file holds them. */
export interface KeyFile {
  did: string;
  /** The 32-byte Ed25519 seed. */
  ed25519Seed: Uint8Array;
  /** The ML-DSA key (of any level), when the file holds one. */
  mldsa?: { publicKey: Uint8Array; secretKey: Uint8Array };
  /** The SLH-DSA-SHA2-128s key, when the file holds one. */
  slhdsa128?: { publicKey: Uint8Array; secretKey: Uint8Array };
}

/** A key read from `VOUCH_KEY`: the private JWK, and the DID and the post-quantum keys its file holds. */
export interface LoadedKey {
  privateKeyJwk: string;
  /** The DID the key file names, or undefined for a bare key. */
  did?: string;
  mldsa?: { publicKey: Uint8Array; secretKey: Uint8Array };
  slhdsa128?: { publicKey: Uint8Array; secretKey: Uint8Array };
}

/** The post-quantum keys of a key read from `VOUCH_KEY`, as an identity keeps its further keys. */
export function furtherKeysOf(key: LoadedKey): StoredKey[] {
  const rows: StoredKey[] = [];
  if (key.mldsa) {
    const publicKey = encodeMLDSAPublic(key.mldsa.publicKey);
    rows.push({
      id: MLDSA_KEY_ID,
      alg: decodeMultikey(publicKey).algorithm,
      publicKey,
      privateKey: key.mldsa.secretKey,
    });
  }
  if (key.slhdsa128) {
    rows.push({
      id: SLHDSA128_KEY_ID,
      alg: SLHDSA128,
      publicKey: encodeSLHDSA128Public(key.slhdsa128.publicKey),
      privateKey: key.slhdsa128.secretKey,
    });
  }
  return rows;
}

const MAX_KEY_FILE_BYTES = 1024 * 1024;

const HEX_SEED = /^[0-9A-Fa-f]{64}$/;
const BASE64_RUN = /^[A-Za-z0-9+/_-]{43,88}={0,2}$/;

/** Why `VOUCH_KEY=keyring:<did>` is refused, the same words in every SDK. */
export const KEYRING_REMOVED =
  'VOUCH_KEY=keyring:<did> was removed: a saved identity now stays in ' +
  '~/.vouch/keys, and its lock is kept in the OS vault (the macOS Keychain, Windows DPAPI, ' +
  'or the TPM or Secret Service on Linux). Unset VOUCH_KEY to use the identity `vouch init` ' +
  'saved, or run `vouch init` to make one';

/** The one message for a value that looks like a raw key; it never repeats it. */
export const RAW_KEY_MESSAGE =
  'VOUCH_KEY looks like raw key material, which it does not accept: give a key file ' +
  'path, kms:aws:<key-arn>, kms:gcp:<resource>, a private Multikey ' +
  '(z...), a private JWK ({...}), or ephemeral';

const OLDER_FORMAT =
  'this is an older key file (a JWK or an identity file); convert it once with ' +
  '`vouch keys convert <file> --out <new file>`';

function b64url(raw: Uint8Array): string {
  return Buffer.from(raw).toString('base64url');
}

function startsWith(raw: Uint8Array, prefix: Uint8Array): boolean {
  if (raw.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (raw[i] !== prefix[i]) return false;
  return true;
}

function ed25519PublicOf(seed: Uint8Array): Uint8Array {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed)]);
  const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const jwk = crypto.createPublicKey(key).export({ format: 'jwk' }) as { x: string };
  return new Uint8Array(Buffer.from(jwk.x, 'base64url'));
}

/** The private JWK (compact JSON) for a 32-byte Ed25519 seed. */
export function ed25519SeedToJwk(seed: Uint8Array): string {
  return JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: b64url(seed), x: b64url(ed25519PublicOf(seed)) });
}

/**
 * A private Ed25519 Multikey (`ed25519-priv`, 32-byte seed) as a JWK.
 *
 * @throws KeySourceError it is not one.
 */
export function privateMultikeyToJwk(text: string): string {
  const value = text.trim();
  let decoded: Uint8Array;
  try {
    if (!value.startsWith('z') || value.length > MAX_BASE58_LEN) throw new Error();
    decoded = b58decode(value.slice(1));
  } catch {
    throw new KeySourceError('VOUCH_KEY is not a private Ed25519 Multikey');
  }
  if (!startsWith(decoded, ED25519_PRIV_PREFIX) || decoded.length !== 34) {
    throw new KeySourceError('VOUCH_KEY is not a private Ed25519 Multikey');
  }
  return ed25519SeedToJwk(decoded.slice(2));
}

function looksLikeRawKey(text: string): boolean {
  if (text.includes('\n') || text.includes('\r') || text.startsWith('-----BEGIN')) return true;
  return HEX_SEED.test(text) || BASE64_RUN.test(text);
}

/**
 * Read one `VOUCH_KEY` value.
 *
 * @throws KeySourceError the value is none of the accepted forms.
 */
export function parseKeySpec(value: string): KeySpec {
  const text = value.trim();
  if (!text) throw new KeySourceError('VOUCH_KEY is empty');
  if (text === 'ephemeral') return { kind: 'ephemeral', value: '' };
  if (text.startsWith('ephemeral:')) {
    const domain = text.slice('ephemeral:'.length).trim();
    if (!domain) throw new KeySourceError('VOUCH_KEY=ephemeral: needs a domain after the colon');
    return { kind: 'ephemeral', value: domain };
  }
  if (text.startsWith('keyring:')) throw new KeySourceError(KEYRING_REMOVED);
  if (text.startsWith('kms:')) {
    const rest = text.slice('kms:'.length);
    const colon = rest.indexOf(':');
    const provider = colon < 0 ? rest : rest.slice(0, colon);
    const ref = colon < 0 ? '' : rest.slice(colon + 1);
    if ((provider !== 'aws' && provider !== 'gcp') || !ref) {
      throw new KeySourceError('VOUCH_KEY=kms: needs kms:aws:<key-arn> or kms:gcp:<resource>');
    }
    return { kind: 'kms', value: `${provider}:${ref}` };
  }
  if (text.startsWith('{')) {
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      throw new KeySourceError('VOUCH_KEY looks like a JWK but is not valid JSON');
    }
    const obj = data as Record<string, unknown> | null;
    if (!obj || typeof obj !== 'object' || Array.isArray(obj) || !(obj.d || obj.verificationMethod)) {
      throw new KeySourceError('VOUCH_KEY is neither a private JWK nor a key file');
    }
    return { kind: 'inline', value: text };
  }
  if (text.startsWith('z') && !text.includes(path.sep) && !text.includes('/') && !fs.existsSync(text)) {
    return { kind: 'inline', value: privateMultikeyToJwk(text) };
  }
  let file: string;
  try {
    file = expandHome(text, undefined, 'VOUCH_KEY');
  } catch (error) {
    throw new KeySourceError((error as Error).message);
  }
  if (looksLikeRawKey(text) && !fs.existsSync(file)) throw new KeySourceError(RAW_KEY_MESSAGE);
  return { kind: 'file', value: file };
}

/**
 * What `VOUCH_KEY` names, or null when it is not set.
 *
 * @throws KeySourceError it is set but names no usable key, or a removed
 *   setting (`VOUCH_PRIVATE_KEY` and the rest) is still set.
 */
export function keySpec(env: Record<string, string | undefined> = process.env): KeySpec | null {
  for (const [name, instead] of Object.entries(REMOVED_KEY_ENVS)) {
    if (env[name]) throw new KeySourceError(`${name} was removed in release 4.0: use ${instead}`);
  }
  const value = env[KEY_ENV];
  if (value === undefined || !value.trim()) return null;
  return parseKeySpec(value);
}

/** One of the core's secret-key rules, its refusal as a KeyFileError with the core's text. */
function secretRule<T>(request: Record<string, unknown>): T {
  try {
    return proofCall<T>(request);
  } catch (error) {
    throw new KeyFileError((error as Error).message);
  }
}

/**
 * Read a `secretKeyMultibase` value: the algorithm and the raw secret key (in
 * the core). An Ed25519 key is base58btc ("z"); an ML-DSA key of any level is
 * base64url ("u"), as the W3C draft writes it.
 */
function decodeSecret(value: unknown): { algorithm: string; raw: Uint8Array } {
  const answer = secretRule<{ algorithm: string; secretKey: string }>({
    op: 'secretMultikeyDecode',
    secretKeyMultibase: typeof value === 'string' ? value : null,
  });
  const raw = new Uint8Array(Buffer.from(answer.secretKey, 'base64'));
  if (!['Ed25519', SLHDSA128, ...(MLDSA_ALGORITHMS as readonly string[])].includes(answer.algorithm)) {
    throw new KeyFileError('secretKeyMultibase carries an unknown key type');
  }
  return { algorithm: answer.algorithm, raw };
}

/** A secret key as a `secretKeyMultibase` value (in the core). */
function encodeSecret(algorithm: string, raw: Uint8Array): string {
  return secretRule<{ secretKeyMultibase: string }>({
    op: 'secretMultikeyEncode',
    algorithm,
    secretKey: Buffer.from(raw).toString('base64'),
  }).secretKeyMultibase;
}

const TOP_MEMBERS = new Set(['@context', 'id', 'verificationMethod']);
const METHOD_MEMBERS = new Set(['id', 'type', 'controller', 'publicKeyMultibase', 'secretKeyMultibase']);

/**
 * Read and check a key file's JSON text, as `vouch.keys.keyfile.loads` does.
 *
 * @throws KeyFileError the text is not a key file, or a key in it does not
 *   hold together.
 */
export function readKeyFile(text: string): KeyFile {
  let data: unknown;
  try {
    data = loadJsonText(text, true);
  } catch (error) {
    throw new KeyFileError(`the key file is not valid JSON: ${(error as Error).message}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new KeyFileError('the key file must be a JSON object');
  }
  const obj = data as Record<string, unknown>;
  if (!('verificationMethod' in obj) && ['kty', 'd', 'private_key', 'public_key', 'encrypted'].some((k) => k in obj)) {
    throw new KeyFileError(OLDER_FORMAT);
  }
  const unknown = Object.keys(obj).filter((k) => !TOP_MEMBERS.has(k)).sort();
  if (unknown.length) throw new KeyFileError(`the key file has an unknown member '${unknown[0]}'`);
  const did = obj.id;
  if (typeof did !== 'string' || !did.startsWith('did:')) {
    throw new KeyFileError('the key file must name its identity: "id" is a DID');
  }
  const methods = obj.verificationMethod;
  if (!Array.isArray(methods) || methods.length === 0) {
    throw new KeyFileError('the key file\'s "verificationMethod" must be a list of Multikey objects');
  }
  const held: Partial<KeyFile> = {};
  methods.forEach((method, index) => {
    try {
      readMethod(did, method, held);
    } catch (error) {
      throw new KeyFileError(`key ${index + 1} of the key file: ${(error as Error).message}`);
    }
  });
  if (held.ed25519Seed === undefined) throw new KeyFileError('the key file holds no Ed25519 key (#key-1)');
  return { did, ...held, ed25519Seed: held.ed25519Seed };
}

/** Read one key of a key file into `held`. */
function readMethod(did: string, method: unknown, held: Partial<KeyFile>): void {
  if (!method || typeof method !== 'object' || Array.isArray(method)) throw new KeyFileError('it is not an object');
  const m = method as Record<string, unknown>;
  const unknown = Object.keys(m).filter((k) => !METHOD_MEMBERS.has(k)).sort();
  if (unknown.length) throw new KeyFileError(`unknown member '${unknown[0]}'`);
  if (m.type !== 'Multikey') throw new KeyFileError('its "type" must be "Multikey"');
  if (m.controller !== did) throw new KeyFileError(`its controller is not ${did}`);
  const { algorithm, raw } = decodeSecret(m.secretKeyMultibase);
  const publicText = m.publicKeyMultibase;
  if (algorithm === 'Ed25519') {
    if (held.ed25519Seed !== undefined) throw new KeyFileError('the key file holds two Ed25519 keys');
    if (m.id !== `${did}#key-1`) throw new KeyFileError(`the Ed25519 key's id must be ${did}#key-1`);
    if (publicText !== encodeEd25519Public(ed25519PublicOf(raw))) {
      throw new KeyFileError('its publicKeyMultibase does not match its secret key');
    }
    held.ed25519Seed = raw;
    return;
  }
  if (algorithm === SLHDSA128) {
    if (held.slhdsa128 !== undefined) throw new KeyFileError('the key file holds two SLH-DSA keys');
    if (m.id !== `${did}#key-3`) throw new KeyFileError(`the SLH-DSA key's id must be ${did}#key-3`);
    let publicKey: Uint8Array;
    try {
      publicKey = slhdsa128PublicKey(raw);
    } catch {
      throw new KeyFileError('its secret key does not hold its own public key');
    }
    if (publicText !== encodeSLHDSA128Public(publicKey)) {
      throw new KeyFileError('its publicKeyMultibase does not match its secret key');
    }
    held.slhdsa128 = { publicKey, secretKey: raw };
    return;
  }
  if (held.mldsa !== undefined) throw new KeyFileError('the key file holds two ML-DSA keys');
  if (m.id !== `${did}#key-2`) throw new KeyFileError(`the ML-DSA key's id must be ${did}#key-2`);
  let publicKey: Uint8Array = new Uint8Array();
  try {
    if (typeof publicText === 'string') {
      const decoded = decodeMultikey(publicText);
      if (decoded.algorithm === algorithm) publicKey = decoded.rawKey;
    }
  } catch (error) {
    if ((error as Error).message === REASON_PQ_KEY_NOT_BASE64URL) throw new KeyFileError(REASON_PQ_KEY_NOT_BASE64URL);
    publicKey = new Uint8Array();
  }
  if (!mldsaKeysMatch(publicKey, raw)) {
    throw new KeyFileError('its publicKeyMultibase does not match its secret key');
  }
  held.mldsa = { publicKey, secretKey: raw };
}

/** A key file's JSON text, as `vouch.keys.keyfile.dumps` writes it. */
export function keyFileText(keys: KeyFile): string {
  if (typeof keys.did !== 'string' || !keys.did.startsWith('did:')) {
    throw new KeyFileError('a key file names its identity with a DID');
  }
  const methods: Array<Record<string, string>> = [
    {
      id: `${keys.did}#key-1`,
      type: 'Multikey',
      controller: keys.did,
      publicKeyMultibase: encodeEd25519Public(ed25519PublicOf(keys.ed25519Seed)),
      secretKeyMultibase: encodeSecret('Ed25519', keys.ed25519Seed),
    },
  ];
  if (keys.mldsa) {
    methods.push({
      id: `${keys.did}#key-2`,
      type: 'Multikey',
      controller: keys.did,
      publicKeyMultibase: encodeMLDSAPublic(keys.mldsa.publicKey),
      secretKeyMultibase: encodeSecret(decodeMultikey(encodeMLDSAPublic(keys.mldsa.publicKey)).algorithm, keys.mldsa.secretKey),
    });
  }
  if (keys.slhdsa128) {
    methods.push({
      id: `${keys.did}#key-3`,
      type: 'Multikey',
      controller: keys.did,
      publicKeyMultibase: encodeSLHDSA128Public(keys.slhdsa128.publicKey),
      secretKeyMultibase: encodeSecret(SLHDSA128, keys.slhdsa128.secretKey),
    });
  }
  return JSON.stringify({ id: keys.did, verificationMethod: methods }, null, 2) + '\n';
}

function fromKeyFileText(text: string, where: string): LoadedKey {
  const stripped = text.trim();
  if (stripped.startsWith('z')) return { privateKeyJwk: privateMultikeyToJwk(stripped) };
  let data: unknown;
  try {
    data = JSON.parse(stripped);
  } catch {
    throw new KeySourceError(`VOUCH_KEY: ${where} holds no key`);
  }
  const obj = data as Record<string, unknown> | null;
  if (obj && typeof obj === 'object' && obj.kty === 'OKP' && obj.d) return { privateKeyJwk: stripped };
  let keys: KeyFile;
  try {
    keys = readKeyFile(stripped);
  } catch (error) {
    // Fixed text: never echo what the file holds.
    if ((error as Error).message === OLDER_FORMAT) throw new KeySourceError(`VOUCH_KEY: ${where}: ${OLDER_FORMAT}`);
    throw new KeySourceError(`VOUCH_KEY: ${where} is not a key file (${(error as Error).name})`);
  }
  const out: LoadedKey = { privateKeyJwk: ed25519SeedToJwk(keys.ed25519Seed), did: keys.did };
  if (keys.mldsa) out.mldsa = keys.mldsa;
  if (keys.slhdsa128) out.slhdsa128 = keys.slhdsa128;
  return out;
}

export { KEY_FILE_READABLE, KEY_FILE_WRITABLE } from './file-mode';

/**
 * Check who else can reach a private key file (POSIX only). A key file holds
 * its keys unencrypted, so it must be private to its owner (mode 0600 or
 * 0400) and belong to the current user: any permission for the group or
 * other users refuses it. A file of root's may also be readable by its group,
 * as a Kubernetes Secret with `defaultMode: 0440` is. The file is opened and checked on the open
 * descriptor; a link at `file` must belong to the current user or root. The
 * messages never name the path, since a mistyped VOUCH_KEY may be the key.
 * Windows is not checked.
 *
 * @throws KeySourceError the file breaks the rule.
 */
export function checkKeyFileMode(file: string): void {
  if (process.platform === 'win32') return;
  const link = linkOwnerProblem(file);
  if (link) throw new KeySourceError(`VOUCH_KEY: ${link}`);
  let fd: number;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  } catch {
    return; // the read that follows reports it
  }
  try {
    const problem = privateFileProblem(fs.fstatSync(fd));
    if (problem) throw new KeySourceError(`VOUCH_KEY: ${problem}`);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * The key an inline or file `VOUCH_KEY` holds.
 *
 * @throws KeySourceError the key cannot be read, or `spec` is a kind this SDK
 *   does not read (kms, ephemeral).
 */
export function loadPrivateKey(spec: KeySpec): LoadedKey {
  if (spec.kind === 'inline') return fromKeyFileText(spec.value, 'the inline value');
  if (spec.kind === 'kms') {
    throw new KeySourceError(
      `VOUCH_KEY=${spec.kind}: is read by the Python SDK and the sidecar; this SDK reads a key file path or an inline key`,
    );
  }
  if (spec.kind !== 'file') throw new KeySourceError(`VOUCH_KEY=${spec.kind}: is not a key this reads directly`);
  let text: string;
  try {
    // Opened first, then checked on the open file: owner-only, a regular
    // file, and a link only when the link is the user's own (or root's).
    const raw = readPrivateFile(spec.value, MAX_KEY_FILE_BYTES);
    if (raw.length > MAX_KEY_FILE_BYTES) throw new KeySourceError('VOUCH_KEY: the key file is too large');
    text = raw.toString('utf8');
  } catch (error) {
    if (error instanceof KeySourceError) throw error;
    if (error instanceof PrivateFileError) throw new KeySourceError(`VOUCH_KEY: ${error.message}`);
    // Fixed text: the path came from VOUCH_KEY, which may be the key itself.
    throw new KeySourceError(`VOUCH_KEY: cannot read the key file (${(error as NodeJS.ErrnoException).code ?? 'error'})`);
  }
  return fromKeyFileText(text, 'the key file');
}

/** The did:key of a private Ed25519 JWK's public half. */
export function didKeyFor(privateKeyJwk: string): string {
  const jwk = parseKeyJson(privateKeyJwk) as { x?: string; d?: string };
  const x = jwk.x ? Buffer.from(jwk.x, 'base64url') : ed25519PublicOf(Buffer.from(jwk.d ?? '', 'base64url'));
  return `did:key:${encodeEd25519Public(new Uint8Array(x))}`;
}

/**
 * A Signer for the key `VOUCH_KEY` names (a key file or an inline key),
 * signing as `VOUCH_DID`, else the DID the key file names, else the key's
 * did:key. Null when `VOUCH_KEY` is not set or names an ephemeral key (the
 * caller makes one). A key file's post-quantum keys come along.
 *
 * @throws KeySourceError `VOUCH_KEY` names no usable key, or a removed
 *   setting is still set.
 */
export function signerFromVouchKey(
  env: Record<string, string | undefined> = process.env,
  opts?: { defaultExpirySeconds?: number },
): Signer | null {
  const spec = keySpec(env);
  if (spec === null || spec.kind === 'ephemeral') return null;
  const key = loadPrivateKey(spec);
  const did = (env[DID_ENV] ?? '').trim() || key.did || didKeyFor(key.privateKeyJwk);
  return new Signer({
    privateKey: key.privateKeyJwk,
    did,
    defaultExpirySeconds: opts?.defaultExpirySeconds,
    mldsaKey: key.mldsa,
    slhdsa128SecretKey: key.slhdsa128?.secretKey,
  });
}
