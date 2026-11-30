/**
 * Which identity the sidecar signs as, and the key it signs with.
 *
 * With nothing configured the keystore is used, the folder where `vouch init`
 * saves identities (~/.vouch/keys): the identity for --did, or the only one
 * there when --did is left out. A --key file or VOUCH_ED25519_SEED takes its
 * place, and --dev swaps in a random key for one run. When none of these
 * yields a key, startup fails: the sidecar never invents a lasting key.
 *
 * The rules and the messages follow the Python sidecar (`vouch/sidecar.py`),
 * which, like this one, opens identities locked with a passphrase.
 */

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';

import {
  checkEd25519Halves,
  EncryptedFileKeyStore,
  IdentityDamagedError,
  IdentityLockedError,
  IdentityNotFoundError,
  loadJsonText,
  MLDSA44,
  NOT_JSON_TEXT,
  readIdentityFile,
  readUnlockedKeys,
  WrongPasswordError,
  type StoredKey,
} from '../keystore';
import { decode as decodeMultikey, encodeEd25519Public } from '../multikey';
import { isJsonObject, strictB64url } from '../pycompat';
import {
  describeSystemError,
  KEY_EPHEMERAL,
  KEY_FROM_ENV,
  KEY_FROM_FILE,
  KEY_FROM_KEYSTORE,
  PASSPHRASE_ENV,
  SEED_ENV,
  SidecarError,
  type KeySource,
  type MlDsa44KeyPair,
} from './server';

/** The agent the sidecar signs as, and the key it signs with. */
export interface ResolvedIdentity {
  did: string;
  /** The 32-byte Ed25519 seed. */
  seed: Uint8Array;
  source: KeySource;
  /** The identity's saved ML-DSA-44 key, or null when the key source has none. */
  mldsa44: MlDsa44KeyPair | null;
  /** True when a key file names its identity (an identity file, not a bare JWK). */
  fileNamesIdentity: boolean;
}

/** Everything that can say which identity to use. */
export interface ResolveIdentityOptions {
  /** --did; may be empty when the key source names the DID. */
  did?: string;
  /**
   * VOUCH_DID: names the saved identity (or the DID of VOUCH_ED25519_SEED)
   * when --did is not given, as in the Python sidecar.
   */
  envDid?: string;
  /** --key */
  keyPath?: string;
  /** VOUCH_ED25519_SEED (64 hex characters). */
  seedHex?: string;
  /** --dev */
  dev?: boolean;
  /** Where `vouch init` saves identities. Default ~/.vouch/keys. */
  keystoreDir?: string;
  /** VOUCH_KEY_PASSPHRASE (or VOUCH_KEY_PASSWORD), for a locked identity. */
  passphrase?: string;
  /** Asks for the passphrase of a locked identity; resolves to "" when it cannot. */
  askPassphrase?: (did: string) => Promise<string>;
  /** Source of the --dev key. Default `crypto.randomBytes`. */
  random?: (size: number) => Uint8Array;
}


function publicFromSeed(seed: Uint8Array): Uint8Array {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const jwk = crypto.createPublicKey(key).export({ format: 'jwk' });
  return new Uint8Array(Buffer.from(jwk.x as string, 'base64url'));
}

/**
 * Check a private Ed25519 JWK (a JSON string or an object) and return its
 * 32-byte seed. The public half stated in the JWK must match the private half.
 */
export function seedFromPrivateJwk(raw: unknown): Uint8Array {
  let jwk: unknown = raw;
  if (typeof raw === 'string') {
    try {
      // As strict as an identity file: no NaN, no 4301-digit integers.
      jwk = loadJsonText(raw);
    } catch (e) {
      const problem = (e as Error).message;
      if (problem === NOT_JSON_TEXT) throw new SidecarError('the private key is not a JWK');
      throw new SidecarError(`the private key is not a JWK: ${problem}`);
    }
  }
  if (!isJsonObject(jwk) || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
    throw new SidecarError('the key must be an Ed25519 JWK (kty OKP, crv Ed25519)');
  }
  const d = jwk.d;
  if (typeof d !== 'string' || !d) {
    throw new SidecarError('the key has no private part (the JWK "d" member is missing)');
  }
  let seed: Uint8Array;
  try {
    seed = strictB64url(d);
  } catch {
    seed = new Uint8Array();
  }
  if (seed.length !== 32) {
    throw new SidecarError('the private key must be 32 bytes, base64url-encoded');
  }
  // "x", when stated, is compared as exact unpadded base64url text, as every
  // reader does. It is a public value, so a plain comparison is fine.
  if (
    Object.prototype.hasOwnProperty.call(jwk, 'x') &&
    jwk.x !== Buffer.from(publicFromSeed(seed)).toString('base64url')
  ) {
    throw new SidecarError('the public key in the key file does not match its private key');
  }
  return seed;
}

function postQuantumPair(keys: StoredKey[] | undefined): MlDsa44KeyPair | null {
  const key = (keys ?? []).find((k) => k.alg === MLDSA44);
  if (!key) return null;
  return { publicKey: decodeMultikey(key.publicKey).rawKey, secretKey: key.privateKey };
}

/** Advice for identities saved by an earlier release of the TypeScript store. */
export function earlierLayoutError(dids: string[]): SidecarError {
  const which = dids.length === 1 ? `the identity for ${dids[0]} is` : `the identities ${dids.join(', ')} are`;
  const call = dids.length === 1 ? `migrate('${dids[0]}')` : 'migrate(did) for each';
  return new SidecarError(
    `${which} saved in the earlier layout of the TypeScript keystore, which the sidecars do not ` +
    `read. Convert it once with new EncryptedFileKeyStore({ password }).${call} from ` +
    '@vouch-protocol-official/sdk, which keeps the key, then start the sidecar again'
  );
}

export function noKeyError(did?: string): SidecarError {
  if (did) {
    return new SidecarError(
      `no signing key for ${did}: create it with \`vouch init\`, or pass --key <file>. ` +
      'For local testing, --dev uses a throwaway key'
    );
  }
  return new SidecarError(
    'no signing key found: create an identity with `vouch init`, ' +
    'or pass --key <file>. For local testing, --did did:web:localhost --dev uses a ' +
    'throwaway key'
  );
}

function identityFromKeyFile(file: string, did: string | undefined): ResolvedIdentity {
  // Read by the same rules as an identity file in the keystore. A path named
  // on the command line may be a link (a Kubernetes Secret volume): it is
  // followed, and the file it leads to is checked.
  let data: Record<string, unknown>;
  try {
    data = readIdentityFile(file, { followLinks: true }).data;
  } catch (e) {
    if (e instanceof IdentityDamagedError) throw new SidecarError(`the key file is damaged: ${e.message}`);
    throw new SidecarError(`cannot read the key file: ${describeSystemError(e)}`);
  }

  const fileDid = typeof data.id === 'string' ? data.id : undefined;
  const encrypted = Object.prototype.hasOwnProperty.call(data, 'encrypted') ? data.encrypted : false;
  if (typeof encrypted !== 'boolean') {
    throw new SidecarError("the key file is damaged: its 'encrypted' member is not true or false");
  }
  if (encrypted) {
    throw new SidecarError(
      'the key file is locked with a passphrase. Keep it in the keystore and start ' +
      'the sidecar with --did, which asks for the passphrase'
    );
  }
  const privateJwk = Object.prototype.hasOwnProperty.call(data, 'private_key') ? data.private_key : data;
  if (typeof privateJwk === 'string') {
    // The JWK text inside the file is held to the same rules as the file.
    try {
      loadJsonText(privateJwk);
    } catch (e) {
      const problem = (e as Error).message;
      if (problem !== NOT_JSON_TEXT) {
        throw new SidecarError(`the key file is damaged: identity file is damaged: ${problem}`);
      }
    }
  }
  const seed = seedFromPrivateJwk(privateJwk);
  if (fileDid !== undefined) {
    // An identity file states its public key; it must be this key's.
    const checked = JSON.stringify({
      kty: 'OKP',
      crv: 'Ed25519',
      d: Buffer.from(seed).toString('base64url'),
      x: Buffer.from(publicFromSeed(seed)).toString('base64url'),
    });
    const publicKey = Object.prototype.hasOwnProperty.call(data, 'public_key') ? data.public_key : undefined;
    try {
      if (typeof publicKey !== 'string' || !publicKey) {
        throw new IdentityDamagedError('identity file is damaged: it has no public key');
      }
      checkEd25519Halves(checked, publicKey);
    } catch (e) {
      if (e instanceof IdentityDamagedError) throw new SidecarError(`the key file is damaged: ${e.message}`);
      throw e;
    }
  }

  if (did && fileDid && did !== fileDid) {
    throw new SidecarError(`the key file is for ${fileDid}, but --did is ${did}`);
  }
  const chosen = did || fileDid;
  if (!chosen) throw new SidecarError('--did is required: this key file does not name an identity');
  let keys: StoredKey[];
  try {
    keys = readUnlockedKeys({ ...data, id: fileDid || chosen });
  } catch (e) {
    throw new SidecarError(`the key file is damaged: ${(e as Error).message}`);
  }
  return {
    did: chosen,
    seed,
    source: KEY_FROM_FILE,
    mldsa44: postQuantumPair(keys),
    fileNamesIdentity: Boolean(fileDid),
  };
}

/**
 * Make sure the keystore folder can be used, as Python's KeyManager does when
 * it starts: a missing folder is made (readable by its owner only), and
 * anything else in its place, such as a file or a link that loops or leads
 * nowhere, stops startup with the folder's name.
 */
function ensureKeystoreFolder(dir: string): void {
  try {
    if (fs.statSync(dir).isDirectory()) return;
  } catch {
    // Missing, or a link that leads nowhere or loops.
  }
  let present = false;
  try {
    fs.lstatSync(dir);
    present = true;
  } catch {
    present = false;
  }
  if (present) {
    throw new SidecarError(
      `cannot use the keystore ${dir}: it is not a folder, or it is a link that loops or leads nowhere`
    );
  }
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (e) {
    throw new SidecarError(`cannot use the keystore ${dir}: ${describeSystemError(e)}`);
  }
}

async function identityFromKeystore(o: ResolveIdentityOptions): Promise<ResolvedIdentity> {
  const keyDir = o.keystoreDir;
  const listing = new EncryptedFileKeyStore({ keyDir });
  ensureKeystoreFolder(listing.directory);
  // As the Python and Go sidecars do, use only files in the layout `vouch init`
  // writes. A file from an earlier release of the TypeScript store is pointed
  // at the one-time conversion instead of being used here.
  const entries = listing.identities();
  const stored = [...new Set(entries.filter((e) => e.layout === 'current').map((e) => e.did))].sort();
  const earlier = [...new Set(entries.filter((e) => e.layout === 'earlier').map((e) => e.did))].sort();
  let did = o.did || undefined;
  if (!did) {
    if (stored.length === 0) {
      if (earlier.length > 0) throw earlierLayoutError(earlier);
      throw noKeyError();
    }
    if (stored.length > 1) {
      throw new SidecarError(
        `several identities found (${stored.join(', ')}): choose one with --did`
      );
    }
    did = stored[0];
  }
  // Read the file first, as the Python sidecar does: a damaged file is
  // reported as damaged, never as a missing key.
  let file: string;
  try {
    file = listing.filename(did);
    // A file that is not there, or cannot be seen (a folder its owner cannot
    // look into), is no key, as Python's os.path.lexists says.
    fs.lstatSync(file);
  } catch {
    throw noKeyError(did);
  }
  let saved: Record<string, unknown>;
  try {
    saved = readIdentityFile(file).data;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') throw noKeyError(did);
    if (e instanceof IdentityDamagedError) {
      throw new SidecarError(`the identity for ${did} is damaged: ${e.message}`);
    }
    throw new SidecarError(`cannot read the identity for ${did}: ${describeSystemError(e)}`);
  }
  if (saved.id !== did) {
    if (earlier.includes(did) && saved.did === did) throw earlierLayoutError([did]);
    throw new SidecarError(`the keystore file for ${did} names a different identity`);
  }

  // A passphrase set in the environment is always used, so a locked file
  // swapped for an unlocked one is noticed instead of loaded.
  let passphrase = o.passphrase ?? '';
  const open = (password: string) =>
    new EncryptedFileKeyStore({ keyDir, password: password || undefined }).load(did as string);
  let identity;
  try {
    try {
      identity = await open(passphrase);
    } catch (e) {
      if (!(e instanceof IdentityLockedError)) throw e;
      passphrase = o.askPassphrase ? await o.askPassphrase(did) : '';
      // askPassphrase throws a SidecarError when the prompt is given up (Ctrl-C).
      if (!passphrase) {
        throw new SidecarError(
          `the identity for ${did} is locked with a passphrase. Run the sidecar in a ` +
          `terminal to be asked for it, or set ${PASSPHRASE_ENV}`
        );
      }
      identity = await open(passphrase);
    }
  } catch (e) {
    if (e instanceof SidecarError) throw e;
    if (e instanceof WrongPasswordError) {
      if (e.message.includes('not locked')) throw new SidecarError(e.message);
      throw new SidecarError(`wrong passphrase for ${did}`);
    }
    if (e instanceof IdentityDamagedError) {
      throw new SidecarError(`the identity for ${did} is damaged: ${e.message}`);
    }
    if (e instanceof IdentityNotFoundError) throw noKeyError(did);
    throw new SidecarError(`cannot read the identity for ${did}: ${describeSystemError(e)}`);
  }
  if (identity.did !== did) {
    throw new SidecarError(`the keystore file for ${did} names a different identity`);
  }
  return {
    did,
    seed: seedFromPrivateJwk(identity.privateKeyJwk),
    source: KEY_FROM_KEYSTORE,
    mldsa44: postQuantumPair(identity.additionalKeys),
    fileNamesIdentity: false,
  };
}

/**
 * Work out which agent to sign as and load its key. A DID that is the did:key
 * of a different key is refused, because every credential would fail to
 * verify against it.
 */
export async function resolveIdentity(o: ResolveIdentityOptions): Promise<ResolvedIdentity> {
  const identity = await findIdentity(o);
  if (identity.did.startsWith('did:key:')) {
    const own = 'did:key:' + encodeEd25519Public(publicFromSeed(identity.seed));
    if (identity.did !== own) {
      throw new SidecarError(
        `--did ${identity.did} is the did:key of a different key; this key's did:key is ${own}`
      );
    }
  }
  return identity;
}

async function findIdentity(o: ResolveIdentityOptions): Promise<ResolvedIdentity> {
  const did = o.did || undefined;
  if (o.keyPath && o.seedHex) throw new SidecarError(`set only one of --key and ${SEED_ENV}`);

  if (o.keyPath) return identityFromKeyFile(o.keyPath, did);

  // VOUCH_DID names the identity when --did does not (a --key file and --dev
  // take the DID from --did only, as in the Python sidecar).
  const chosen = did || o.envDid || undefined;

  if (o.seedHex) {
    if (!chosen) throw new SidecarError(`--did is required with ${SEED_ENV}`);
    const hex = o.seedHex.trim();
    // The value is not echoed: it is a secret.
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new SidecarError(`${SEED_ENV} must be 64 hex characters`);
    }
    return {
      did: chosen,
      seed: new Uint8Array(Buffer.from(hex, 'hex')),
      source: KEY_FROM_ENV,
      mldsa44: null,
      fileNamesIdentity: false,
    };
  }

  if (o.dev) {
    if (!did) {
      throw new SidecarError('--did is required with --dev, for example --did did:web:localhost');
    }
    const seed = (o.random ?? ((n: number) => new Uint8Array(crypto.randomBytes(n))))(32);
    if (!(seed instanceof Uint8Array) || seed.length !== 32) {
      throw new SidecarError('generate a random key: the random source failed');
    }
    return { did, seed, source: KEY_EPHEMERAL, mldsa44: null, fileNamesIdentity: false };
  }

  return identityFromKeystore({ ...o, did: chosen });
}
