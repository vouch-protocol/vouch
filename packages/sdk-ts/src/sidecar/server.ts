/**
 * The Vouch Protocol signing sidecar (TypeScript): a small local HTTP server
 * that holds the agent's signing key in its own process, so the model that
 * asks for signatures never has the key.
 *
 * It speaks the same HTTP contract as the Python sidecar (`vouch sidecar`) and
 * the Go sidecar (`go-sidecar/cmd/vouch-sidecar`), so a tool wrapper written
 * for one works with the others. Its responses match the Python sidecar's
 * byte for byte, and carry the same content as the Go sidecar's (which writes
 * the same JSON objects with its own spacing and member order).
 *
 *   POST /sign         sign an intent, return a Verifiable Credential with an
 *                      eddsa-jcs-2022 Data Integrity proof
 *   POST /sign/hybrid  the same, with the post-quantum proof set: an
 *                      eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof, two
 *                      separate proofs over the same credential
 *   GET  /health       readiness, the agent DID, the last signature time
 *   GET  /did          the agent DID and its verification method
 *   GET  /pubkey       the public keys in Multikey form
 *   GET  /.well-known/did.json  the DID document for the signing key
 *
 * The sidecar builds each credential itself from the caller's intent. The
 * caller chooses how long it lasts with `validSeconds`, within the maximum
 * set at startup; the dates in it are always the sidecar's own clock.
 *
 * `Sidecar.handle` answers one request given as plain values, so it can be
 * driven by any HTTP server or by a test. `createSidecarServer` wraps it in a
 * Node HTTP server. The command line is in `./run.ts`.
 */

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import { createServer, STATUS_CODES, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import * as net from 'node:net';
import { getSystemErrorMap } from 'node:util';

import { buildProofPortable } from '../data-integrity-portable';
import {
  buildDualProof,
  getMlDsa44,
  hybridVerificationMethodPair,
  postQuantumAvailable,
} from '../data-integrity-hybrid';
import { encodeEd25519Public, encodeMLDSA44Public } from '../multikey';
import { canonicalize } from '../jcs';
import {
  JsonTextProblem,
  loadJsonText,
  MAX_FILE_DEPTH,
  NOT_JSON_TEXT,
  TOO_DEEP_TEXT as TOO_DEEP_FILE_TEXT,
} from '../keystore';
import {
  isJsonObject,
  nestingTooDeep,
  parsePyJson,
  plainJson,
  PyRepeatedMember,
  pyJsonDumps,
  pyTruthy,
  requestProblem,
} from '../pycompat';
import { buildVouchCredential, type DelegationLink, type Intent } from '../vc';

/** The largest request body the sidecar reads. */
export const MAX_BODY_BYTES = 1 << 20;
/** Caller-supplied text copied into logs is cut to this many characters. */
export const MAX_LOGGED_TEXT = 128;

export const DEFAULT_HOST = '127.0.0.1';
export const DEFAULT_PORT = 8877;

export const SEED_ENV = 'VOUCH_ED25519_SEED';
export const PASSPHRASE_ENV = 'VOUCH_KEY_PASSPHRASE';
/** The same setting under the name the Python Agent reads. PASSPHRASE_ENV wins when both are set. */
export const PASSWORD_ENV = 'VOUCH_KEY_PASSWORD';
export const TOKEN_ENV = 'VOUCH_SIDECAR_TOKEN';
export const HOST_ENV = 'VOUCH_SIDECAR_HOST';
export const DEFAULT_VALIDITY_ENV = 'VOUCH_SIDECAR_DEFAULT_VALIDITY';
export const MAX_VALIDITY_ENV = 'VOUCH_SIDECAR_MAX_VALIDITY';

/** Where the signing key came from. Reported on /health. */
export type KeySource = 'key file' | 'environment' | 'keystore' | 'ephemeral';
export const KEY_FROM_FILE: KeySource = 'key file';
export const KEY_FROM_ENV: KeySource = 'environment';
export const KEY_FROM_KEYSTORE: KeySource = 'keystore';
export const KEY_EPHEMERAL: KeySource = 'ephemeral';

/**
 * Where the ML-DSA-44 key comes from: saved with the identity, made for this
 * run only (as --dev does), or none. Reported on /health.
 */
export type PostQuantumSource = 'saved' | 'per-run' | 'none';

const PROOF_CLASSICAL = 'eddsa-jcs-2022';
const PROOF_HYBRID = 'eddsa-jcs-2022+mldsa44-jcs-2024';

// Numbers every sidecar can carry exactly: JavaScript and Go hold JSON numbers
// as doubles, so a larger one would be signed as a different value.
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
export const NUMBER_LIMIT_TEXT =
  `numbers in an intent must be between -${Number.MAX_SAFE_INTEGER} and ${Number.MAX_SAFE_INTEGER}`;

class NumberTooLarge extends Error {}

/** How deeply a request may nest objects and lists (the body object is level 1). */
export const MAX_REQUEST_DEPTH = 64;
const TOO_DEEP_TEXT = `the request is nested too deeply (more than ${MAX_REQUEST_DEPTH} levels)`;
const NOT_UNICODE_TEXT = 'cannot sign this intent: it contains text that is not valid Unicode';

/** Python's bounded parse_int and parse_float hooks, on the number as written. */
function checkNumber(lexeme: string, isFloat: boolean): void {
  if (isFloat) {
    if (!(Math.abs(Number(lexeme)) <= Number.MAX_SAFE_INTEGER)) throw new NumberTooLarge(lexeme);
    return;
  }
  const value = BigInt(lexeme);
  if (value > MAX_SAFE || value < -MAX_SAFE) throw new NumberTooLarge(lexeme);
}

/** An unexpected failure: named, never described, so nothing internal leaks. */
function internalError(error: unknown): Refusal {
  const name = error instanceof Error ? error.name || 'Error' : typeof error;
  return new Refusal(500, `internal error: ${name}`);
}

/** A problem with how the sidecar was configured or started. */
export class SidecarError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SidecarError';
  }
}

// ---------------------------------------------------------------------------
// Advice texts, as the Go sidecar words them
// ---------------------------------------------------------------------------

/**
 * How to give a saved identity its post-quantum key. This store never changes
 * a saved identity file, so the advice is the `vouch init` command that does.
 */
export function upgradeAdvice(did: string): string {
  const command = did
    ? `vouch init --did ${did} --add-post-quantum-key`
    : 'vouch init --did <your DID> --add-post-quantum-key';
  return (
    'this identity has no saved post-quantum key. Upgrade the Python package ' +
    `(pip install -U vouch-protocol), then run \`${command}\`: ` +
    'it keeps your key and adds the post-quantum one'
  );
}

/** What to do about a missing post-quantum key, by where the signing key came from. */
export function noPostQuantumKeyMessage(
  source: KeySource,
  did: string,
  fileNamesIdentity: boolean
): string {
  if (source === KEY_FROM_ENV) {
    return (
      `--hybrid needs a post-quantum key, and ${SEED_ENV} carries none. ` +
      'Use the identity `vouch init` saved instead, or pass its file with --key'
    );
  }
  if (source === KEY_FROM_FILE && !fileNamesIdentity) {
    return (
      '--hybrid needs a post-quantum key, and this key file carries none. ' +
      'Pass an identity file from ~/.vouch/keys made by `vouch init` instead'
    );
  }
  return upgradeAdvice(did);
}

/** The startup refusal when --hybrid is asked for without the ML-DSA package. */
export const POST_QUANTUM_PACKAGE_MISSING =
  '--hybrid needs the post-quantum package: npm install @noble/post-quantum';

// ---------------------------------------------------------------------------
// Listening address, allow-list, validity
// ---------------------------------------------------------------------------

/** Expand an IPv6 literal to its eight 16-bit groups, or null. Zones are refused. */
function ipv6Groups(text: string): number[] | null {
  if (!net.isIPv6(text) || text.includes('%')) return null;
  let spelled = text;
  const v4 = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
  if (v4) spelled = text.slice(0, text.length - v4[0].length) + '0:0';
  const halves = spelled.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length > 1 ? 8 - left.length - right.length : 0;
  const groups = [...left, ...new Array<string>(Math.max(0, fill)).fill('0'), ...right].map((g) =>
    parseInt(g, 16)
  );
  if (groups.length !== 8) return null;
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number);
    groups[6] = (a << 8) | b;
    groups[7] = (c << 8) | d;
  }
  return groups;
}

/** True when `host` only accepts connections from this machine. */
export function isLoopbackHost(host: string): boolean {
  if (host.toLowerCase() === 'localhost') return true;
  const literal = host.replace(/^[[\]]+|[[\]]+$/g, '');
  if (net.isIPv4(literal)) return literal.split('.')[0] === '127';
  const groups = ipv6Groups(literal);
  if (!groups || groups.length !== 8) return false;
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;
  // An IPv4 loopback address written as IPv6 (::ffff:127.x.x.x).
  return groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff && groups[6] >> 8 === 127;
}

/** Refuse a listening address other machines can reach unless a token is set. */
export function checkExposure(host: string, token: string): void {
  if (isLoopbackHost(host) || token) return;
  throw new SidecarError(
    `refusing to listen on '${host}' without ${TOKEN_ENV}: other machines could ask this ` +
    `sidecar to sign. Set ${TOKEN_ENV}, or keep the default --host ${DEFAULT_HOST}`
  );
}

/** A system error message in the words Python's `strerror` uses. */
export function describeSystemError(error: unknown): string {
  const errno = (error as NodeJS.ErrnoException | undefined)?.errno;
  if (typeof errno === 'number') {
    const entry = getSystemErrorMap().get(errno);
    if (entry) return entry[1].charAt(0).toUpperCase() + entry[1].slice(1);
  }
  return error instanceof Error ? error.message : String(error);
}

/**
 * Read the action names from an allow-list file such as the
 * vouch-allowlist.json that `vouch onboard` writes. If the file names an
 * issuer, it must be the DID this sidecar signs as.
 */
export function loadAllowlist(file: string, did: string): Set<string> {
  let raw: Buffer;
  try {
    raw = fs.readFileSync(file);
  } catch (e) {
    throw new SidecarError(`cannot read the allow-list: ${describeSystemError(e)}`);
  }
  // The same strict reading as identity files: depth first, then no NaN or
  // Infinity, and no integer longer than every reader can hold.
  if (nestingTooDeep(raw, MAX_FILE_DEPTH)) {
    throw new SidecarError(`${file} cannot be used: ${TOO_DEEP_FILE_TEXT}`);
  }
  let doc: unknown;
  try {
    doc = loadJsonText(UTF8.decode(raw));
  } catch (e) {
    if (!(e instanceof JsonTextProblem) || e.message === NOT_JSON_TEXT) {
      throw new SidecarError(`${file} is not valid JSON`);
    }
    throw new SidecarError(`${file} cannot be used: ${e.message}`);
  }
  if (!isJsonObject(doc)) throw new SidecarError(`${file} is not an allow-list`);
  const issuer = member(doc, 'issuer');
  // Any issuer that is not text (null included) names no DID; "" is none.
  if (Object.prototype.hasOwnProperty.call(doc, 'issuer') && typeof issuer !== 'string') {
    throw new SidecarError(`${file} cannot be used: its issuer is not a DID`);
  }
  if (pyTruthy(issuer) && issuer !== did) {
    throw new SidecarError(`${file} is for ${String(issuer)}, but this sidecar signs as ${did}`);
  }
  // Exact member names; entries that are not objects, and names that are not
  // text, are passed over.
  const names = new Set<string>();
  const actions = member(doc, 'actions');
  for (const action of Array.isArray(actions) ? actions : []) {
    const name = isJsonObject(action) ? member(action, 'name') : undefined;
    if (typeof name === 'string' && name) names.add(name);
  }
  if (names.size === 0) throw new SidecarError(`${file} names no actions`);
  return names;
}

/** Turn "90", "90s", "5m" or "1h30m" into whole seconds. */
export function parseDuration(text: string): number {
  const raw = (text ?? '').trim().toLowerCase();
  if (/^\d+$/.test(raw)) return Number(raw);
  const parts = [...raw.matchAll(/(\d+)([hms])/g)];
  if (parts.length === 0 || parts.map((m) => m[0]).join('') !== raw) {
    throw new SidecarError(`'${text}' is not a duration. Use a form such as 30s, 5m or 1h`);
  }
  const scale: Record<string, number> = { h: 3600, m: 60, s: 1 };
  return parts.reduce((sum, m) => sum + Number(m[1]) * scale[m[2]], 0);
}

/** Check the two validity settings and return them in seconds. */
export function validityWindow(defaultValidity: string, maxValidity: string): [number, number] {
  const defaultSeconds = parseDuration(defaultValidity);
  const maxSeconds = parseDuration(maxValidity);
  if (defaultSeconds < 1) {
    throw new SidecarError('--default-validity must be at least one second, for example 5m');
  }
  if (maxSeconds < defaultSeconds) {
    throw new SidecarError(
      `--default-validity (${defaultValidity}) is longer than --max-validity ` +
      `(${maxValidity}): raise the maximum or lower the default`
    );
  }
  return [defaultSeconds, maxSeconds];
}

// ---------------------------------------------------------------------------
// The sidecar itself: one request in, one response out
// ---------------------------------------------------------------------------

/** An ML-DSA-44 key pair as raw bytes (1312-byte public, 2560-byte secret). */
export interface MlDsa44KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** How one sidecar behaves. */
export interface SidecarConfig {
  /** Agent DID used as the credential issuer and verification method base. */
  did: string;
  /** 32-byte raw Ed25519 seed used to sign credentials. */
  seed: Uint8Array;
  /** Where the key came from, for /health. Default "keystore". */
  keySource?: KeySource;
  /** When set, the signing endpoints need `Authorization: Bearer <token>`. */
  token?: string;
  /** When set, only these intent actions are signed. */
  allowedActions?: ReadonlySet<string> | null;
  /** Validity when the caller names none. Default 300 seconds. */
  defaultValidSeconds?: number;
  /** Longest validity a caller may ask for. Default 3600 seconds. */
  maxValidSeconds?: number;
  /** Make /sign return the post-quantum proof set. */
  hybrid?: boolean;
  /** The identity's saved ML-DSA-44 key. */
  mldsa44?: MlDsa44KeyPair | null;
  /**
   * Where the ML-DSA-44 key comes from. Default "saved" when `mldsa44` is
   * given, otherwise "none". "per-run" makes a key that lasts for this
   * process only.
   */
  postQuantum?: PostQuantumSource;
  /**
   * True when the server listens on a loopback address. Requests must then
   * name a loopback host, which stops a web page from reaching the sidecar
   * through a host name it points at this machine. Default true.
   */
  loopbackOnly?: boolean;
  /** Log every request. */
  verbose?: boolean;
  /** Receives one JSON log line per event. Default: no logs. */
  log?: (line: string) => void;
  /** The clock. Default `() => new Date()`. */
  now?: () => Date;
  /** Makes each credential's id. Default a fresh `urn:uuid:`. */
  newCredentialId?: () => string;
}

/** What the sidecar answers. */
export interface SidecarResponse {
  status: number;
  body: Buffer;
  contentType: string;
  wwwAuthenticate: boolean;
}

class Refusal extends Error {
  constructor(
    readonly status: number,
    readonly reason: string,
    readonly challenge = false
  ) {
    super(reason);
  }
}

interface RequestInfo {
  action?: string;
  credentialId?: string;
  validUntil?: string;
  proof?: string;
  reason?: string;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * The path of a request target: the raw target up to any query, compared as
 * it is. Nothing is decoded or tidied, so "//sign", "/./sign" and "/%73ign"
 * are not "/sign".
 */
function pathOf(target: string): string {
  const at = target.indexOf('?');
  return at >= 0 ? target.slice(0, at) : target;
}

/**
 * The host name a Host header names, or null when the header is malformed.
 * A port, when there is one, must be exactly ":" and 1 to 5 digits up to
 * 65535. A zone id ([::1%25lo]) is refused: it names an interface, which a
 * local request has no reason to send.
 */
function hostName(header: string): string | null {
  let host = header;
  let rest = '';
  if (host.startsWith('[')) {
    // [::1]:8877
    const close = host.indexOf(']', 1);
    if (close < 0) return null;
    rest = host.slice(close + 1);
    host = host.slice(1, close);
  } else if (host.split(':').length === 2) {
    // name:port
    const colon = host.indexOf(':');
    rest = host.slice(colon);
    host = host.slice(0, colon);
  }
  if (rest && !(/^:[0-9]{1,5}$/.test(rest) && Number(rest.slice(1)) <= 65535)) return null;
  if (host.includes('%')) return null;
  return host;
}

/** Cut caller-supplied text before it is logged. */
function clip(text: string): string {
  const chars = Array.from(text);
  return chars.length <= MAX_LOGGED_TEXT ? text : chars.slice(0, MAX_LOGGED_TEXT).join('');
}

function utcNow(now: Date): string {
  return now.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function member(obj: Record<string, unknown>, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** Holds the signing keys and answers requests. */
export class Sidecar {
  readonly did: string;
  readonly keySource: KeySource;
  readonly hybrid: boolean;
  readonly postQuantum: PostQuantumSource;
  readonly defaultValidSeconds: number;
  readonly maxValidSeconds: number;
  readonly loopbackOnly: boolean;

  private readonly seed: Uint8Array;
  private readonly privateKey: crypto.KeyObject;
  private readonly publicMultikey: string;
  private readonly verificationMethod: string;
  private readonly pqVerificationMethod: string;
  private readonly token: string;
  private readonly allowed: ReadonlySet<string> | null;
  private readonly verbose: boolean;
  private readonly log?: (line: string) => void;
  private readonly clock: () => Date;
  private readonly newCredentialId?: () => string;
  private mldsa44: MlDsa44KeyPair | null;
  private pqMultikey: string | null = null;
  private lastSigned: string | null = null;

  constructor(config: SidecarConfig) {
    if (!config.did) throw new SidecarError('the sidecar needs a DID');
    if (!(config.seed instanceof Uint8Array) || config.seed.length !== 32) {
      throw new SidecarError('the Ed25519 seed must be 32 bytes');
    }
    const defaultSeconds = config.defaultValidSeconds ?? 300;
    const maxSeconds = config.maxValidSeconds ?? 3600;
    if (!Number.isInteger(defaultSeconds) || !Number.isInteger(maxSeconds) || defaultSeconds < 1 || maxSeconds < 1) {
      throw new SidecarError('validity settings must be at least one second');
    }
    if (defaultSeconds > maxSeconds) {
      throw new SidecarError('the default validity is longer than the maximum');
    }
    const postQuantum = config.postQuantum ?? (config.mldsa44 ? 'saved' : 'none');
    if (!['saved', 'per-run', 'none'].includes(postQuantum)) {
      throw new SidecarError('postQuantum must be saved, per-run or none');
    }
    if (postQuantum === 'saved' && !config.mldsa44) {
      throw new SidecarError('postQuantum is "saved" but no saved key was given');
    }
    const hybrid = config.hybrid ?? false;
    if (hybrid && postQuantum === 'none') throw new SidecarError(upgradeAdvice(config.did));
    if (hybrid && !postQuantumAvailable()) throw new SidecarError(POST_QUANTUM_PACKAGE_MISSING);

    this.did = config.did;
    this.keySource = config.keySource ?? KEY_FROM_KEYSTORE;
    this.hybrid = hybrid;
    this.postQuantum = postQuantum;
    this.defaultValidSeconds = defaultSeconds;
    this.maxValidSeconds = maxSeconds;
    this.loopbackOnly = config.loopbackOnly ?? true;
    this.token = config.token ?? '';
    this.allowed = config.allowedActions ?? null;
    this.verbose = config.verbose ?? false;
    this.log = config.log;
    this.clock = config.now ?? (() => new Date());
    this.newCredentialId = config.newCredentialId;

    this.seed = new Uint8Array(config.seed);
    this.privateKey = crypto.createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, this.seed]),
      format: 'der',
      type: 'pkcs8',
    });
    const publicJwk = crypto.createPublicKey(this.privateKey).export({ format: 'jwk' });
    this.publicMultikey = encodeEd25519Public(new Uint8Array(Buffer.from(publicJwk.x as string, 'base64url')));
    this.verificationMethod = `${this.did}#key-1`;
    this.pqVerificationMethod = hybridVerificationMethodPair(this.verificationMethod).mldsa44;

    this.mldsa44 = config.mldsa44 ?? null;
    if (!this.mldsa44 && postQuantum === 'per-run' && postQuantumAvailable()) {
      // A key that lasts for this process only, as --dev uses.
      const { publicKey, secretKey } = getMlDsa44().keygen();
      this.mldsa44 = { publicKey, secretKey };
    }
    if (this.mldsa44) this.pqMultikey = encodeMLDSA44Public(this.mldsa44.publicKey);
  }

  /** The Ed25519 public key as a Multikey. */
  get publicKeyMultibase(): string {
    return this.publicMultikey;
  }

  /** The ML-DSA-44 public key as a Multikey, when the sidecar has one. */
  get postQuantumPublicKeyMultibase(): string | null {
    return this.pqMultikey;
  }

  /** When the last credential was signed, or null. */
  get lastSignedAt(): string | null {
    return this.lastSigned;
  }

  /** Answer one HTTP request. Never throws. */
  handle(
    method: string,
    target: string,
    headers: Record<string, string | string[] | undefined>,
    body: Uint8Array
  ): SidecarResponse {
    const lowered: Record<string, string> = {};
    for (const [name, value] of Object.entries(headers)) {
      if (value === undefined) continue;
      // Values are used without the spaces and tabs around them.
      const text = Array.isArray(value) ? value[0] ?? '' : value;
      lowered[name.toLowerCase()] = text.replace(/^[ \t]+|[ \t]+$/g, '');
    }
    const path = pathOf(target);
    const signing = path === '/sign' || path === '/sign/hybrid';
    const info: RequestInfo = {};
    let response: SidecarResponse;
    try {
      if (!path.startsWith('/')) throw new Refusal(400, 'the request target must be a path');
      this.guardHost(lowered.host ?? '');
      response = this.route(method, path, lowered, body, info);
    } catch (error) {
      const refusal = error instanceof Refusal ? error : internalError(error);
      response = {
        status: refusal.status,
        body: Buffer.from(refusal.reason + '\n', 'utf8'),
        contentType: 'text/plain; charset=utf-8',
        wwwAuthenticate: refusal.challenge,
      };
      info.reason = refusal.reason;
    }

    if (this.verbose) {
      this.writeLog('DEBUG', 'request', { method, path: clip(path), status: response.status });
    }
    if (signing && response.status === 200) {
      this.writeLog('INFO', 'signed', {
        did: this.did,
        action: info.action ?? '',
        credential_id: info.credentialId ?? '',
        valid_until: info.validUntil ?? '',
        proof: info.proof ?? '',
      });
    } else if (signing) {
      this.writeLog('WARN', 'refused', {
        status: response.status,
        reason: info.reason ?? '',
        action: info.action ?? '',
      });
    }
    return response;
  }

  /** The request handler for a Node HTTP server. */
  get listener(): (req: IncomingMessage, res: ServerResponse) => void {
    return (req, res) => this.serve(req, res);
  }

  /** Log a request refused before it was answered (used by the HTTP server). */
  logRefusal(status: number, reason: string, target: string): void {
    this.writeLog('WARN', 'refused', { status, reason, path: clip(target) });
  }

  /** Write the startup log line. */
  logStartup(address: string): void {
    this.writeLog('INFO', 'vouch-sidecar listening', {
      address,
      did: this.did,
      key: this.keySource,
      public_key: this.publicMultikey,
      hybrid: this.hybrid,
      post_quantum_key: this.postQuantum,
      default_validity_seconds: this.defaultValidSeconds,
      max_validity_seconds: this.maxValidSeconds,
    });
    if (this.keySource === KEY_EPHEMERAL) {
      this.writeLog('WARN', 'dev mode: using a random key for this run only', {});
    }
  }

  // -- routing ----------------------------------------------------------------

  private route(
    method: string,
    path: string,
    headers: Record<string, string>,
    body: Uint8Array,
    info: RequestInfo
  ): SidecarResponse {
    switch (path) {
      case '/sign':
        return this.sign(method, headers, body, info, this.hybrid);
      case '/sign/hybrid':
        return this.sign(method, headers, body, info, true);
      case '/health':
        return json(this.health());
      case '/did':
        return json({ did: this.did, verificationMethod: this.verificationMethod });
      case '/pubkey':
        return json(this.pubkey());
      case '/.well-known/did.json':
        return json(this.didDocument());
      default:
        throw new Refusal(404, 'not found');
    }
  }

  private guardHost(hostHeader: string): void {
    if (!this.loopbackOnly) return;
    const host = hostName(hostHeader);
    if (host === null || !isLoopbackHost(host)) {
      throw new Refusal(403, 'this sidecar only answers local requests');
    }
  }

  private authorized(headers: Record<string, string>): boolean {
    if (!this.token) return true;
    const header = headers.authorization ?? '';
    if (!header.startsWith('Bearer ')) return false;
    // Compare digests so the check takes the same time whatever was sent.
    const got = crypto.createHash('sha256').update(header.slice('Bearer '.length), 'utf8').digest();
    const want = crypto.createHash('sha256').update(this.token, 'utf8').digest();
    return crypto.timingSafeEqual(got, want);
  }

  // -- signing ----------------------------------------------------------------

  private sign(
    method: string,
    headers: Record<string, string>,
    body: Uint8Array,
    info: RequestInfo,
    postQuantum: boolean
  ): SidecarResponse {
    if (method !== 'POST') throw new Refusal(405, 'method not allowed');
    if (!this.authorized(headers)) {
      throw new Refusal(401, 'a valid bearer token is required', true);
    }
    // Only spaces and tabs are taken off, never other kinds of white space.
    const mediaType = (headers['content-type'] ?? '')
      .split(';', 1)[0]
      .replace(/^[ \t]+|[ \t]+$/g, '')
      .toLowerCase();
    if (mediaType !== 'application/json') {
      throw new Refusal(415, 'Content-Type must be application/json');
    }
    if (body.length > MAX_BODY_BYTES) throw new Refusal(413, 'the request is too large');
    // Depth first, from the raw bytes, whatever else is wrong with the body,
    // so the answer never depends on a reader's stack.
    if (nestingTooDeep(body, MAX_REQUEST_DEPTH)) throw new Refusal(400, TOO_DEEP_TEXT);
    // Then the text is read in order, as Python's json.loads with bounded
    // number hooks reads it: the first problem met decides the answer. A
    // number no sidecar can hold exactly is refused before it can be rounded,
    // and floats stay floats.
    let request: unknown;
    try {
      request = parsePyJson(UTF8.decode(body), { onNumber: checkNumber, uniqueMembers: true });
    } catch (e) {
      if (e instanceof NumberTooLarge) throw new Refusal(400, NUMBER_LIMIT_TEXT);
      // Readers differ on which copy of a repeated member wins, so none is signed.
      if (e instanceof PyRepeatedMember) throw new Refusal(400, 'invalid request: the body repeats a member name');
      throw new Refusal(400, 'invalid request: the body is not JSON');
    }
    // Text that is not valid Unicode, anywhere, keys included. (Depth was
    // checked on the raw body already.)
    if (requestProblem(request, Infinity) !== null) throw new Refusal(400, NOT_UNICODE_TEXT);
    if (!isJsonObject(request)) {
      throw new Refusal(400, 'invalid request: the body must be a JSON object');
    }

    // The credential is always built here, from the intent. A caller-built
    // credential, or caller-chosen dates, are not read.
    const intent = member(request, 'intent');
    const payload = member(request, 'payload');
    if (payload !== undefined && payload !== null) {
      throw new Refusal(400, 'this sidecar signs an intent; the payload form is not served here');
    }
    if (!isJsonObject(intent)) {
      throw new Refusal(400, 'the request needs an intent with action, target and resource');
    }
    if (postQuantum && this.postQuantum === 'none') {
      throw new Refusal(409, upgradeAdvice(this.did));
    }
    for (const name of ['action', 'target', 'resource']) {
      const value = member(intent, name);
      if (typeof value !== 'string' || !value) {
        throw new Refusal(400, `intent.${name} is required and must be a string`);
      }
    }
    const action = intent.action as string;
    info.action = clip(action);
    if (this.allowed && !this.allowed.has(action)) {
      throw new Refusal(403, 'this sidecar does not sign that action');
    }

    const validSeconds = this.validity(request);
    let reputationScore: number | undefined;
    const score = member(request, 'reputationScore');
    if (score !== undefined && score !== null) {
      if (typeof score !== 'number' || !Number.isInteger(score)) {
        throw new Refusal(400, 'reputationScore must be a whole number');
      }
      reputationScore = Math.max(0, Math.min(100, score));
    }
    let delegationChain: DelegationLink[] | undefined;
    const chain = member(request, 'delegationChain');
    if (pyTruthy(chain)) {
      if (!Array.isArray(chain) || !chain.every((link) => isJsonObject(link))) {
        throw new Refusal(400, 'delegationChain must be a list of objects');
      }
      delegationChain = chain as unknown as DelegationLink[];
    }
    let credentialStatus: Record<string, unknown> | undefined;
    const status = member(request, 'credentialStatus');
    if (status !== undefined && status !== null) {
      if (!isJsonObject(status)) throw new Refusal(400, 'credentialStatus must be an object');
      credentialStatus = status;
    }

    let keyPair: MlDsa44KeyPair | null = null;
    if (postQuantum) {
      if (!postQuantumAvailable()) {
        throw new Refusal(501, 'post-quantum signing needs the @noble/post-quantum package on the sidecar');
      }
      keyPair = this.postQuantumKey();
      if (!keyPair) throw new Refusal(409, upgradeAdvice(this.did));
    }

    // The credential the caller gets keeps its numbers as written (a float
    // stays a float, as in the Python sidecar's answer); the proof is made
    // over the same values as plain JSON.
    const now = this.clock();
    let credential: Record<string, unknown>;
    let unsigned: Record<string, unknown>;
    try {
      credential = buildVouchCredential({
        issuerDid: this.did,
        intent: intent as Intent,
        validSeconds,
        reputationScore,
        delegationChain,
        credentialId: this.newCredentialId?.(),
        validFrom: now,
        credentialStatus,
      }) as unknown as Record<string, unknown>;
      unsigned = plainJson(credential) as Record<string, unknown>;
      canonicalize(unsigned);
    } catch (e) {
      throw new Refusal(400, `cannot sign this intent: ${(e as Error).message}`);
    }
    try {
      if (keyPair) {
        info.proof = PROOF_HYBRID;
        credential.proof = buildDualProof(unsigned, {
          ed25519PrivateKey: this.privateKey,
          mldsa44SecretKey: keyPair.secretKey,
          ed25519VerificationMethod: this.verificationMethod,
          mldsa44VerificationMethod: this.pqVerificationMethod,
          created: now,
        });
      } else {
        info.proof = PROOF_CLASSICAL;
        credential.proof = buildProofPortable(unsigned, {
          rawPrivateKey: this.seed,
          verificationMethod: this.verificationMethod,
          created: now,
        });
      }
    } catch (e) {
      throw internalError(e);
    }

    info.credentialId = typeof credential.id === 'string' ? credential.id : '';
    info.validUntil = typeof credential.validUntil === 'string' ? credential.validUntil : '';
    this.lastSigned = utcNow(this.clock());
    return json(credential);
  }

  /** The ML-DSA-44 key for a post-quantum proof, made now for a per-run sidecar. */
  private postQuantumKey(): MlDsa44KeyPair | null {
    if (this.mldsa44) return this.mldsa44;
    if (this.postQuantum !== 'per-run' || !postQuantumAvailable()) return null;
    const { publicKey, secretKey } = getMlDsa44().keygen();
    this.mldsa44 = { publicKey, secretKey };
    this.pqMultikey = encodeMLDSA44Public(publicKey);
    return this.mldsa44;
  }

  /** How long the credential lasts. The caller chooses; none means the default. */
  private validity(request: Record<string, unknown>): number {
    const camel = member(request, 'validSeconds');
    const snake = member(request, 'valid_seconds');
    const requested = pyTruthy(camel) ? camel : pyTruthy(snake) ? snake : 0;
    // A number written as a float (5.0) is not a whole number of seconds.
    if (typeof requested !== 'number' || !Number.isInteger(requested)) {
      throw new Refusal(400, 'validSeconds must be a whole number of seconds');
    }
    if (requested === 0) return this.defaultValidSeconds;
    if (requested < 0 || requested > this.maxValidSeconds) {
      throw new Refusal(
        400,
        `validity must be between 1 and ${this.maxValidSeconds} seconds; ` +
        `leave it out for the default of ${this.defaultValidSeconds}`
      );
    }
    return requested;
  }

  // -- read-only endpoints ------------------------------------------------------

  private health(): Record<string, unknown> {
    return {
      status: 'operational',
      ready: true,
      mode: 'standard',
      did: this.did,
      key: this.keySource,
      hybrid: this.hybrid,
      postQuantumKey: this.postQuantum,
      defaultValiditySeconds: this.defaultValidSeconds,
      maxValiditySeconds: this.maxValidSeconds,
      lastSignedAt: this.lastSigned,
    };
  }

  private pubkey(): Record<string, unknown> {
    const out: Record<string, unknown> = {
      verificationMethod: this.verificationMethod,
      publicKeyMultibase: this.publicMultikey,
    };
    if (this.pqMultikey) {
      out.mldsa44 = {
        verificationMethod: this.pqVerificationMethod,
        publicKeyMultibase: this.pqMultikey,
      };
    }
    return out;
  }

  private didDocument(): Record<string, unknown> {
    const methods: Record<string, string>[] = [
      {
        id: this.verificationMethod,
        type: 'Multikey',
        controller: this.did,
        publicKeyMultibase: this.publicMultikey,
      },
    ];
    const assertion = [this.verificationMethod];
    if (this.hybrid && this.pqMultikey) {
      methods.push({
        id: this.pqVerificationMethod,
        type: 'Multikey',
        controller: this.did,
        publicKeyMultibase: this.pqMultikey,
      });
      assertion.push(this.pqVerificationMethod);
    }
    return {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
      id: this.did,
      verificationMethod: methods,
      assertionMethod: assertion,
      authentication: [this.verificationMethod],
    };
  }

  // -- logging and HTTP -----------------------------------------------------------

  /**
   * Write one JSON line. Logs carry the action and credential ID, never the
   * key, the token, or the request body.
   */
  private writeLog(level: string, message: string, fields: Record<string, unknown>): void {
    if (!this.log) return;
    this.log(pyJsonDumps({ time: utcNow(this.clock()), level, msg: message, ...fields }));
  }

  private serve(req: IncomingMessage, res: ServerResponse): void {
    const target = req.url ?? '';
    // Refusals made before the request is answered are logged like the
    // others, with the target, as the Python sidecar logs them.
    const refuse = (reason: string, status = 400): void => {
      this.writeLog('WARN', 'refused', { status, reason, path: clip(target) });
      refuseEarly(req, res, reason, status);
    };
    // HTTP/1.0 and HTTP/1.1 only, as Node refuses the other versions it
    // cannot read.
    if (req.httpVersionMajor !== 1 || (req.httpVersionMinor !== 0 && req.httpVersionMinor !== 1)) {
      refuse(NOT_HTTP_TEXT);
      return;
    }
    const problem = transportProblem(req.rawHeaders, target);
    if (problem) {
      refuse(problem.reason, problem.status);
      return;
    }
    const chunks: Buffer[] = [];
    let received = 0;
    let refused = false;
    // Until the body ends, the server's clientError handler knows a body is
    // being read on this connection, so a body cut short is answered as one.
    const socket = req.socket;
    bodiesBeingRead.set(socket, target);
    req.on('data', (chunk: Buffer) => {
      if (refused) return;
      received += chunk.length;
      // The Content-Length was checked already; this keeps the bound if a
      // body ever arrives some other way.
      if (received > MAX_BODY_BYTES) {
        refused = true;
        refuse('the request is too large', 413);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      bodiesBeingRead.delete(socket);
      if (refused) return;
      send(res, this.handle(req.method ?? 'GET', target, req.headers, Buffer.concat(chunks)));
    });
    req.on('error', () => {
      // A body cut short was answered by the clientError handler already.
      if (!res.headersSent && !socket.writableEnded) res.destroy();
    });
  }
}

function json(value: unknown): SidecarResponse {
  return {
    status: 200,
    body: Buffer.from(pyJsonDumps(value) + '\n', 'utf8'),
    contentType: 'application/json',
    wwwAuthenticate: false,
  };
}

function send(res: ServerResponse, response: SidecarResponse): void {
  res.statusCode = response.status;
  res.setHeader('Content-Type', response.contentType);
  res.setHeader('Content-Length', response.body.length);
  if (response.status !== 200) res.setHeader('X-Content-Type-Options', 'nosniff');
  if (response.wwwAuthenticate) res.setHeader('WWW-Authenticate', 'Bearer');
  res.end(response.body);
}

/** Refuse a request before reading its body, and close the connection. */
function refuseEarly(req: IncomingMessage, res: ServerResponse, reason: string, status = 400): void {
  res.setHeader('Connection', 'close');
  send(res, {
    status,
    body: Buffer.from(reason + '\n', 'utf8'),
    contentType: 'text/plain; charset=utf-8',
    wwwAuthenticate: false,
  });
  req.pause();
}


/** The request target of each connection whose request body is being read. */
const bodiesBeingRead = new WeakMap<object, string>();

const SHORT_BODY_TEXT = 'invalid request: the body is shorter than its Content-Length header';
const NOT_HTTP_TEXT = 'invalid request: the request is not HTTP';

// Headers a request may send once only.
const SINGLE_HEADERS: Array<[string, string]> = [
  ['host', 'Host'],
  ['content-type', 'Content-Type'],
  ['content-length', 'Content-Length'],
  ['authorization', 'Authorization'],
];

/**
 * Why a request is refused before its body is read, from its raw header list
 * (name, value, name, value...) and its request target, or null. The checks
 * run in the Python sidecar's order: Host, repeated headers, Transfer-Encoding,
 * the target, then Content-Length.
 */
function transportProblem(rawHeaders: string[], target: string): { status: number; reason: string } | null {
  const counts = new Map<string, number>();
  let declared = '';
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i].toLowerCase();
    counts.set(name, (counts.get(name) ?? 0) + 1);
    if (name === 'content-length') declared = (rawHeaders[i + 1] ?? '').replace(/^[ \t]+|[ \t]+$/g, '');
  }
  if (!counts.has('host')) return { status: 400, reason: 'invalid request: the request has no Host header' };
  // Readers differ on which copy of a repeated header counts.
  for (const [name, shown] of SINGLE_HEADERS) {
    if ((counts.get(name) ?? 0) > 1) {
      return { status: 400, reason: `invalid request: the request repeats the ${shown} header` };
    }
  }
  if (counts.has('transfer-encoding')) {
    return { status: 400, reason: 'invalid request: send the body with a Content-Length header' };
  }
  if (!target.startsWith('/')) {
    // An absolute-form target (http://host/sign) names its own host; only
    // paths are served here.
    return { status: 400, reason: 'the request target must be a path' };
  }
  if (declared && !/^[0-9]+$/.test(declared)) {
    return { status: 400, reason: 'invalid request: the Content-Length header is not a number' };
  }
  if (declared.length > 16 || Number(declared || 0) > MAX_BODY_BYTES) {
    // Refused before any of the body is read.
    return { status: 413, reason: 'the request is too large' };
  }
  return null;
}

/**
 * Create (but do not start) a Node HTTP server for a sidecar. The caller is
 * responsible for `.listen()` and `.close()`.
 */
export function createSidecarServer(sidecar: Sidecar | SidecarConfig): Server {
  const instance = sidecar instanceof Sidecar ? sidecar : new Sidecar(sidecar);
  // The sidecar answers a request with no Host header itself, with its own text.
  // Timeouts are checked every second, so a request that stops arriving is
  // answered close to its limit.
  const server = createServer({ requireHostHeader: false, connectionsCheckingInterval: 1_000 }, instance.listener);
  server.headersTimeout = 5_000;
  server.requestTimeout = 15_000;
  // Node's parser refuses some requests before any handler sees them. A
  // request whose whole head arrived (a repeated Content-Length, say) is
  // answered with the texts the handler gives; a body that ends before its
  // Content-Length says it does is never signed; anything else Node cannot
  // read is not HTTP to this sidecar.
  server.on('clientError', (err: NodeJS.ErrnoException & { rawPacket?: Buffer }, socket) => {
    const bodyTarget = bodiesBeingRead.get(socket);
    bodiesBeingRead.delete(socket);
    const timedOut = err.code === 'ERR_HTTP_REQUEST_TIMEOUT';
    if (!socket.writable || (timedOut && bodyTarget === undefined)) {
      // A head that never ended gets no answer, as in the Python and Go sidecars.
      socket.destroy();
      return;
    }
    let target = '';
    let problem: { status: number; reason: string } | null = null;
    if (bodyTarget !== undefined && (timedOut || err.code === 'HPE_INVALID_EOF_STATE')) {
      target = bodyTarget;
      problem = { status: 400, reason: SHORT_BODY_TEXT };
    } else {
      const packet = err.rawPacket?.toString('latin1') ?? '';
      const end = packet.indexOf('\r\n\r\n');
      if (end >= 0 && err.code?.startsWith('HPE_')) {
        const head = packet.slice(0, end).split('\r\n');
        const rawHeaders: string[] = [];
        for (const line of head.slice(1)) {
          const colon = line.indexOf(':');
          if (colon > 0) rawHeaders.push(line.slice(0, colon), line.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, ''));
        }
        target = head[0]?.split(' ')[1] ?? '';
        problem = transportProblem(rawHeaders, target);
      }
    }
    const reason = problem?.reason ?? NOT_HTTP_TEXT;
    const status = problem?.status ?? 400;
    instance.logRefusal(status, reason, target);
    const body = reason + '\n';
    socket.end(
      `HTTP/1.1 ${status} ${status === 413 ? 'Payload Too Large' : 'Bad Request'}\r\n` +
      'Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n' +
      `Content-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`
    );
  });
  // Node hands a CONNECT request to a 'connect' listener, not to the request
  // handler, and drops it when there is none. It is answered as the handler
  // would answer it: an authority-form target is not a path, and a path gets
  // the answer for its method.
  server.on('connect', (req: IncomingMessage, socket: Duplex) => {
    socket.on('error', () => socket.destroy());
    const target = req.url ?? '';
    const oneDotX = req.httpVersionMajor === 1 && (req.httpVersionMinor === 0 || req.httpVersionMinor === 1);
    const problem = oneDotX ? transportProblem(req.rawHeaders, target) : { status: 400, reason: NOT_HTTP_TEXT };
    let response: SidecarResponse;
    if (problem) {
      instance.logRefusal(problem.status, problem.reason, target);
      response = {
        status: problem.status,
        body: Buffer.from(problem.reason + '\n', 'utf8'),
        contentType: 'text/plain; charset=utf-8',
        wwwAuthenticate: false,
      };
    } else {
      response = instance.handle(req.method ?? 'CONNECT', target, req.headers, Buffer.alloc(0));
    }
    const head = [
      `HTTP/1.1 ${response.status} ${STATUS_CODES[response.status] ?? ''}`,
      `Content-Type: ${response.contentType}`,
      `Content-Length: ${response.body.length}`,
      ...(response.status !== 200 ? ['X-Content-Type-Options: nosniff'] : []),
      ...(response.wwwAuthenticate ? ['WWW-Authenticate: Bearer'] : []),
      'Connection: close',
    ];
    socket.end(Buffer.concat([Buffer.from(head.join('\r\n') + '\r\n\r\n', 'latin1'), response.body]));
  });
  return server;
}
