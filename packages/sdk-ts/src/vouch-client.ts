/**
 * A client for the signing sidecar.
 *
 * The agent keeps no key: it asks the sidecar (the Go `vouch-sidecar`
 * binary, started with `vouch sidecar` or `vouch-sidecar-ts`) to sign what
 * it is about to do. To act under a grant, pass the grant (or the grant
 * chain, root first) as `parentCredential`; the sidecar checks the intent
 * against it and builds the delegation links itself. Works in Node.js and in
 * the browser (fetch). With a sidecar running:
 *
 * ```typescript
 * import { SidecarClient } from '@vouch-protocol-official/sdk';
 *
 * const sidecar = new SidecarClient();               // http://127.0.0.1:8877
 * const credential = await sidecar.sign(
 *   { action: 'read', target: 'reports', resource: 'https://api.example.com/reports/1' },
 *   { parentCredential: grant },
 * );
 * ```
 */

import { codeFor, helpFor, type RefusalCode } from './help';
import { throughForeignLink } from './link-owner';

/** Where a sidecar listens unless told otherwise. */
export const DEFAULT_SIDECAR_URL = 'http://127.0.0.1:8877';

export interface SidecarClientConfig {
  /** The sidecar's address (default: VOUCH_SIDECAR_URL, else http://127.0.0.1:8877). */
  url?: string;
  /**
   * The bearer token. Defaults to VOUCH_SIDECAR_TOKEN, then (in Node.js) the
   * file ~/.vouch/sidecar-token the sidecar saves when it lets the browser
   * extension in. In a browser you pass it in.
   */
  token?: string;
  /**
   * Milliseconds to wait for an answer (default 10000). A sidecar started
   * with --consent waits for a person, so give it longer.
   */
  timeout?: number;
}

export interface SidecarSignOptions {
  /** How long the credential lasts, in seconds (the sidecar's default when left out). */
  validSeconds?: number;
  /** The grant, or the grant chain (root first), this credential is signed under. */
  parentCredential?: Record<string, unknown> | Array<Record<string, unknown>>;
  reputationScore?: number;
  credentialStatus?: Record<string, unknown>;
  /** Ask for the post-quantum proof set (/sign/hybrid). */
  hybrid?: boolean;
}

/** What /sign/content returns. */
export interface ContentSignature {
  signature: string;
  public_key: string;
  did: string;
  origin: string;
  timestamp: string;
  content_hash: string;
}

/** The sidecar refused a request (status is its HTTP status), or could not be reached (status 0). */
export class SidecarError extends Error {
  /** What to do next, in one or two plain sentences, when the help table has an entry for the refusal. */
  declare readonly help?: string;
  /** One fixed word for the reason, when the sidecar refused a chain of grants (see `REFUSAL_CODES`). */
  declare readonly code?: RefusalCode;
  constructor(
    public readonly status: number,
    public readonly reason: string
  ) {
    super(status ? `sidecar answered ${status}: ${reason}` : reason);
    this.name = 'SidecarError';
    const help = helpFor(this.message);
    if (help !== undefined) this.help = help;
    const code = codeFor(reason);
    if (code !== undefined) this.code = code;
  }
}

const isNode =
  typeof globalThis.process !== 'undefined' && globalThis.process.versions?.node !== undefined;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function nodeModule(name: string): any {
  const proc = globalThis.process as unknown as { getBuiltinModule?: (m: string) => unknown };
  if (proc.getBuiltinModule) return proc.getBuiltinModule(name);
  return typeof require === 'function' ? require(name) : undefined;
}

/**
 * Find the sidecar token: the explicit value, VOUCH_SIDECAR_TOKEN, then
 * (Node.js only) ~/.vouch/sidecar-token. undefined when there is none.
 *
 * @throws SidecarError the saved token file is not a private file of the
 *   user's own (POSIX), so it is not used.
 */
export function resolveSidecarToken(explicit?: string): string | undefined {
  const given = explicit?.trim();
  if (given) return given;
  if (!isNode) return undefined;
  const env = globalThis.process.env?.VOUCH_SIDECAR_TOKEN?.trim();
  if (env) return env;
  const fs = nodeModule('fs');
  const os = nodeModule('os');
  const path = nodeModule('path');
  if (!fs || !os || !path) return undefined;
  let file: string;
  try {
    const home = os.homedir();
    // An empty HOME is no folder: the current one is never taken for it.
    if (!home || !path.isAbsolute(home)) return undefined;
    // Joined as text, the way inFolder in ./paths joins: path.join would take
    // a ".." out before a link is followed. ./paths is not imported here, as
    // this file loads no Node module until it runs (it also runs in browsers).
    file = path.sep === '/' ? `${home}/.vouch/sidecar-token` : path.join(home, '.vouch', 'sidecar-token');
  } catch {
    return undefined; // no home folder, so no saved token
  }
  const posix = globalThis.process.platform !== 'win32';
  const uid = typeof globalThis.process.geteuid === 'function' ? globalThis.process.geteuid() : undefined;
  let fd: number;
  try {
    // The token is a secret: a link to it must be the user's own (or root's).
    if (posix && throughForeignLink(fs, file, uid)) {
      throw new SidecarError(0, `${TOKEN_FILE} is reached through another user's link, so it is not used`);
    }
    fd = fs.openSync(file, posix ? fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) : 'r');
  } catch (e) {
    if (e instanceof SidecarError) throw e;
    // One that is there and cannot be opened is said, not passed over. When
    // even that cannot be told, the folder is somebody else's.
    // A sidecar that needs a token says so when it is asked.
    if ((e as NodeJS.ErrnoException).code === 'EACCES' && canBeSeen(fs, file)) {
      console.warn(
        `${TOKEN_FILE} cannot be opened, so no token is sent: give it to your user (chown), or set VOUCH_SIDECAR_TOKEN`
      );
    }
    return undefined; // no saved token
  }
  try {
    // Checked on the opened file: a regular file, the user's own, private.
    const st = fs.fstatSync(fd);
    // Or root's, handed over to one group, as a key file may be.
    const rootGave = st.uid === 0 && !(st.mode & 0o037);
    if (posix && st.isFile() && st.uid === 0 && !rootGave) {
      throw new SidecarError(
        0,
        `${TOKEN_FILE} belongs to root and its permissions are too open, so it is not used; give it to your user (chown) and run chmod 600 on it`
      );
    }
    const mine = uid === undefined || st.uid === uid;
    if (posix && (!st.isFile() || !(rootGave || (mine && !(st.mode & 0o077))))) {
      throw new SidecarError(0, `${TOKEN_FILE} must be a private file of yours (chmod 600), so it is not used`);
    }
    const buffer = Buffer.alloc(4097);
    const size = fs.readSync(fd, buffer, 0, buffer.length, null);
    const saved = buffer.subarray(0, Math.min(size, 4096)).toString('utf8').trim();
    return saved || undefined;
  } finally {
    fs.closeSync(fd);
  }
}

const TOKEN_FILE = '~/.vouch/sidecar-token';

function canBeSeen(fs: { lstatSync(file: string): unknown }, file: string): boolean {
  try {
    fs.lstatSync(file);
    return true;
  } catch {
    return false;
  }
}

/**
 * A client for the signing sidecar: it asks the sidecar to sign, so the key never enters this process.
 *
 * @example
 * ```ts
 * import { SidecarClient } from '@vouch-protocol-official/sdk';
 *
 * const sidecar = new SidecarClient({ url: 'http://127.0.0.1:8877' });
 * console.log(sidecar.url); // http://127.0.0.1:8877
 * // With a sidecar running (vouch sidecar --policy vouch-policy.json):
 * // const credential = await sidecar.sign({ action: 'read', target: 'reports-api', resource: 'reports/q3' });
 * ```
 */
export class SidecarClient {
  readonly url: string;
  private readonly token: string | undefined;
  private readonly timeout: number;

  constructor(config: SidecarClientConfig = {}) {
    const envUrl = isNode ? globalThis.process.env?.VOUCH_SIDECAR_URL : undefined;
    this.url = (config.url ?? envUrl ?? DEFAULT_SIDECAR_URL).replace(/\/+$/, '');
    this.token = resolveSidecarToken(config.token);
    this.timeout = config.timeout ?? 10000;
  }

  /**
   * Ask the sidecar to sign `intent`; resolves to the credential.
   *
   * A sidecar whose operator set `VOUCH_GRANT` signs under that grant, so leave
   * `parentCredential` out. When `intent` names a `delegatee` it then resolves
   * to the whole grant chain (a list), ready to hand on.
   */
  async sign(
    intent: Record<string, unknown> & { delegatee: string },
    options?: SidecarSignOptions
  ): Promise<Record<string, unknown> | Record<string, unknown>[]>;
  async sign(intent: Record<string, unknown>, options?: SidecarSignOptions): Promise<Record<string, unknown>>;
  async sign(
    intent: Record<string, unknown>,
    options: SidecarSignOptions = {}
  ): Promise<Record<string, unknown> | Record<string, unknown>[]> {
    const body: Record<string, unknown> = { intent };
    if (options.validSeconds !== undefined) body.validSeconds = options.validSeconds;
    if (options.parentCredential !== undefined) body.parentCredential = options.parentCredential;
    if (options.reputationScore !== undefined) body.reputationScore = options.reputationScore;
    if (options.credentialStatus !== undefined) body.credentialStatus = options.credentialStatus;
    return this.call('POST', options.hybrid ? '/sign/hybrid' : '/sign', body);
  }

  /**
   * Ask the sidecar to sign a piece of text. Only a sidecar started with
   * --consent signs text, after asking the person at the machine.
   */
  async signContent(content: string): Promise<ContentSignature> {
    return (await this.call('POST', '/sign/content', { content })) as unknown as ContentSignature;
  }

  /** Readiness, the DID and the last signature time. */
  async health(): Promise<Record<string, unknown>> {
    return this.call('GET', '/health');
  }

  /** The DID and its verification method. */
  async did(): Promise<{ did: string; verificationMethod: string }> {
    return (await this.call('GET', '/did')) as unknown as { did: string; verificationMethod: string };
  }

  /** The public keys in Multikey form. */
  async publicKeys(): Promise<Record<string, unknown>> {
    return this.call('GET', '/pubkey');
  }

  private async call(
    method: 'GET' | 'POST',
    path: string,
    body?: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    let response: Response;
    try {
      response = await fetch(this.url + path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
    } catch (error) {
      throw new SidecarError(
        0,
        `cannot reach the sidecar at ${this.url}: ${error instanceof Error ? error.message : String(error)}`
      );
    } finally {
      clearTimeout(timer);
    }
    const text = await response.text();
    if (!response.ok) throw new SidecarError(response.status, text.trim() || response.statusText);
    return JSON.parse(text) as Record<string, unknown>;
  }
}
