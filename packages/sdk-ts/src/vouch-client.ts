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
 *
 * The client follows no redirect. Over plain http it sends the token only to
 * this machine (127.0.0.1, ::1 or localhost). To send a token to a sidecar on
 * another machine, give that sidecar an https address.
 */

import { helpFor } from './help';
import { throughForeignLink } from './link-owner';

/** Where a sidecar listens unless told otherwise. */
export const DEFAULT_SIDECAR_URL = 'http://127.0.0.1:8877';

/**
 * The most bytes read of one answer. A verifier takes a delegation chain of at
 * most 1 MiB, so every credential a verifier takes fits.
 */
export const MAX_ANSWER_BYTES = 4 * 1024 * 1024;

export interface SidecarClientConfig {
  /** The sidecar's address (default: VOUCH_SIDECAR_URL, else http://127.0.0.1:8877). */
  url?: string;
  /**
   * The bearer token. Defaults to VOUCH_SIDECAR_TOKEN, then (in Node.js) the
   * file ~/.vouch/sidecar-token the sidecar saves when it lets the browser
   * extension in. In a browser you pass it in. It is sent over https, or over
   * plain http to this machine (127.0.0.1, ::1 or localhost). A call that
   * would send it over plain http to another host is refused. The saved file
   * is for the sidecar on this machine: over plain http to another host, calls
   * are made without it.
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
  constructor(
    public readonly status: number,
    public readonly reason: string
  ) {
    super(status ? `sidecar answered ${status}: ${reason}` : reason);
    this.name = 'SidecarError';
    const help = helpFor(this.message);
    if (help !== undefined) this.help = help;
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
    file = path.join(home, '.vouch', 'sidecar-token');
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

/** Whether a host, as a URL holds it, is this machine: localhost, 127.x.x.x or ::1. */
function isThisMachine(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '[::1]' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);
}

/** The body as text, or undefined when it is larger than `limit` bytes. */
async function readUpTo(response: Response, limit: number): Promise<string | undefined> {
  if (typeof response.body?.getReader !== 'function') {
    const text = await response.text();
    return new TextEncoder().encode(text).length > limit ? undefined : text;
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel().catch(() => undefined);
      return undefined;
    }
    text += decoder.decode(value, { stream: true });
  }
}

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
  /** The token came from the saved file, so it is for the sidecar on this machine. */
  private readonly tokenIsSaved: boolean;
  private readonly timeout: number;

  constructor(config: SidecarClientConfig = {}) {
    const envUrl = isNode ? globalThis.process.env?.VOUCH_SIDECAR_URL : undefined;
    this.url = (config.url ?? envUrl ?? DEFAULT_SIDECAR_URL).replace(/\/+$/, '');
    this.token = resolveSidecarToken(config.token);
    const named = config.token?.trim() || (isNode && globalThis.process.env?.VOUCH_SIDECAR_TOKEN?.trim());
    this.tokenIsSaved = this.token !== undefined && !named;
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

  /** The address of one call: http or https. Throws SidecarError when it is not one. */
  private address(path: string): URL {
    // What fetch resolves an address without a host against, in a page.
    const page = globalThis as { document?: { baseURI?: string }; location?: { href?: string } };
    let at: URL | undefined;
    try {
      at = new URL(this.url + path, page.document?.baseURI ?? page.location?.href);
    } catch {
      at = undefined;
    }
    const usable = at !== undefined && (at.protocol === 'http:' || at.protocol === 'https:');
    if (at !== undefined && usable ? at.username || at.password : this.url.includes('@')) {
      // Not shown: it can hold a password.
      throw new SidecarError(
        0,
        "the sidecar's address holds a user name or a password, so it is not used: " +
          'leave them out, and pass the token as token or VOUCH_SIDECAR_TOKEN'
      );
    }
    if (at === undefined || !usable) {
      throw new SidecarError(
        0,
        `${JSON.stringify(this.url)} is not the address of a sidecar: it is http:// or https:// with ` +
          `a host, such as ${DEFAULT_SIDECAR_URL}`
      );
    }
    return at;
  }

  /** The token to send to `at`, or undefined when there is none for it. */
  private tokenFor(at: URL): string | undefined {
    if (!this.token) return undefined;
    if (at.protocol !== 'https:' && !isThisMachine(at.hostname)) {
      if (this.tokenIsSaved) return undefined;
      throw new SidecarError(
        0,
        `the token is not sent to ${at.hostname} over plain http: that is for a sidecar on this ` +
          'machine (127.0.0.1, ::1 or localhost). Give the sidecar an https address, or leave ' +
          'the token out when it needs none'
      );
    }
    if (!/^[\x20-\x7e]+$/.test(this.token)) {
      throw new SidecarError(0, 'the sidecar token holds a character that cannot be sent, such as a line break');
    }
    return this.token;
  }

  private async call(
    method: 'GET' | 'POST',
    path: string,
    body?: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const at = this.address(path);
    const token = this.tokenFor(at);
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    let response: Response;
    let text: string | undefined;
    try {
      response = await fetch(at.href, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: 'error',
        signal: controller.signal,
      });
      text = await readUpTo(response, MAX_ANSWER_BYTES);
    } catch (error) {
      throw new SidecarError(0, `cannot reach the sidecar at ${this.url}: ${whyNot(error)}`);
    } finally {
      clearTimeout(timer);
    }
    if (text === undefined) {
      throw new SidecarError(
        0,
        `the answer from ${this.url} is larger than ${MAX_ANSWER_BYTES} bytes, so it is not used`
      );
    }
    if (!response.ok) {
      let reason = text.trim() || response.statusText;
      if (response.status === 401 && this.token && !token) {
        reason +=
          ` (the token in ${TOKEN_FILE} is not sent to another host over plain http: ` +
          'give the sidecar an https address)';
      }
      throw new SidecarError(response.status, reason);
    }
    return JSON.parse(text) as Record<string, unknown>;
  }
}

/** What stopped a request, in words. Node keeps the reason in `cause`. */
function whyNot(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const cause = (error as { cause?: unknown }).cause;
  const deeper = cause instanceof Error && cause.message ? ` (${cause.message})` : '';
  if (/redirect/i.test(deeper)) {
    return "it sent a redirect, and redirects are not followed: check the sidecar's address";
  }
  return error.message + deeper;
}
