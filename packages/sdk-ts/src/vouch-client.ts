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
 * The client talks to the sidecar's own address and follows no redirect. In
 * Node.js it uses a connection of its own, so a proxy named in the
 * environment, Node's global agents and the app's fetch dispatcher are not
 * used. Over plain http it sends the token only to a nearby sidecar: one on
 * this machine (127.0.0.1, ::1 or localhost), one at a private address (such as
 * 10.0.0.5, 172.18.0.2 or 192.168.1.20), or one named by a single word with no
 * dot, such as `vouch-sidecar` in Docker Compose or Kubernetes. To send a token
 * to any other host, give that sidecar an https address. The saved token file
 * is for the sidecar on this machine, so it is sent to this machine only.
 */

import { codeFor, helpFor, type RefusalCode } from './help';
import { throughForeignLink } from './link-owner';
import { nodeBuiltin } from './node-builtin';
import { refuseRenamed } from './renamed';
import { POST_QUANTUM_DEFAULTS } from './pq-defaults';

/** Where a sidecar listens unless told otherwise. */
export const DEFAULT_SIDECAR_URL = 'http://127.0.0.1:8877';

/**
 * The most bytes read of one answer. A verifier takes a delegation chain of at
 * most 1 MiB, so every credential a verifier takes fits.
 */
export const MAX_ANSWER_BYTES = 4 * 1024 * 1024;

/** How many characters of the sidecar's own words an error repeats. */
const SAID_CHARS = 300;

/**
 * How long the command to run at the end of the sidecar's words may be, to be
 * repeated whole (`...: vouch policy init ...`).
 */
const COMMAND_CHARS = 2000;

/**
 * The characters a command kept whole may hold: no `;`, `|`, `&`, `$`,
 * backquote, `<`, `>`, brackets, quotes or `#`, so it cannot be a second
 * command to the shell, or change how the shell reads the rest.
 */
const COMMAND = /^vouch [A-Za-z0-9 _./:=@,%+-]*$/;

/**
 * The sidecar's words as an error repeats them: each character that is not
 * plain printable ASCII becomes `?`, and the text is cut to 300 characters,
 * with `...` where something was cut. So the words cannot move the cursor,
 * turn text around, or fill a log.
 *
 * When the words end with the command to run (`...: vouch ...`), that command
 * is kept whole, up to 2000 characters, and the words before it are cut
 * instead: half a command is of no use. Only a command of plain characters
 * (see `COMMAND`), with no run of spaces, is kept whole; any other is cut with
 * the rest.
 */
function said(text: string): string {
  const plain = Array.from(text, (c) => (c >= ' ' && c <= '~' ? c : '?')).join('');
  if (plain.length <= SAID_CHARS) return plain;
  const at = plain.lastIndexOf(': vouch ');
  const command = at >= 0 ? plain.slice(at + 2) : '';
  if (command.length <= COMMAND_CHARS && COMMAND.test(command) && !command.includes('  ')) {
    let head = plain.slice(0, at);
    if (head.length > SAID_CHARS) head = `${head.slice(0, SAID_CHARS - 3)}...`;
    return head + plain.slice(at);
  }
  return `${plain.slice(0, SAID_CHARS - 3)}...`;
}

export interface SidecarClientConfig {
  /** The sidecar's address (default: VOUCH_SIDECAR_URL, else http://127.0.0.1:8877). */
  url?: string;
  /**
   * The bearer token ('' for none; undefined or null to find it). Defaults to VOUCH_SIDECAR_TOKEN, then (in
   * Node.js) the file ~/.vouch/sidecar-token the sidecar saves when it lets the
   * browser extension in. In a browser you pass it in. It is sent over https,
   * or over plain http to a nearby sidecar: this machine (127.0.0.1, ::1 or
   * localhost), a private address such as 10.0.0.5, or one word with no dot
   * such as `vouch-sidecar`. In Node.js such a word must stand for a private
   * address too; a browser does its own name lookup. A call that would send it
   * over plain http to any other host is refused. The saved file is for the
   * sidecar on this machine: it is sent to this machine only, and calls to
   * another host are made without it.
   */
  token?: string | null;
  /**
   * Seconds the whole call may take, the answer included (default 10). A
   * sidecar started with --consent waits for a person, so give it longer.
   * Infinity means no time limit. The same name and unit in every Vouch
   * Protocol SDK.
   */
  timeoutSeconds?: number;
}

export interface SidecarSignOptions {
  /** How long the credential lasts, in seconds (the sidecar's default when left out). */
  validSeconds?: number;
  /** The grant, or the grant chain (root first), this credential is signed under. */
  parentCredential?: Record<string, unknown> | Array<Record<string, unknown>>;
  reputationScore?: number;
  credentialStatus?: Record<string, unknown>;
  /**
   * Ask for post-quantum signatures too (/sign/hybrid), the default (left
   * out or null). The credential then carries a proof set: Ed25519 and
   * ML-DSA, and SLH-DSA too when the sidecar's identity has that key.
   * `false`: one signature, Ed25519. The same name in every Vouch Protocol
   * SDK.
   */
  postQuantum?: boolean;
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

/** Whether this runs in Node.js (checked at each use). */
function isNode(): boolean {
  return typeof globalThis.process !== 'undefined' && globalThis.process.versions?.node !== undefined;
}

/** A module built into Node.js, or undefined outside Node.js or when it cannot be loaded. */
function nodeModule(name: string): any {
  return isNode() ? nodeBuiltin(name) : undefined;
}

/**
 * Find the sidecar token: the explicit value, VOUCH_SIDECAR_TOKEN, then
 * (Node.js only) ~/.vouch/sidecar-token. undefined when there is none.
 *
 * This is the token found, not the token sent. A SidecarClient decides for
 * each address whether to send it: the token from the saved file goes only to
 * a sidecar on this machine, and `token: ''` in the client means no token. To
 * talk to a sidecar, use SidecarClient rather than building headers from this.
 *
 * @throws SidecarError the saved token file is not a private file of the
 *   user's own (POSIX), so it is not used.
 */
export function resolveSidecarToken(explicit?: string): string | undefined {
  return explicit?.trim() || findSidecarToken().token;
}

/**
 * The token from VOUCH_SIDECAR_TOKEN, else (Node.js only) the saved file, and
 * whether it came from the file.
 *
 * @throws SidecarError the saved token file is not used (see resolveSidecarToken).
 */
function findSidecarToken(): { token: string | undefined; fromFile: boolean } {
  if (!isNode()) return { token: undefined, fromFile: false };
  const env = globalThis.process.env?.VOUCH_SIDECAR_TOKEN?.trim();
  if (env) return { token: env, fromFile: false };
  const token = savedSidecarToken();
  return { token, fromFile: token !== undefined };
}

/** The token in ~/.vouch/sidecar-token, or undefined when there is none. */
function savedSidecarToken(): string | undefined {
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

/**
 * Whether the host of `at` is this machine: localhost, 127.x.x.x written as
 * four plain numbers, or ::1. Any other spelling of these addresses counts as
 * another host, also when the URL parser turns it into one of them (127.1,
 * 0x7f000001, 0177.0.0.1, ::ffff:127.0.0.1, a full-width or percent-encoded
 * localhost). The Python client keeps the same rule.
 */
function isThisMachine(at: URL, written: string): boolean {
  const host = writtenHost(written);
  if (host === undefined) return false;
  if (at.hostname === 'localhost') return host === 'localhost';
  if (at.hostname === '[::1]') return host.startsWith('[');
  const parts = at.hostname.split('.');
  return (
    parts.length === 4 &&
    parts[0] === '127' &&
    parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255) &&
    host === at.hostname
  );
}

/**
 * One word with no dot, as Docker Compose and Kubernetes name a service. It
 * starts with a letter, so the system never reads it as a number such as
 * 167772165 (10.0.0.5) or 0x8080808 (8.8.8.8). A name that starts with
 * `xn--` is the ASCII form of another name, so it does not count.
 */
const SERVICE_NAME = /^(?!xn--)[a-z][a-z0-9_-]{0,62}$/;

/**
 * Whether an address a name lookup gave is on this machine or a private
 * network: 127/8, ::1, 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7 and
 * fe80::/10. An IPv4 address inside an IPv6 one counts as neither.
 */
function isPrivateAddress(address: string): boolean {
  const parts = address.split('.');
  if (parts.length === 4 && parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)) {
    const [a, b] = parts.map(Number);
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  if (!address.includes(':')) return false;
  let at: URL;
  try {
    at = new URL(`http://[${address.split('%')[0]}]/`);
  } catch {
    return false;
  }
  const inside = at.hostname.slice(1, -1);
  if (inside === '::1') return true;
  const first = inside.startsWith('::') ? 0 : parseInt(inside.split(':')[0], 16);
  return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80;
}

/**
 * Whether a token may reach the host of `at` over plain http: this machine, a
 * private address (10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7,
 * fe80::/10) or one word with no dot, such as `vouch-sidecar`. The host has to
 * be written the way the URL parser reads it: an IPv4 address as four plain
 * numbers, a name with no percent sign or other spelling the parser changes.
 * An IPv4 address inside an IPv6 one (::ffff:10.0.0.5) counts as another host.
 * The Python client keeps the same rule.
 */
function isNearby(at: URL, written: string): boolean {
  if (isThisMachine(at, written)) return true;
  const host = writtenHost(written);
  if (host === undefined) return false;
  // Written in plain ASCII: lower case turns some other letters into ASCII ones (K, the Kelvin sign, into k).
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(asParsed(written))?.[1] ?? '';
  if (/[^\x20-\x7e]/.test(authority)) return false;
  if (at.hostname.startsWith('[')) {
    if (!host.startsWith('[')) return false;
    const inside = at.hostname.slice(1, -1);
    const first = inside.startsWith('::') ? 0 : parseInt(inside.split(':')[0], 16);
    return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80;
  }
  if (host !== at.hostname) return false;
  if (SERVICE_NAME.test(host)) return true;
  const parts = host.split('.');
  if (parts.length !== 4 || !parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)) {
    return false;
  }
  const [a, b] = parts.map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}

/** What fetch resolves an address without a host against, in a page. */
function pageBase(): string | undefined {
  const page = globalThis as { document?: { baseURI?: string }; location?: { href?: string } };
  return page.document?.baseURI ?? page.location?.href;
}

/**
 * The address as written, with its host: an address relative to the page
 * takes the host of the page's base.
 */
function writtenAddress(url: string): string {
  // eslint-disable-next-line no-control-regex
  const plain = url.replace(/^[\x00-\x20]+/, '');
  if (/^[a-z][a-z0-9+.-]*:/i.test(plain)) return url;
  if (/^[/\\]{2}/.test(plain)) return `http:${plain}`;
  return pageBase() ?? url;
}

/**
 * The host as `url` spells it, in lower case, or undefined when it has no
 * `scheme://host`. A backslash or an @ in the part before the path gives
 * undefined too: the URL parser and Python read such an address differently.
 */
function writtenHost(url: string): string | undefined {
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(asParsed(url))?.[1];
  if (authority === undefined || /[\\@]/.test(authority)) return undefined;
  const host = authority.startsWith('[') ? authority.slice(0, authority.indexOf(']') + 1) : authority.split(':')[0];
  return host.toLowerCase() || undefined;
}

/**
 * Whether `url` is written as `scheme://` and a host. The URL parser also
 * takes `http:host`, `http:/host` and `http:///host`; Python reads no host in
 * them, so they are not used.
 */
function namesHost(url: string): boolean {
  return /^[a-z][a-z0-9+.-]*:\/\/[^/\\?#:]/i.test(asParsed(url));
}

/** `url` as the URL parser reads it: no space or control character at either end, no tab or line break. */
function asParsed(url: string): string {
  // eslint-disable-next-line no-control-regex
  return url.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').replace(/[\t\n\r]/g, '');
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
  /** The token came from the saved file, so it is for the sidecar on this machine only. */
  private readonly tokenIsSaved: boolean;
  private readonly timeout: number;

  /** @throws RangeError `timeoutSeconds` is not a number of 0 or more. */
  constructor(config: SidecarClientConfig = {}) {
    const envUrl = isNode() ? globalThis.process.env?.VOUCH_SIDECAR_URL : undefined;
    this.url = (config.url ?? envUrl ?? DEFAULT_SIDECAR_URL).replace(/\/+$/, '');
    // A token given here, also '', is the one used.
    const found =
      config.token != null ? { token: config.token.trim() || undefined, fromFile: false } : findSidecarToken();
    this.token = found.token;
    this.tokenIsSaved = found.fromFile;
    // Kept in milliseconds.
    refuseRenamed(config, { timeout: 'timeoutSeconds' });
    const seconds: unknown = config.timeoutSeconds ?? 10;
    if (typeof seconds !== 'number' || Number.isNaN(seconds) || seconds < 0) {
      const text = typeof seconds === 'string' ? JSON.stringify(seconds) : String(seconds);
      throw new RangeError(`timeoutSeconds is a number of seconds, or Infinity for no limit, not ${text}`);
    }
    this.timeout = seconds * 1000;
  }

  /**
   * Ask the sidecar to sign `intent`; resolves to the credential.
   *
   * A sidecar whose operator set `VOUCH_GRANT` signs under that grant, so leave
   * `parentCredential` out. When `intent` names a `delegatee` it then resolves
   * to the whole grant chain (a list), ready to hand on.
   *
   * By default the credential carries a proof set: Ed25519 and ML-DSA, and
   * SLH-DSA too when the sidecar's identity has that key. With
   * `postQuantum: false` it carries one signature, Ed25519.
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
    refuseRenamed(options, { hybrid: 'postQuantum' });
    const body: Record<string, unknown> = { intent };
    if (options.validSeconds !== undefined) body.validSeconds = options.validSeconds;
    if (options.parentCredential !== undefined) body.parentCredential = options.parentCredential;
    if (options.reputationScore !== undefined) body.reputationScore = options.reputationScore;
    if (options.credentialStatus !== undefined) body.credentialStatus = options.credentialStatus;
    // Left out or null: the default (both proofs); any other value as it reads.
    const postQuantum =
      options.postQuantum === undefined || options.postQuantum === null
        ? POST_QUANTUM_DEFAULTS.sign
        : Boolean(options.postQuantum);
    return this.call('POST', postQuantum ? '/sign/hybrid' : '/sign', body);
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
    let at: URL | undefined;
    try {
      at = new URL(this.url + path, pageBase());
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
    if (at === undefined || !usable || !namesHost(writtenAddress(this.url))) {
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
    const written = writtenAddress(this.url);
    if (this.tokenIsSaved && !isThisMachine(at, written)) return undefined;
    if (at.protocol !== 'https:' && !isNearby(at, written)) {
      throw new SidecarError(
        0,
        `the token is not sent to ${writtenHost(written) ?? at.hostname} over plain http: that is for a sidecar on ` +
          'this machine, at a private address such as 10.0.0.5, or named by one word with no dot such as ' +
          'vouch-sidecar. Give the sidecar an https address, or leave the token out when it needs none'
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
    const payload = body === undefined ? undefined : JSON.stringify(body);
    let answer: Answer;
    try {
      answer = await exchange(at, method, headers, payload, this.timeout);
    } catch (error) {
      throw new SidecarError(0, `cannot reach the sidecar at ${this.url}: ${whyNot(error)}`);
    }
    if (answer.hiddenRedirect || (answer.status >= 300 && answer.status < 400)) {
      throw new SidecarError(
        0,
        `cannot reach the sidecar at ${this.url}: it sent a redirect, and redirects are not followed: ` +
          "check the sidecar's address"
      );
    }
    const text = answer.text;
    if (text === undefined) {
      throw new SidecarError(
        0,
        `the answer from ${this.url} is larger than ${MAX_ANSWER_BYTES} bytes, so it is not used`
      );
    }
    if (answer.status < 200 || answer.status >= 300) {
      let reason = said(text.trim() || answer.statusText.trim()) || 'no reason given';
      if (answer.status === 401 && this.token && !token) {
        reason +=
          ` (the token in ${TOKEN_FILE} is sent only to a sidecar on this machine: ` +
          'pass the token as token or VOUCH_SIDECAR_TOKEN)';
      }
      throw new SidecarError(answer.status, reason);
    }
    try {
      return JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new SidecarError(0, `cannot reach the sidecar at ${this.url}: the answer cannot be read as JSON`);
    }
  }
}

/** What came back. `text` is undefined when the body is larger than MAX_ANSWER_BYTES. */
interface Answer {
  status: number;
  statusText: string;
  text: string | undefined;
  /** A browser follows no redirect with redirect: 'manual', and shows it as status 0. */
  hiddenRedirect: boolean;
}

/** The error when the answer stopped before its end. */
function cutShort(): Error {
  return new Error('the answer stopped before its end');
}

/** The error when the whole call took longer than `timeout` milliseconds. */
function tooSlow(timeout: number): Error {
  return new Error(`it did not answer within ${timeout / 1000} seconds`);
}

/**
 * One request and its answer, straight to the host `at` names, within
 * `timeout` milliseconds for the whole call. Node.js sends it with node:http
 * and an agent of its own: the global fetch and the global agents can send
 * through a proxy (NODE_USE_ENV_PROXY, or a dispatcher the app set), and a
 * fresh agent never does. So Node.js never falls back to fetch: when node:http
 * cannot be loaded, nothing is sent. A browser uses fetch.
 */
function exchange(
  at: URL,
  method: string,
  headers: Record<string, string>,
  body: string | undefined,
  timeout: number
): Promise<Answer> {
  if (!isNode()) return fetchExchange(at, method, headers, body, timeout);
  const name = at.protocol === 'https:' ? 'https' : 'http';
  const transport = nodeModule(name);
  if (typeof transport?.request !== 'function' || typeof transport.Agent !== 'function') {
    return Promise.reject(new Error(`node:${name} cannot be loaded here, so nothing is sent`));
  }
  return nodeExchange(transport, at, method, headers, body, timeout);
}

type LookupDone = (error: Error | null, address: string | { address: string; family: number }[], family?: number) => void;

/**
 * A name lookup for "localhost" that gives only 127.0.0.1, then ::1, as the
 * core does: a token sent to localhost stays on this machine, whatever a name
 * server says. It takes both forms Node.js asks in (one address, or all).
 */
function localhostOnly(_host: string, options: unknown, done?: LookupDone): void {
  const callback = (typeof options === 'function' ? options : done) as LookupDone;
  const asked = typeof options === 'object' && options !== null ? (options as { family?: unknown; all?: unknown }) : {};
  const family = typeof options === 'number' ? options : asked.family;
  const wanted = family === 4 || family === 'IPv4' ? 4 : family === 6 || family === 'IPv6' ? 6 : 0;
  const found = [
    { address: '127.0.0.1', family: 4 },
    { address: '::1', family: 6 },
  ].filter((one) => !wanted || one.family === wanted);
  if (asked.all) callback(null, found);
  else callback(null, found[0].address, found[0].family);
}

/**
 * A name lookup that gives only the addresses on this machine or a private
 * network, for a token sent over plain http to a one-word name: a search
 * domain or a name server can send such a name to the internet. When the name
 * stands for no such address, the call is refused.
 */
function privateOnly(host: string, options: unknown, done?: LookupDone): void {
  const callback = (typeof options === 'function' ? options : done) as LookupDone;
  const asked = typeof options === 'object' && options !== null ? (options as Record<string, unknown>) : {};
  const family = typeof options === 'number' ? options : asked.family;
  const dns = nodeModule('dns');
  dns.lookup(host, { ...asked, family, all: true }, (error: Error | null, found: { address: string; family: number }[]) => {
    if (error) return callback(error, []);
    const kept = found.filter((one) => isPrivateAddress(one.address));
    if (!kept.length) {
      return callback(
        new SidecarError(
          0,
          `the token is not sent to ${host} over plain http: the name stands for no address on this machine or a ` +
            'private network. Give the sidecar an https address, or leave the token out when it needs none'
        ),
        []
      );
    }
    if (asked.all) callback(null, kept);
    else callback(null, kept[0].address, kept[0].family);
  });
}

/**
 * Run `onTimeout` after `timeout` milliseconds. Infinity, or a wait longer
 * than a timer can hold (about 24.8 days), sets no timer: no time limit.
 */
function startTimer(onTimeout: () => void, timeout: number): ReturnType<typeof setTimeout> | undefined {
  return timeout > 0x7fffffff ? undefined : setTimeout(onTimeout, timeout);
}

function nodeExchange(
  transport: any,
  at: URL,
  method: string,
  headers: Record<string, string>,
  body: string | undefined,
  timeout: number
): Promise<Answer> {
  return new Promise<Answer>((resolve, reject) => {
    const agent = new transport.Agent({ keepAlive: false });
    const sent = { ...headers };
    if (body !== undefined) sent['Content-Length'] = String(Buffer.byteLength(body));
    const nearbyOnly =
      'Authorization' in headers && at.protocol !== 'https:' && SERVICE_NAME.test(at.hostname) && at.hostname !== 'localhost';
    const lookup = at.hostname === 'localhost' ? { lookup: localhostOnly } : nearbyOnly ? { lookup: privateOnly } : {};
    const request = transport.request(at, { method, headers: sent, agent, ...lookup });
    let done = false;
    const finish = (error: Error | undefined, answer?: Answer): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      request.destroy();
      agent.destroy();
      if (error) reject(error);
      else resolve(answer as Answer);
    };
    const timer = startTimer(() => finish(tooSlow(timeout)), timeout);
    request.on('error', (error: Error) => finish(error));
    request.on('response', (response: NodeJS.ReadableStream & { statusCode?: number; statusMessage?: string }) => {
      const status = response.statusCode ?? 0;
      const statusText = response.statusMessage ?? '';
      const pieces: Buffer[] = [];
      let size = 0;
      response.on('data', (piece: Buffer) => {
        size += piece.length;
        if (size > MAX_ANSWER_BYTES) finish(undefined, { status, statusText, text: undefined, hiddenRedirect: false });
        else pieces.push(piece);
      });
      response.on('end', () => {
        const text = Buffer.concat(pieces).toString('utf8');
        finish(undefined, { status, statusText, text, hiddenRedirect: false });
      });
      // An answer cut before its end (Node says 'aborted') is never used.
      response.on('error', () => finish(cutShort()));
      response.on('close', () => finish(cutShort()));
    });
    request.end(body);
  });
}

async function fetchExchange(
  at: URL,
  method: string,
  headers: Record<string, string>,
  body: string | undefined,
  timeout: number
): Promise<Answer> {
  const controller = new AbortController();
  const timer = startTimer(() => controller.abort(), timeout);
  try {
    const response = await fetch(at.href, { method, headers, body, redirect: 'manual', signal: controller.signal });
    const text = await readUpTo(response, MAX_ANSWER_BYTES);
    return {
      status: response.status,
      statusText: response.statusText,
      text,
      hiddenRedirect: response.type === 'opaqueredirect',
    };
  } catch (error) {
    throw controller.signal.aborted ? tooSlow(timeout) : error;
  } finally {
    clearTimeout(timer);
  }
}

/** What stopped a request, in words. Node keeps the reason in `cause`. */
function whyNot(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const cause = (error as { cause?: unknown }).cause;
  const deeper = cause instanceof Error && cause.message ? ` (${cause.message})` : '';
  return error.message + deeper;
}
