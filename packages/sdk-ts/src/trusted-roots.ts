/**
 * Trusted starting points for delegation chains.
 *
 * A delegation chain says "A let B act, and B let C act". It is only worth
 * something if A is someone you trust. So a verifier handed a chained
 * credential needs to know which starting points (trusted roots) you accept.
 * Mirrors `vouch/trusted_roots.py`. A verifier looks, in this order:
 *
 * 1. The call: `await verify(credential, key, { trustedRoots: ['yourcompany.com'] })`.
 * 2. On Node, `VOUCH_TRUSTED_ROOTS` (comma separated), for services. When it
 *    is set it replaces the saved list, even when it is empty.
 * 3. On Node, the list saved with `vouch trust yourcompany.com`, kept in
 *    `~/.vouch/trusted_roots`, one per line. Browsers have no saved list.
 *
 * A bare domain is short for its did:web identifier: `yourcompany.com` means
 * `did:web:yourcompany.com`. Full DIDs (`did:web:...`, `did:key:...`,
 * `did:webvh:...`) work too. A did:webvh root is always the exact DID, SCID
 * included; a domain never stands for one.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { parseDidWeb } from './did-resolve';
import { DidWebvhError, parseDidWebvh } from './did-webvh';

export const TRUSTED_ROOTS_ENV_VAR = 'VOUCH_TRUSTED_ROOTS';
export const TRUSTED_ROOTS_FILE_NAME = 'trusted_roots';
// The saved list is a short text file; a larger one is not a list of roots.
const MAX_FILE_BYTES = 64 * 1024;

/** A trusted root is not a DID or a domain name. */
export class TrustedRootError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TrustedRootError';
  }
}

/**
 * The DID a trusted root names. A full DID is kept as it is; a bare domain
 * (`yourcompany.com`, or `yourcompany.com:8443` with a port) becomes its
 * did:web identifier.
 *
 * @throws TrustedRootError the value is neither.
 */
export function normalizeRoot(value: unknown): string {
  if (typeof value !== 'string' || !value || value !== value.trim()) {
    throw new TrustedRootError('a trusted root is a DID or a domain name');
  }
  const shown = JSON.stringify(value.slice(0, 80));
  if (value.startsWith('did:')) {
    const first = value.indexOf(':', 4);
    if (first <= 4 || first === value.length - 1 || /\s/.test(value)) {
      throw new TrustedRootError(`not a DID: ${shown}`);
    }
    if (value.startsWith('did:web:')) {
      try {
        parseDidWeb(value);
      } catch (e) {
        throw new TrustedRootError((e as Error).message);
      }
    }
    if (value.startsWith('did:webvh:')) {
      // A did:webvh root is that exact DID: its SCID pins one log, so it is
      // never widened to the domain or to the did:web DID there.
      try {
        parseDidWebvh(value);
      } catch (e) {
        if (e instanceof DidWebvhError) throw new TrustedRootError(e.message);
        throw e;
      }
    }
    return value;
  }
  const did = 'did:web:' + value.replace(/:/g, '%3A');
  try {
    parseDidWeb(did);
  } catch {
    throw new TrustedRootError(`not a DID or a domain name: ${shown} (for example yourcompany.com)`);
  }
  return did;
}

function isNode(): boolean {
  const p = (globalThis as { process?: { versions?: { node?: string } } }).process;
  return !!p?.versions?.node;
}

/**
 * Where the saved list lives: `~/.vouch/trusted_roots`. The home folder is
 * `HOME` (then `USERPROFILE`) when set, as Python's `expanduser` reads it.
 */
export function trustedRootsFile(): string {
  const home = process.env.HOME || process.env.USERPROFILE || os.homedir();
  return path.join(home, '.vouch', TRUSTED_ROOTS_FILE_NAME);
}

function parseLines(text: string): string[] {
  const roots: string[] = [];
  for (const line of text.split(/\r\n|\r|\n/)) {
    const entry = line.trim();
    if (!entry || entry.startsWith('#')) continue;
    let root: string;
    try {
      root = normalizeRoot(entry);
    } catch {
      // eslint-disable-next-line no-console
      console.warn('vouch: ignoring a trusted root that is not a DID or domain');
      continue;
    }
    if (!roots.includes(root)) roots.push(root);
  }
  return roots;
}

/**
 * The roots saved with `vouch trust`, or an empty list. The file is ignored
 * (with a warning) when it is not a regular file, is larger than 64 KiB, or
 * can be changed by other users, since anyone who can write it decides whom
 * this account trusts.
 */
export function savedTrustedRoots(): string[] {
  if (!isNode()) return [];
  const file = trustedRootsFile();
  let info: fs.Stats;
  try {
    info = fs.lstatSync(file);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return [];
    // eslint-disable-next-line no-console
    console.warn(`vouch: cannot read ${file}; no saved trusted roots are used`);
    return [];
  }
  const warn = (why: string) => {
    // eslint-disable-next-line no-console
    console.warn(`vouch: ${file} ${why}; no saved trusted roots are used`);
  };
  if (!info.isFile()) {
    warn('is not a regular file');
    return [];
  }
  if (process.platform !== 'win32' && (info.mode & 0o022) !== 0) {
    warn(`can be changed by other users (run: chmod 600 ${file})`);
    return [];
  }
  if (info.size > MAX_FILE_BYTES) {
    warn('is too large');
    return [];
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(fs.readFileSync(file));
  } catch {
    warn('cannot be read');
    return [];
  }
  return parseLines(text);
}

/** The roots named by `VOUCH_TRUSTED_ROOTS`, or null when it is not set (or not on Node). */
export function envTrustedRoots(): string[] | null {
  if (!isNode()) return null;
  const raw = process.env[TRUSTED_ROOTS_ENV_VAR];
  if (raw === undefined) return null;
  return parseLines(raw.replace(/,/g, '\n'));
}

/**
 * The roots a verifier uses when the caller passes none: `VOUCH_TRUSTED_ROOTS`
 * when it is set, else the saved list. Null when neither names any root.
 */
export function defaultTrustedRoots(): string[] | null {
  const fromEnv = envTrustedRoots();
  const roots = fromEnv !== null ? fromEnv : savedTrustedRoots();
  return roots.length ? roots : null;
}

/**
 * The refusal for a chained credential when nobody named a trusted root. A
 * refusal names the chain's starting point in place of "<root DID>".
 */
export const NO_TRUSTED_ROOTS_MESSAGE =
  "the chain's starting point is not trusted: run `vouch trust <root DID>`";
