/**
 * The grant an agent signs under when its code names none: `VOUCH_GRANT`.
 *
 * An operator sets `VOUCH_GRANT` to the path of the grant (or grant chain) an
 * agent was handed. Every call the agent signs is then signed under that
 * grant, by the same rules as a `parent` in code. A call outside the grant is
 * refused and does not run.
 *
 * - The file is read again for each call, so a new grant needs no restart.
 *   While the variable is set and the file cannot be used, every call is
 *   refused.
 * - It counts for the process's own identity (the one `VOUCH_DID` or
 *   `VOUCH_KEY` names), under whatever DID it signs, and for the agent the
 *   grant names. Another signer in the same process does not use it, and one
 *   log line says so. That takes a grant that names somebody else: until one
 *   was read, every signer is refused. When the process has no identity of its
 *   own, every signer uses it.
 * - No refusal names the file, because the reader can be the model. The log
 *   does.
 * - A parent given in code comes first.
 *
 * A port of `vouch/_operator_grant.py` (the Python SDK is the reference).
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { grantChain } from './grant-chain';
import { DID_ENV, KEY_ENV, didKeyFor, keySpec, loadPrivateKey } from './keysource';
import type { SignOptions } from './types';
import type { VouchCredential } from './vc';

export const GRANT_ENV = 'VOUCH_GRANT';

/** A grant or a grant chain is a small JSON document; a larger file is not one. */
const MAX_GRANT_FILE_BYTES = 1024 * 1024 + 64 * 1024;

/** `VOUCH_GRANT` is set and names no usable grant, so nothing is signed. */
export class OperatorGrantError extends Error {
  constructor(
    message: string,
    /** The file, which the message leaves out. */
    readonly path?: string,
  ) {
    super(message);
    this.name = 'OperatorGrantError';
  }
}

type Parent = VouchCredential | VouchCredential[];

/** What a call is signed under. */
export class Under {
  constructor(
    /** The grant or grant chain, or undefined. */
    readonly parent?: Parent,
    /** For a refusal: `''`, `' under the grant'` or `' under the grant VOUCH_GRANT names'`. */
    readonly words = '',
    /** The file `VOUCH_GRANT` names, when the grant is that one. */
    readonly path?: string,
  ) {}

  /** `error` again, naming the grant when the code did not give it. */
  refusal(error: unknown): unknown {
    if (this.path === undefined || !(error instanceof Error)) return error;
    tellOnce(`vouch: the grant ${GRANT_ENV} names is ${this.path}`);
    return new Error(`${error.message}. The grant is the one ${GRANT_ENV} names`);
  }

  /** Sign one call with `signer`. */
  async sign(signer: { sign(opts: SignOptions): Promise<VouchCredential> }, opts: SignOptions): Promise<VouchCredential> {
    // What would come back does not hold the grant above it, and the helper
    // that gets it could not use it.
    if (this.path !== undefined && isGrantIntent(opts?.intent)) {
      throw new Error(
        'this names a delegatee, so it is a grant. Use delegate(), which gives back the whole ' +
          `chain to hand on, with the grant ${GRANT_ENV} names in it`,
      );
    }
    try {
      return await signer.sign(this.parent ? { ...opts, parentCredential: this.parent } : opts);
    } catch (error) {
      throw this.refusal(error);
    }
  }

  /**
   * What to hand the delegatee of `made`. Under `VOUCH_GRANT` the caller never
   * held the grant above it, so it is the whole chain.
   */
  handOn(made: VouchCredential): VouchCredential | VouchCredential[] {
    return this.path === undefined ? made : grantChain(this.parent as Parent, made);
  }
}

const NO_GRANT = new Under();

/** What a log line already said, and how many of them are kept. */
const told = new Set<string>();
const TOLD_MAX = 1000;

/** Whom the grant was for when `VOUCH_GRANT` (the key) was last readable. */
const lastNamed = new Map<string, string | undefined>();

function tellOnce(text: string): void {
  if (told.has(text) || told.size >= TOLD_MAX) return;
  told.add(text);
  // eslint-disable-next-line no-console
  console.warn(text);
}

function isGrantIntent(intent: unknown): boolean {
  const delegatee = (intent as { delegatee?: unknown } | null | undefined)?.delegatee;
  return typeof delegatee === 'string' && delegatee !== '';
}

function reason(error: unknown): string {
  const code = (error as NodeJS.ErrnoException)?.code;
  if (code === 'ENOENT') return 'no such file or directory';
  if (code === 'EACCES') return 'permission denied';
  return code ?? (error instanceof Error ? error.message : String(error));
}

function readGrant(source: string): { file: string; grant: Parent } {
  if (!source.trim()) throw new OperatorGrantError(`${GRANT_ENV} is set but empty: give it the path of the grant`);
  if (/^\s*[{[]/.test(source)) {
    throw new OperatorGrantError(`${GRANT_ENV} takes the path of the grant file, not the grant`);
  }
  const file = path.resolve(source === '~' || source.startsWith('~/') ? os.homedir() + source.slice(1) : source);
  const refuse = (why: string): never => {
    throw new OperatorGrantError(`the grant ${GRANT_ENV} names cannot be used: ${why}`, file);
  };
  let raw: Buffer;
  let fd: number | undefined;
  try {
    // A pipe would be empty the second time, and must not keep a call
    // waiting: it is opened without waiting, then looked at.
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
    if (!fs.fstatSync(fd).isFile()) refuse('it is not a file');
    raw = readUpTo(fd, MAX_GRANT_FILE_BYTES + 1);
    if (raw.length > MAX_GRANT_FILE_BYTES) refuse('the file is too large to be a grant or a grant chain');
  } catch (error) {
    if (error instanceof OperatorGrantError) throw error;
    return refuse(reason(error));
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  let grant: unknown;
  try {
    grant = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
  } catch (error) {
    // Never the parser's own message: it quotes the file.
    return refuse(error instanceof TypeError ? 'it is not UTF-8 text' : 'it is not JSON');
  }
  if (!grant || typeof grant !== 'object' || Object.keys(grant).length === 0) {
    return refuse('it is not a grant (a JSON object) or a grant chain (a JSON list)');
  }
  return { file, grant: grant as Parent };
}

function readUpTo(fd: number, limit: number): Buffer {
  const parts: Buffer[] = [];
  for (let left = limit; left > 0; ) {
    const part = Buffer.alloc(Math.min(left, 64 * 1024));
    const read = fs.readSync(fd, part, 0, part.length, null);
    if (read === 0) break;
    parts.push(part.subarray(0, read));
    left -= read;
  }
  return Buffer.concat(parts);
}

/**
 * Whether two DIDs could name one agent. Letter case is ignored, so a did:web
 * written two ways is one agent; signing makes the exact check.
 */
function same(one: string, other: string): boolean {
  return one.split('#')[0].toLowerCase() === other.split('#')[0].toLowerCase();
}

let ownKey: { source: string; did?: string; key?: string } | undefined;

/** The DID of the process's own identity and the did:key of its key, as far as it has them. */
function ownIdentity(): { did?: string; key?: string } {
  const source = process.env[KEY_ENV];
  if (!source) ownKey = undefined;
  else if (ownKey?.source !== source) {
    ownKey = { source };
    try {
      const spec = keySpec();
      if (spec && spec.kind !== 'ephemeral') {
        const held = loadPrivateKey(spec);
        ownKey.key = didKeyFor(held.privateKeyJwk);
        ownKey.did = held.did || ownKey.key;
      }
    } catch {
      // no usable key: the process has no identity of its own
    }
  }
  return { did: process.env[DID_ENV]?.trim() || ownKey?.did, key: ownKey?.key };
}

/** The intent of a grant, or of the last grant of a grant chain; `{}` when there is none. */
export function grantedIntent(parent: unknown): Record<string, unknown> {
  const grant = Array.isArray(parent) ? parent[parent.length - 1] : parent;
  const intent = (grant as { credentialSubject?: { intent?: unknown } } | null | undefined)?.credentialSubject?.intent;
  return intent && typeof intent === 'object' ? (intent as Record<string, unknown>) : {};
}

/** The DID an `Agent`, a `Signer` or another signer signs as, when it says so. */
function didOf(signer: unknown): string | undefined {
  const known = signer as { getDid?: () => unknown; did?: unknown };
  const did = typeof known?.getDid === 'function' ? known.getDid() : known?.did;
  return typeof did === 'string' ? did : undefined;
}

/**
 * What `signer` signs a call under: `parent` when it is given, else the grant
 * `VOUCH_GRANT` names when that one is for this agent.
 *
 * @throws OperatorGrantError `VOUCH_GRANT` is set and names no usable grant.
 */
export async function grantFor(signer: unknown, parent?: unknown): Promise<Under> {
  if (parent !== undefined && parent !== null) return new Under(parent as Parent, ' under the grant');
  const source = typeof process === 'undefined' ? undefined : process.env?.[GRANT_ENV];
  if (source === undefined) return NO_GRANT;
  const did = didOf(signer);
  let found: { file: string; grant: Parent } | undefined;
  let problem: unknown;
  try {
    found = readGrant(source);
    const { delegatee } = grantedIntent(found.grant);
    lastNamed.set(source, typeof delegatee === 'string' ? delegatee : undefined);
  } catch (error) {
    problem = error;
  }
  // A file that cannot be used says nothing about whose grant it holds.
  const named = lastNamed.get(source);
  const forAnother = did !== undefined && named !== undefined && !same(named, did);
  if (forAnother) {
    const own = ownIdentity();
    if (own.did !== undefined && !same(own.did, did) && !(own.key && own.key === (await keyOf(signer)))) {
      tellOnce(
        `vouch: ${GRANT_ENV} is for ${named}, so ${did} does not sign under it. ` +
          'To sign under a grant of its own, give it as the parent',
      );
      return NO_GRANT;
    }
  }
  if (!found) {
    tellOnce(`vouch: ${(problem as Error).message}: ${(problem as OperatorGrantError).path ?? source}`);
    throw problem;
  }
  if (forAnother) {
    tellOnce(`vouch: the grant ${GRANT_ENV} names is ${found.file}`);
    throw new OperatorGrantError(
      `the grant ${GRANT_ENV} names is for ${named}, and this signs as ${did}`,
      found.file,
    );
  }
  return new Under(found.grant, ` under the grant ${GRANT_ENV} names`, found.file);
}

/** The did:key of the key a signer holds, or undefined when it does not say. */
async function keyOf(signer: unknown): Promise<string | undefined> {
  const held = (signer as { signer?: unknown })?.signer ?? signer;
  const known = held as { getPublicKeyMultikey?: () => unknown };
  if (typeof known?.getPublicKeyMultikey !== 'function') return undefined;
  const key = await known.getPublicKeyMultikey();
  return typeof key === 'string' ? `did:key:${key}` : undefined;
}
