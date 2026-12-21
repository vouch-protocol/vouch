/**
 * The grant an agent signs under when its code names none: `VOUCH_GRANT`.
 *
 * An operator sets `VOUCH_GRANT` to the path of the grant (or grant chain) an
 * agent was handed, and the agent's program needs no change: every call it
 * signs is signed under that grant, by the same rules as a `parent` in code. A
 * call outside the grant is refused and does not run.
 *
 * - The file is read again for each call, so a new grant needs no restart.
 *   While the variable is set and the file cannot be used, every call is
 *   refused.
 * - It counts for the process's own identity (the one `VOUCH_DID` or
 *   `VOUCH_KEY` names) and for the agent the grant names. Another signer in
 *   the same process does not use it, and one log line says so. When the
 *   process has no identity of its own, every signer uses it.
 * - A parent given in code comes first.
 *
 * A port of `vouch/_operator_grant.py` (the Python SDK is the reference).
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { grantChain } from './grant-chain';
import { DID_ENV, KEY_ENV, didKeyFor, keySpec, loadPrivateKey } from './keysource';
import type { VouchCredential } from './vc';

export const GRANT_ENV = 'VOUCH_GRANT';

/** A grant or a grant chain is a small JSON document; a larger file is not one. */
const MAX_GRANT_FILE_BYTES = 1024 * 1024 + 64 * 1024;

/** `VOUCH_GRANT` is set and names no usable grant, so nothing is signed. */
export class OperatorGrantError extends Error {
  constructor(message: string) {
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
    return new Error(`${error.message}. The grant is the one ${GRANT_ENV} names: ${this.path}`);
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
const told = new Set<string>();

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
    throw new OperatorGrantError(`the grant ${GRANT_ENV} names cannot be used: ${file}: ${why}`);
  };
  let raw: Buffer;
  try {
    // A pipe would be empty the second time, and could keep a call waiting.
    const stat = fs.statSync(file);
    if (!stat.isFile()) refuse('it is not a file');
    if (stat.size > MAX_GRANT_FILE_BYTES) refuse('the file is too large to be a grant or a grant chain');
    raw = fs.readFileSync(file);
  } catch (error) {
    if (error instanceof OperatorGrantError) throw error;
    return refuse(reason(error));
  }
  let grant: unknown;
  try {
    grant = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
  } catch (error) {
    return refuse(error instanceof TypeError ? 'it is not UTF-8 text' : `it is not JSON (${(error as Error).message})`);
  }
  if (!grant || typeof grant !== 'object' || Object.keys(grant).length === 0) {
    return refuse('it is not a grant (a JSON object) or a grant chain (a JSON list)');
  }
  return { file, grant: grant as Parent };
}

/**
 * Whether two DIDs could name one agent. Letter case is ignored, so a did:web
 * written two ways is one agent; signing makes the exact check.
 */
function same(one: string, other: string): boolean {
  return one.split('#')[0].toLowerCase() === other.split('#')[0].toLowerCase();
}

let ownKey: { source: string; did: string | undefined } | undefined;

/** The DID of the process's own identity, or undefined when it has none. */
function ownDid(): string | undefined {
  const named = process.env[DID_ENV]?.trim();
  if (named) return named;
  const source = process.env[KEY_ENV];
  if (!source) return undefined;
  if (ownKey?.source !== source) {
    let did: string | undefined;
    try {
      const spec = keySpec();
      if (spec && spec.kind !== 'ephemeral') {
        const key = loadPrivateKey(spec);
        did = key.did || didKeyFor(key.privateKeyJwk);
      }
    } catch {
      did = undefined; // no usable key: the process has no identity of its own
    }
    ownKey = { source, did };
  }
  return ownKey.did;
}

/** The intent of a grant, or of the last grant of a grant chain; `{}` when there is none. */
export function grantedIntent(parent: unknown): Record<string, unknown> {
  const grant = Array.isArray(parent) ? parent[parent.length - 1] : parent;
  const intent = (grant as { credentialSubject?: { intent?: unknown } } | null | undefined)?.credentialSubject?.intent;
  return intent && typeof intent === 'object' ? (intent as Record<string, unknown>) : {};
}

/** The DID an `Agent`, a `Signer` or another signer signs as, when it says so. */
export function didOf(signer: unknown): string | undefined {
  const known = signer as { getDid?: () => unknown; did?: unknown };
  const did = typeof known?.getDid === 'function' ? known.getDid() : known?.did;
  return typeof did === 'string' ? did : undefined;
}

/**
 * What the agent `did` signs a call under: `parent` when it is given, else the
 * grant `VOUCH_GRANT` names when that one is for this agent.
 *
 * @throws OperatorGrantError `VOUCH_GRANT` is set and names no usable grant.
 */
export function grantFor(did: string | undefined, parent?: unknown): Under {
  if (parent !== undefined && parent !== null) return new Under(parent as Parent, ' under the grant');
  const source = typeof process === 'undefined' ? undefined : process.env?.[GRANT_ENV];
  if (source === undefined) return NO_GRANT;
  let found: { file: string; grant: Parent } | undefined;
  let problem: unknown;
  try {
    found = readGrant(source);
  } catch (error) {
    problem = error;
  }
  const delegatee = grantedIntent(found?.grant).delegatee;
  const named = typeof delegatee === 'string' ? delegatee : undefined;
  if (did !== undefined && !(named && same(named, did))) {
    const own = ownDid();
    if (own !== undefined && !same(own, did)) {
      const key = JSON.stringify([source, did]);
      if (!told.has(key)) {
        told.add(key);
        // eslint-disable-next-line no-console
        console.warn(
          `vouch: ${GRANT_ENV} is for ${named ?? own}, so ${did} does not sign under it. ` +
            'To sign under a grant of its own, give it as the parent',
        );
      }
      return NO_GRANT;
    }
  }
  if (!found) throw problem;
  if (did !== undefined && named && !same(named, did)) {
    throw new OperatorGrantError(
      `the grant ${GRANT_ENV} names is for ${named}, and this signs as ${did}: ${found.file}`,
    );
  }
  return new Under(found.grant, ` under the grant ${GRANT_ENV} names`, found.file);
}
