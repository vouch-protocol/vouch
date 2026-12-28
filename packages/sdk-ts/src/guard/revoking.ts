/**
 * Stopping an agent, or one grant, at this server from code, and letting it
 * in again (new in 4.5.0). The terminal does the same: `vouch revoke`.
 *
 * ```ts
 * import { Guard, revoke } from '@vouch-protocol-official/sdk';
 *
 * const guard = new Guard('vouch-policy.json');
 * guard.revoke('did:key:z6Mk...'); // stop this agent, and everything under it
 * guard.unrevoke('did:key:z6Mk...'); // let it in again
 * guard.revoked(); // what is stopped now
 * guard.revoke({ file: 'grant.json' }); // stop one grant, from its file
 * revoke('did:key:z6Mk...', { policy: 'vouch-policy.json' }); // a script with no guard
 * ```
 *
 * The change goes to the server's revoked list (`vouch-revoked.json` next to
 * its policy, or the file `checks.revokedList` names). Every guard reads it
 * again for each call, so a change counts from the next call on, in every
 * process. Only the server's owner makes these calls: no route of a guarded
 * server reaches them.
 *
 * Node only: it changes a file. What goes on the list, and the list's new
 * text, come from the Rust core's rules (`revokedEntry`, `revokedChange`), so
 * the bytes are the ones `vouch revoke` writes. This module reads and writes
 * the files the way the core's own writer does (core/vouch-core/src/
 * revoked_file.rs). Changes keep apart through the lock file
 * `.vouch-revoked.lock` in each folder they change, which every language
 * takes (Node has no `flock`; the others take that too).
 *
 * Text is always a DID, a web address or a grant's digest, never a file
 * name. A grant's file is given as `{ file: path }`.
 *
 * Status-list slots, which the computer that gave a grant publishes, stay
 * with the terminal command `vouch revoke` on that computer. These calls
 * change this server's list only.
 */

import { core, toJsonText } from '../core';
import { othersCanWrite } from '../file-mode';
import { nodeBuiltin } from '../node-builtin';
import { realPath, pathAsWritten } from '../paths';
import { PolicyError, parsePolicyText, policyFromObject, readOwnFile } from '../policy/index';
import { parseStrictJson } from '../policy/strict-json';
import { formatProtocolTime, parseProtocolTime } from '../timefmt';

/** The list's name when the policy does not say. */
const DEFAULT_NAME = 'vouch-revoked.json';

/** What a guard whose policy was given in code says. */
export const IN_MEMORY =
  "This guard's policy is in memory, so it has no revoked list. Give the policy as a file, or name a list " +
  'with checks.revokedList.';

/** The largest grant file read, in bytes. */
const MAX_GRANT_FILE_BYTES = 1024 * 1024 + 64 * 1024;

/** How many times the policy's rewrite starts over when it changed meanwhile. */
const TRIES = 3;

/** What a call to revoke, or to let in again, came to. */
export interface RevokeResult {
  /** The agent's DID, or the grant (`the grant from A to B`). */
  readonly stopped: string;
  /** The revoked list. Null when nothing had to be done: a grant that ended already. */
  readonly path: string | null;
  /** Whether the list now differs. */
  readonly changed: boolean;
  /** The call that undoes this one. Null when nothing was done. */
  readonly undo: string | null;
  /** What the terminal says. */
  readonly message: string;
  /** The list's entry for it. */
  readonly entry: Readonly<Record<string, string>>;
}

/** One entry of a revoked list: an agent (`did`) or a grant (`grant`). */
export type RevokedEntry = Readonly<Record<string, string>>;

/**
 * What to revoke: an agent's DID, a grant (its object, its chain, or its JSON
 * text), a grant's file as `{ file: path }`, or (to let it in again) a
 * grant's digest. Text is never read as a file.
 */
export type RevokeWhat = string | { file: string } | Record<string, unknown> | unknown[];

/** Where the list is: the policy's file, or the list's own file. */
export interface RevokedPlace {
  policy?: string;
  list?: string;
}

/** A refusal: the answer `{"error": text}`. */
class Refusal extends Error {}

/** A grant's JSON text, sent as it is written so its numbers stay exact. */
class JsonText {
  constructor(readonly text: string) {}
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Fs = any;

/** The file system, or a clear error where there is none (a browser, an edge runtime). */
function nodeFs(fn: string): Fs {
  const fs = nodeBuiltin('node:fs');
  if (!fs || typeof fs.renameSync !== 'function' || typeof fs.fsyncSync !== 'function') {
    throw new PolicyError(`${fn} needs Node: it changes a file`);
  }
  return fs;
}

// ---------------------------------------------------------------------------
// The calls
// ---------------------------------------------------------------------------

/**
 * Stop an agent, or one grant, at the server of the policy in `policy`, from
 * its next call on. {@link Guard.revoke} for a script with no guard.
 *
 * @throws PolicyError `what` names no agent or grant, or the list cannot be
 *   read or changed. The list is then as it was.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AgentIdentity, revoke } from '@vouch-protocol-official/sdk';
 *
 * const policy = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'server-')), 'vouch-policy.json');
 * fs.writeFileSync(policy, JSON.stringify({ version: 1, trust: { allowAnyIssuer: true } }));
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 *
 * const done = revoke(agent.did, { policy }); // stopped from its next call on
 * console.log(done.changed); // true
 * console.log(done.undo); // unrevoke("did:key:z6Mk...", { policy: "/tmp/server-.../vouch-policy.json" })
 * ```
 */
export function revoke(what: RevokeWhat, options: { policy: string }): RevokeResult {
  return scriptCall('revoke', what, options);
}

/**
 * Let an agent or a grant in again: what {@link revoke} was given, or the
 * grant's digest that {@link revoked} shows. Something that is not on the
 * list is no error: `changed` is false.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AgentIdentity, revoke, unrevoke } from '@vouch-protocol-official/sdk';
 *
 * const policy = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'server-')), 'vouch-policy.json');
 * fs.writeFileSync(policy, JSON.stringify({ version: 1, trust: { allowAnyIssuer: true } }));
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 *
 * revoke(agent.did, { policy });
 * console.log(unrevoke(agent.did, { policy }).changed); // true: let in again
 * ```
 */
export function unrevoke(what: RevokeWhat, options: { policy: string }): RevokeResult {
  return scriptCall('unrevoke', what, options);
}

/**
 * What the server of the policy in `policy` has revoked: one entry for each
 * agent (`did`) or grant (`grant`).
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AgentIdentity, revoke, revoked } from '@vouch-protocol-official/sdk';
 *
 * const policy = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'server-')), 'vouch-policy.json');
 * fs.writeFileSync(policy, JSON.stringify({ version: 1, trust: { allowAnyIssuer: true } }));
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 *
 * revoke(agent.did, { policy });
 * console.log(revoked({ policy }).length); // 1
 * ```
 */
export function revoked(options: { policy: string }): RevokedEntry[] {
  return revokedEntries({ policy: policyOption(options) });
}

function policyOption(options: { policy: string } | undefined): string {
  const policy = options?.policy;
  if (typeof policy !== 'string' || policy.trim() === '') {
    throw new PolicyError("give the server's policy file, for example { policy: 'vouch-policy.json' }");
  }
  return policy;
}

function scriptCall(fn: 'revoke' | 'unrevoke', what: RevokeWhat, options: { policy: string }): RevokeResult {
  const policy = policyOption(options);
  const more = `, { policy: ${JSON.stringify(policy)} }`;
  return revocation(fn, { policy }, what, `unrevoke({}${more})`, `revoke({}${more})`);
}

/** {@link Guard.revoke} and {@link Guard.unrevoke}. */
export function revocation(
  fn: 'revoke' | 'unrevoke',
  place: RevokedPlace,
  what: RevokeWhat,
  undoCall = 'guard.unrevoke({})',
  redoCall = 'guard.revoke({})',
): RevokeResult {
  nodeFs(fn);
  const answer = revokedListFile({ fn, ...place, ...whatToSend(what), undoCall, redoCall });
  if (typeof answer.error === 'string') throw new PolicyError(answer.error);
  const entry = Object.freeze({ ...((answer.entry ?? {}) as Record<string, string>) });
  return Object.freeze({
    stopped: String(answer.stopped ?? ''),
    path: typeof answer.path === 'string' ? answer.path : null,
    changed: answer.changed === true,
    undo: typeof answer.undo === 'string' ? answer.undo : null,
    message: String(answer.message ?? ''),
    entry,
  });
}

/** {@link Guard.revoked}. */
export function revokedEntries(place: RevokedPlace): RevokedEntry[] {
  nodeFs('revoked');
  const answer = revokedListFile({ fn: 'revoked', ...place });
  if (typeof answer.error === 'string') throw new PolicyError(answer.error);
  return ((answer.entries ?? []) as Array<Record<string, string>>).map((entry) => Object.freeze({ ...entry }));
}

/**
 * `{ file: path }` goes as `grantFile`. Text that starts like JSON is a
 * grant's JSON text, and goes as the grant itself. The rest goes as it is.
 */
function whatToSend(what: unknown): { what?: unknown; grantFile?: string } {
  if (isFileGiven(what)) return { grantFile: what.file };
  if (typeof what !== 'string') return { what };
  const trimmed = what.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return { what };
  try {
    if (parseStrictJson(trimmed).problems.length === 0) return { what: new JsonText(trimmed) };
  } catch {
    // said below
  }
  throw new PolicyError('that text starts like a grant, but it is not JSON');
}

/** `{ file: path }`: an object whose only key is `file`, a text. */
function isFileGiven(what: unknown): what is { file: string } {
  if (what === null || typeof what !== 'object' || Array.isArray(what)) return false;
  const keys = Object.keys(what);
  return keys.length === 1 && keys[0] === 'file' && typeof (what as { file: unknown }).file === 'string';
}

// ---------------------------------------------------------------------------
// The request, as the core's writer takes it
// ---------------------------------------------------------------------------

/**
 * `{"fn": "revoke" | "unrevoke" | "revoked", "policy", "list", "what",
 * "grantFile", "new", "now", "undoCall", "redoCall"}` to the answer the core's
 * `vouch_revoked_list_file` gives: `{"stopped", "entry", "path", "changed",
 * "first", "byHand", "undo", "message"}`, or `{"path", "entries"}`, or a
 * refusal, `{"error": text}`.
 */
export function revokedListFile(request: {
  fn: string;
  policy?: string | null;
  list?: string | null;
  what?: unknown;
  grantFile?: string;
  new?: boolean;
  now?: string;
  undoCall?: string;
  redoCall?: string;
}): Record<string, unknown> {
  const fs = nodeFs(request.fn === 'revoked' ? 'revoked' : 'revoke');
  const place = { policy: request.policy ?? undefined, named: request.list ?? undefined };
  try {
    if (request.fn === 'revoke' || request.fn === 'unrevoke') {
      const now = formatProtocolTime(request.now === undefined ? new Date() : parseProtocolTime(request.now));
      return change(fs, place, request, request.fn === 'unrevoke', now);
    }
    if (request.fn === 'revoked') return listed(fs, place);
  } catch (error) {
    if (error instanceof Refusal) return { error: error.message };
    throw error;
  }
  throw new PolicyError('fn must be revoke, unrevoke or revoked');
}

interface Place {
  policy?: string;
  named?: string;
}

/** Ask one of the core's two rules. A refusal is a Refusal. */
function rule(fn: 'revokedEntry' | 'revokedChange', request: Record<string, unknown>): Record<string, unknown> {
  const { what, ...rest } = request;
  let text = toJsonText({ fn, ...rest }, false);
  if ('what' in request) {
    let whatText: string;
    try {
      whatText = what instanceof JsonText ? what.text : what === undefined ? 'null' : toJsonText(what, false);
    } catch (error) {
      throw new Refusal(`that grant cannot be written as JSON: ${(error as Error).message}`);
    }
    text = `{"what":${whatText},${text.slice(1)}`;
  }
  const answer = JSON.parse(core().grantChainRules(text)) as { ok?: Record<string, unknown>; error?: string };
  if (typeof answer.error === 'string') throw new Refusal(answer.error);
  return answer.ok ?? {};
}

/**
 * The entry for what the request names. A grant file, given as `grantFile`,
 * is read here: text in `what` is never a file. `policyText` gives the keys a
 * grant's signature is checked with.
 */
function entryFor(
  fs: Fs,
  request: Record<string, unknown>,
  undo: boolean,
  now: string,
  policyText: string | undefined,
): Record<string, unknown> {
  const asked: Record<string, unknown> = {
    what: request.what ?? null,
    undo,
    now,
    undoCall: request.undoCall ?? null,
    redoCall: request.redoCall ?? null,
    policyText: policyText ?? null,
  };
  const file = request.grantFile;
  if (file !== undefined && file !== null) {
    if (typeof file !== 'string') throw new Refusal("grantFile must be the path of a grant's file");
    if (request.what !== undefined && request.what !== null) throw new Refusal('give what or grantFile, not both');
    asked.what = readGrantFile(fs, file);
    asked.shown = file;
  }
  return rule('revokedEntry', asked);
}

function readGrantFile(fs: Fs, file: string): JsonText {
  const unreadable = (why: string): Refusal => new Refusal(`Error reading ${file}: ${why}`);
  let bytes: Buffer;
  try {
    const fd = fs.openSync(file, 'r');
    try {
      const buf = Buffer.alloc(MAX_GRANT_FILE_BYTES + 1);
      let total = 0;
      for (;;) {
        const n = fs.readSync(fd, buf, total, buf.length - total, null);
        if (n === 0) break;
        total += n;
        if (total > MAX_GRANT_FILE_BYTES) break;
      }
      bytes = buf.subarray(0, total);
    } finally {
      fs.closeSync(fd);
    }
  } catch (error) {
    throw unreadable(ioWords(error));
  }
  if (bytes.length > MAX_GRANT_FILE_BYTES) throw unreadable('the file is too large to be a grant or a grant chain');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw unreadable('it is not UTF-8 text');
  }
  if (text.startsWith('\ufeff')) text = text.slice(1);
  let value: unknown;
  try {
    const parsed = parseStrictJson(text);
    if (parsed.problems.length > 0) throw new Error('duplicate');
    value = parsed.document;
  } catch {
    throw unreadable('it is not JSON');
  }
  const empty = Array.isArray(value)
    ? value.length === 0
    : value === null || typeof value !== 'object' || Object.keys(value).length === 0;
  if (empty) throw unreadable('it is not a grant (a JSON object) or a grant chain (a JSON list)');
  return new JsonText(text.trim());
}

// ---------------------------------------------------------------------------
// The change
// ---------------------------------------------------------------------------

function change(
  fs: Fs,
  place: Place,
  request: Record<string, unknown>,
  undo: boolean,
  now: string,
): Record<string, unknown> {
  // Read once before the locks, for the keys it pins. What is changed is
  // read again under them.
  const pinned = place.policy === undefined ? undefined : policyDocument(fs, place.policy)[1];
  const ready = entryFor(fs, request, undo, now, pinned);
  if (ready.ended !== null && ready.ended !== undefined) {
    return {
      stopped: ready.name,
      entry: ready.entry,
      path: null,
      changed: false,
      first: false,
      byHand: null,
      undo: null,
      message: ready.ended,
    };
  }
  const fresh = request.new === true;
  const asked: Record<string, unknown> = {
    entry: ready.entry,
    name: ready.name,
    undo,
    now,
    new: fresh,
    undoCall: request.undoCall ?? null,
    redoCall: request.redoCall ?? null,
  };
  const locks: Array<() => void> = [];
  try {
    let path: string;
    let policyText: string | undefined;
    let beside: string | undefined;
    if (place.policy !== undefined) {
      const policy = place.policy;
      locks.push(oneAtATime(fs, folderOf(policy)));
      const [named, text] = policyDocument(fs, policy);
      policyText = text;
      path = joinPath(folderOf(policy), named ?? DEFAULT_NAME);
      const nextTo = joinPath(folderOf(policy), DEFAULT_NAME);
      if (named !== undefined && isFile(fs, nextTo) && realPath(nextTo) !== realPath(path)) {
        // A list the policy named before, which no longer counts.
        beside = nextTo;
      }
      refuseMountedAlone(fs, named === undefined || !isAbsolute(named), policy, path);
      const listFolder = parentOf(realPath(path));
      if (listFolder !== folderOf(policy)) {
        if (!isThere(fs, listFolder)) {
          if (!fresh) throw new Refusal(gone(path));
          try {
            fs.mkdirSync(listFolder, { recursive: true });
          } catch (error) {
            throw new Refusal(cannotChange(listFolder, error));
          }
        }
        locks.push(oneAtATime(fs, listFolder));
      }
      asked.named = named !== undefined;
      if (named === undefined) asked.policy = text;
      asked.policyFile = policy;
    } else if (place.named !== undefined) {
      path = pathAsWritten(place.named);
      locks.push(oneAtATime(fs, folderOf(path)));
      asked.named = true;
    } else {
      throw new Refusal(IN_MEMORY);
    }
    refuseOpenFolder(fs, parentOf(realPath(path)));
    const [there, list] = listState(fs, path);
    asked.path = path;
    asked.there = there;
    asked.list = list;
    const plan = rule('revokedChange', asked);
    if (typeof plan.list === 'string') replaceText(fs, path, plan.list, place.policy);
    let byHand = typeof plan.byHand === 'string' ? plan.byHand : null;
    if (typeof plan.policy === 'string' && place.policy !== undefined && policyText !== undefined) {
      byHand = namePolicyList(fs, place.policy, policyText, plan.policy, asked) ?? byHand;
    }
    let message = withByHand(String(plan.message ?? ''), byHand);
    if (undo && beside !== undefined && takeOffToo(fs, beside, ready.entry, place.policy, now)) {
      message +=
        plan.changed === true
          ? `\n   Taken off ${beside} too, which this server does not read any more.`
          : `\n   Taken off ${beside}, which this server does not read.`;
    }
    return {
      stopped: ready.name,
      entry: ready.entry,
      path,
      changed: plan.changed,
      first: plan.first,
      byHand,
      undo: plan.undo,
      message,
    };
  } finally {
    for (const release of locks.reverse()) release();
  }
}

/**
 * Write the policy's new text, which names its list, in place of `read`. The
 * policy is read again just before the new text takes its place: when it
 * changed since (an edit of its own), the new text is worked out again from
 * what is there now, so that edit is never lost. Returns why it could not be
 * done, or null.
 */
function namePolicyList(
  fs: Fs,
  policy: string,
  read: string,
  wanted: string,
  asked: Record<string, unknown>,
): string | null {
  let before = read;
  let after = wanted;
  for (let tries = 1; ; tries++) {
    const now = before;
    const same = (): boolean => policyBytes(policy) === now;
    try {
      if (replaceText(fs, policy, after, undefined, same)) return null;
    } catch (error) {
      if (!(error instanceof Refusal)) throw error;
      return error.message;
    }
    if (tries >= TRIES) return `cannot change ${policy}: it was changed by another program while this one ran`;
    let named: string | undefined;
    try {
      [named, before] = policyDocument(fs, policy);
    } catch (error) {
      if (!(error instanceof Refusal)) throw error;
      return error.message;
    }
    if (named !== undefined) return null; // it names a list now
    const plan = rule('revokedChange', { ...asked, policy: before });
    if (typeof plan.policy !== 'string') return typeof plan.byHand === 'string' ? plan.byHand : null;
    after = plan.policy;
  }
}

/** The policy's text as it is now, or undefined when it cannot be read. */
function policyBytes(policy: string): string | undefined {
  try {
    const bytes = readOwnFile(policy, 'policy file');
    return bytes === undefined ? undefined : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

/**
 * Take `entry` off the list next to the policy, which the policy no longer
 * names. Whether it was there and is gone now. A list there that cannot be
 * read or written is left as it is: the one that counts is done.
 */
function takeOffToo(fs: Fs, beside: string, entry: unknown, like: string | undefined, now: string): boolean {
  try {
    const [there, list] = listState(fs, beside);
    if (there !== 'file') return false;
    const plan = rule('revokedChange', { entry, name: '', undo: true, now, path: beside, there, list, named: true });
    if (plan.changed !== true || typeof plan.list !== 'string') return false;
    replaceText(fs, beside, plan.list, like);
    return true;
  } catch (error) {
    if (error instanceof Refusal) return false;
    throw error;
  }
}

/**
 * Refuse a list in a folder other users may change: they could put a list of
 * their own in its place. The rule is the one for the policy file itself.
 */
function refuseOpenFolder(fs: Fs, folder: string): void {
  if (process.platform === 'win32') return;
  let info: import('node:fs').Stats;
  try {
    info = fs.statSync(folder);
  } catch {
    return; // what follows says so
  }
  if (othersCanWrite(info)) {
    throw new Refusal(
      `${folder}: other users can change files in this folder, so the revoked list in it cannot be trusted. ` +
        `To fix it, run: chmod go-w ${shellWord(folder)}`,
    );
  }
}

/** The file that keeps changes to one folder apart, in every language. */
const LOCK_NAME = '.vouch-revoked.lock';

/** How long a change waits for another one on the same folder, in milliseconds. */
const LOCK_WAIT_MS = 10_000;

/** A lock file older than this was left by a change that never ended: a change takes milliseconds. */
const LOCK_STALE_MS = 60_000;

/** A lock file younger than this is never taken away: its program's number may belong to a new one. */
const LOCK_MIN_AGE_MS = 2_000;

/**
 * What this program writes in a lock file: `pid@host/namespace`, the
 * namespace being the inode of `/proc/self/ns/pid` (empty where there is
 * none). A program id means something only in its own namespace. As
 * `lock_text` in vouch/policy/_edit.py.
 */
function lockText(fs: Fs): string {
  return `${process.pid}@${lockPlace(fs)}\n`;
}

/** `host/namespace` of this program, as {@link lockText} writes it. */
function lockPlace(fs: Fs): string {
  const os = nodeBuiltin('node:os') as typeof import('node:os');
  let space = '';
  try {
    space = String(fs.statSync('/proc/self/ns/pid', { bigint: true }).ino);
  } catch {
    // none here
  }
  return `${os.hostname()}/${space}`;
}

/** Whether this user may write in `folder`. Only POSIX asks; Windows says yes. */
function writable(fs: Fs, folder: string): boolean {
  if (process.platform === 'win32') return true;
  try {
    fs.accessSync(folder, 2); // W_OK
    return true;
  } catch {
    return false;
  }
}

/**
 * Hold `folder` while the change is made: the lock file `.vouch-revoked.lock`
 * in it, made only when it is not there, holding {@link lockText}. The Rust
 * core and Python take the same file (and `flock` too, which Node does not
 * have). Waits at most `waitMs` (10 seconds when not given). It goes on with no lock only when the
 * folder is not there, or this user may not write it, so can change nothing
 * in it: the change says so itself. Access denied otherwise, or a busy file
 * system, is waited out like a lock that is held: on Windows a lock file
 * being let go refuses access for a moment. Anything else refuses.
 *
 * @returns what lets the folder go: the lock file is taken away when it is
 *   still ours.
 */
export function oneAtATime(fs: Fs, folder: string, waitMs: number = LOCK_WAIT_MS): () => void {
  const lock = joinPath(folder, LOCK_NAME);
  const ours = lockText(fs);
  const until = Date.now() + waitMs;
  for (;;) {
    let fd: number | undefined;
    let held = false;
    try {
      fd = fs.openSync(lock, 'wx', 0o600);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      const denied = code === 'EACCES' || code === 'EPERM';
      if (code === 'ENOENT' || code === 'ENOTDIR') return () => undefined; // no such folder
      if (denied && !writable(fs, folder)) return () => undefined; // can change nothing there
      if (!denied && code !== 'EBUSY' && code !== 'EEXIST') {
        throw new Refusal(cannotChange(folder, error));
      }
      held = code === 'EEXIST';
    }
    if (fd !== undefined) {
      try {
        fs.writeSync(fd, ours);
      } catch (error) {
        fs.closeSync(fd);
        letGo(fs, lock, ours);
        throw new Refusal(cannotChange(folder, error));
      }
      fs.closeSync(fd);
      return () => letGo(fs, lock, ours);
    }
    if (held && clearIfLeftBehind(fs, lock)) continue;
    if (Date.now() >= until) {
      throw new Refusal(
        `another program keeps the folder ${folder} locked. Nothing was changed. Try again when it is done`,
      );
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
}

/** Take the lock file away, when it still holds our own text. */
function letGo(fs: Fs, lock: string, ours: string): void {
  try {
    // Only our own: one taken over as left behind is another's now.
    if (String(fs.readFileSync(lock, 'utf8')) === ours) fs.unlinkSync(lock);
  } catch {
    // gone already
  }
}

/**
 * Take away a lock file whose change ended without letting go: its program,
 * on this computer and in this program namespace, is gone, or it is older
 * than a minute. Never one younger than two seconds. It is renamed first;
 * when what was renamed is not what was judged, it is put back and this
 * waits. Whether the lock may be tried again at once.
 */
function clearIfLeftBehind(fs: Fs, lock: string): boolean {
  let text: string;
  let age: number;
  try {
    age = Date.now() - fs.lstatSync(lock).mtimeMs;
    text = String(fs.readFileSync(lock, 'utf8'));
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT'; // gone already, or being let go
  }
  if (age < LOCK_MIN_AGE_MS) return false;
  if (age <= LOCK_STALE_MS && !ownerGone(fs, text)) return false;
  const crypto = nodeBuiltin('node:crypto') as typeof import('node:crypto');
  const aside = `${lock}.${crypto.randomBytes(8).toString('hex')}.stale`;
  try {
    fs.renameSync(lock, aside);
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT'; // another change moved it first
  }
  let moved: string | null = null;
  try {
    moved = String(fs.readFileSync(aside, 'utf8'));
  } catch {
    // read as ours
  }
  const another = moved !== null && moved !== text;
  if (another) {
    // Another change's lock: put it back, and wait for it.
    try {
      fs.linkSync(aside, lock); // not when a new one is there
    } catch {
      // a new one is there
    }
  }
  try {
    fs.unlinkSync(aside);
  } catch {
    // gone already
  }
  return !another;
}

/**
 * Whether the lock file's text ({@link lockText}) names a program on this
 * computer, in this program namespace, that has ended. Only the lock's age
 * counts for any other.
 */
function ownerGone(fs: Fs, text: string): boolean {
  const found = /^(\d+)@(.*)$/.exec(text.replace(/\n$/, ''));
  if (found === null || found[2] !== lockPlace(fs) || process.platform === 'win32') return false;
  const pid = Number(found[1]);
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ESRCH';
  }
}

/** `message` with the note that the policy does not name its list. */
function withByHand(message: string, byHand: string | null): string {
  if (byHand === null) return message;
  return (
    `${message}\nNote: ${byHand}\n   Until the policy names the list, a server that starts when the list is ` +
    'missing lets everyone on it in again'
  );
}

/** What the terminal says when a list that the policy names is not there. */
function gone(path: string): string {
  return (
    `${path}: the revoked list is not there, so every call is refused. Put the file back. In a container, mount ` +
    'the folder it is in, at the same path. If there never was one, start it: vouch revoke --new-list'
  );
}

/** `['file', text]`, `['none', null]`, or `['link', null]` for a link that leads nowhere. */
function listState(fs: Fs, path: string): ['file' | 'none' | 'link', string | null] {
  const bytes = ownFile(path, 'revoked list');
  if (bytes !== undefined) {
    try {
      return ['file', new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)];
    } catch {
      throw new Refusal(`${path}: the revoked list is not UTF-8 text`);
    }
  }
  return isThere(fs, path) ? ['link', null] : ['none', null];
}

/** `{"path", "entries"}`: what the list holds. */
function listed(fs: Fs, place: Place): Record<string, unknown> {
  let path: string;
  let named: boolean;
  if (place.policy !== undefined) {
    const [name] = policyDocument(fs, place.policy);
    path = joinPath(folderOf(place.policy), name ?? DEFAULT_NAME);
    named = name !== undefined;
  } else if (place.named !== undefined) {
    path = pathAsWritten(place.named);
    named = true;
  } else {
    throw new Refusal(IN_MEMORY);
  }
  const [there, text] = listState(fs, path);
  let entries: unknown[] = [];
  if (there === 'file') {
    const answer = JSON.parse(core().grantChainRules(JSON.stringify({ fn: 'readRevokedList', text }))) as {
      ok?: unknown[];
      error?: string;
    };
    if (typeof answer.error === 'string') throw new Refusal(`${path}: the revoked list cannot be used: ${answer.error}`);
    entries = answer.ok ?? [];
  } else if (there === 'link') {
    throw new Refusal(`${path} is a link that leads nowhere. Put back the file it leads to: it says who is stopped`);
  } else if (named) {
    throw new Refusal(gone(path));
  }
  return { path, entries };
}

/**
 * The list the policy names, and the policy's text. It must load as a
 * policy, and be JSON: a YAML policy is changed with `vouch revoke`.
 */
function policyDocument(fs: Fs, policy: string): [string | undefined, string] {
  const ending = (nodeBuiltin('node:path') as typeof import('node:path')).extname(policy).toLowerCase();
  if (ending === '.yaml' || ending === '.yml') {
    throw new Refusal(
      `${policy} is YAML, which only the terminal command changes: vouch revoke --policy ${shellWord(policy)}`,
    );
  }
  const bytes = ownFile(policy, 'policy file');
  if (bytes === undefined) {
    throw new Refusal(
      `${policy}: there is no such file. To make it: vouch policy init ${shellWord(policy)} --root yourcompany.com`,
    );
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Refusal(`${policy}: the policy file is not UTF-8 text`);
  }
  try {
    const { document, problems } = parsePolicyText(bytes, policy);
    const loaded = policyFromObject(document, { source: policy, problems, env: process.env });
    return [loaded.checks.revokedList, text];
  } catch (error) {
    if (!(error instanceof PolicyError)) throw error;
    throw new Refusal(error.message.split('\n').join('; ') || 'the policy did not load');
  }
}

/** readOwnFile, with its refusal as a Refusal. */
function ownFile(file: string, kind: string): Buffer | undefined {
  try {
    return readOwnFile(file, kind);
  } catch (error) {
    if (error instanceof PolicyError) throw new Refusal(error.message);
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

function isAbsolute(name: string): boolean {
  return (nodeBuiltin('node:path') as typeof import('node:path')).isAbsolute(name);
}

/** `name` in `folder`, as Rust's `Path::join` joins them. */
function joinPath(folder: string, name: string): string {
  if (isAbsolute(name)) return name;
  return folder.endsWith('/') ? folder + name : `${folder}/${name}`;
}

function parentOf(file: string): string {
  return (nodeBuiltin('node:path') as typeof import('node:path')).dirname(file);
}

/** The folder of the file a link leads to. */
function folderOf(file: string): string {
  return parentOf(realPath(file));
}

function isFile(fs: Fs, file: string): boolean {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

/** Whether anything is at `path`, a link that leads nowhere included. */
function isThere(fs: Fs, path: string): boolean {
  try {
    fs.lstatSync(path);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return false;
    throw new Refusal(`cannot look at ${path}: ${ioWords(error)}`);
  }
}

/**
 * Write `text` in place of `file` in one step. A link is followed to the
 * file it names, and the owner and permissions stay. A new file gets those
 * of `like`. `same`, when given, is asked just before the new file takes the
 * old one's place: false means the file changed since it was read, and
 * nothing is written (the answer is then false).
 */
function replaceText(fs: Fs, file: string, text: string, like: string | undefined, same?: () => boolean): boolean {
  const path = nodeBuiltin('node:path') as typeof import('node:path');
  const crypto = nodeBuiltin('node:crypto') as typeof import('node:crypto');
  const real = realPath(file);
  const folder = path.dirname(real);
  const name = path.basename(real);
  let old: import('node:fs').Stats | undefined;
  try {
    old = fs.statSync(real);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw new Refusal(cannotChange(file, error));
    try {
      fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    } catch (made) {
      throw new Refusal(cannotChange(folder, made));
    }
    if (like !== undefined) {
      try {
        old = fs.statSync(like);
      } catch {
        old = undefined;
      }
    }
  }
  // What a killed change left: its exact name, and old. A young one may be a
  // change at work in another language.
  if (process.platform !== 'win32') {
    let names: string[] = [];
    try {
      names = fs.readdirSync(folder);
    } catch {
      // nothing to clear
    }
    for (const left of names) {
      if (!isLeftOver(left, name)) continue;
      try {
        if (Date.now() - fs.lstatSync(path.join(folder, left)).mtimeMs > LOCK_STALE_MS) {
          fs.unlinkSync(path.join(folder, left));
        }
      } catch {
        // gone already
      }
    }
  }
  const temporary = path.join(folder, `${name}.${crypto.randomBytes(8).toString('hex')}.tmp`);
  let fd: number;
  try {
    fd = fs.openSync(temporary, 'wx', 0o600);
  } catch (error) {
    // Its name means nothing to anybody. The folder is what does not let us in.
    throw new Refusal(cannotChange(folder, error));
  }
  let open = true;
  try {
    if (old !== undefined) keepOwner(fs, fd, file, old);
    const bytes = Buffer.from(text, 'utf8');
    let written = 0;
    while (written < bytes.length) written += fs.writeSync(fd, bytes, written, bytes.length - written);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    open = false;
    if (same !== undefined && !same()) {
      fs.unlinkSync(temporary);
      return false;
    }
    fs.renameSync(temporary, real);
    return true;
  } catch (error) {
    if (open) {
      try {
        fs.closeSync(fd);
      } catch {
        // closed already
      }
    }
    try {
      fs.unlinkSync(temporary);
    } catch {
      // gone already
    }
    if (error instanceof Refusal) throw error;
    throw new Refusal(cannotChange(file, error));
  }
}

/** `<name>.<16 lowercase hex>.tmp`: the name a change gives its new file. */
function isLeftOver(entry: string, name: string): boolean {
  if (!entry.startsWith(`${name}.`) || !entry.endsWith('.tmp')) return false;
  return /^[0-9a-f]{16}$/.test(entry.slice(name.length + 1, -'.tmp'.length));
}

function keepOwner(fs: Fs, fd: number, file: string, old: import('node:fs').Stats): void {
  if (process.platform === 'win32') return;
  const made = fs.fstatSync(fd);
  if (made.uid !== old.uid || made.gid !== old.gid) {
    try {
      fs.fchownSync(fd, old.uid, old.gid);
    } catch {
      throw new Refusal(
        `${file} belongs to another user or group, which this user cannot keep. Run the command as the file's owner`,
      );
    }
  }
  try {
    fs.fchmodSync(fd, old.mode & 0o7777);
  } catch (error) {
    throw new Refusal(cannotChange(file, error));
  }
}

/**
 * The policy or its list when a container has only that file and not its
 * folder: a change would be lost with the container.
 */
function refuseMountedAlone(fs: Fs, beside: boolean, policy: string, list: string): void {
  let text: string;
  try {
    text = fs.readFileSync('/proc/self/mountinfo', 'utf8');
  } catch {
    return; // not Linux
  }
  const mounted = new Set(
    text
      .split('\n')
      .map((line) =>
        (line.split(' ')[4] ?? '').replace(/\\([0-7]{3})/g, (_, code: string) => String.fromCharCode(parseInt(code, 8))),
      ),
  );
  for (const file of beside ? [policy, list] : [list]) {
    const real = realPath(file);
    if (mounted.has(real)) {
      throw new Refusal(
        `${real} is mounted here by itself, so a change would be lost with this container. Run vouch revoke ` +
          'where that file comes from, and mount its whole folder into the container',
      );
    }
  }
}

/** What the terminal says when a file cannot be changed. */
function cannotChange(where: string, error: unknown): string {
  return `cannot change ${where}: ${ioWords(error)}`;
}

/** The system's words for an error, as Python's `strerror` has them: "Permission denied". */
const WORDS: Record<string, string> = {
  EACCES: 'Permission denied',
  EPERM: 'Operation not permitted',
  ENOENT: 'No such file or directory',
  EEXIST: 'File exists',
  ENOTDIR: 'Not a directory',
  EISDIR: 'Is a directory',
  EROFS: 'Read-only file system',
  ENOSPC: 'No space left on device',
  EDQUOT: 'Disk quota exceeded',
  ELOOP: 'Too many levels of symbolic links',
  ENAMETOOLONG: 'File name too long',
  EBUSY: 'Device or resource busy',
  EXDEV: 'Invalid cross-device link',
  EMFILE: 'Too many open files',
  EIO: 'Input/output error',
};

function ioWords(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  if (code !== undefined && WORDS[code] !== undefined) return WORDS[code];
  return error instanceof Error ? error.message : String(error);
}

/** A name as a shell reads it. */
function shellWord(name: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]*$/.test(name) ? name : `'${name.replace(/'/g, `'"'"'`)}'`;
}

