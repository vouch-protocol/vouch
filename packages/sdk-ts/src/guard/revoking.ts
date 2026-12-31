/**
 * Stopping an agent, or one grant, at this server from code, and letting it
 * in again (new in SDK 6.0.0). The terminal does the same: `vouch revoke`.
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
import { powershell } from '../limits/windows-acl';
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
  return inTurns(LOCK_WAIT_MS, (turn) => changeOnce(fs, turn, place, request, undo, now));
}

function changeOnce(
  fs: Fs,
  turn: Turn,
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
  const locks: HeldFolder[] = [];
  try {
    let path: string;
    let policyText: string | undefined;
    let beside: string | undefined;
    if (place.policy !== undefined) {
      const policy = place.policy;
      const policyLock = oneAtATime(fs, policy, NEW_FILE, turn.until);
      locks.push(policyLock);
      const [named, text] = policyDocument(fs, policy);
      policyText = text;
      path = joinPath(folderOf(policy), named ?? DEFAULT_NAME);
      const nextTo = joinPath(folderOf(policy), DEFAULT_NAME);
      if (named !== undefined && isFile(fs, nextTo) && realPath(nextTo) !== realPath(path)) {
        // A list the policy named before, which no longer counts.
        policyLock.clearNewFiles(nextTo, NEW_FILE);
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
        locks.push(oneAtATime(fs, path, NEW_FILE, turn.until));
      } else {
        policyLock.clearNewFiles(path, NEW_FILE);
      }
      asked.named = named !== undefined;
      if (named === undefined) asked.policy = text;
      asked.policyFile = policy;
    } else if (place.named !== undefined) {
      path = pathAsWritten(place.named);
      locks.push(oneAtATime(fs, path, NEW_FILE, turn.until));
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
    if (typeof plan.list === 'string') replaceText(fs, turn, path, plan.list, place.policy, locks);
    let byHand = typeof plan.byHand === 'string' ? plan.byHand : null;
    if (typeof plan.policy === 'string' && place.policy !== undefined && policyText !== undefined) {
      byHand = namePolicyList(fs, turn, place.policy, policyText, plan.policy, asked, locks) ?? byHand;
    }
    let message = withByHand(String(plan.message ?? ''), byHand);
    if (undo && beside !== undefined && takeOffToo(fs, turn, beside, ready.entry, place.policy, now, locks)) {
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
    for (const held of locks.reverse()) held.release();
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
  turn: Turn,
  policy: string,
  read: string,
  wanted: string,
  asked: Record<string, unknown>,
  locks: HeldFolder[],
): string | null {
  let before = read;
  let after = wanted;
  for (let tries = 1; ; tries++) {
    const now = before;
    const same = (): boolean => policyBytes(policy) === now;
    try {
      if (replaceText(fs, turn, policy, after, undefined, locks, same)) return null;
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
function takeOffToo(
  fs: Fs,
  turn: Turn,
  beside: string,
  entry: unknown,
  like: string | undefined,
  now: string,
  locks: HeldFolder[],
): boolean {
  try {
    const [there, list] = listState(fs, beside);
    if (there !== 'file') return false;
    const plan = rule('revokedChange', { entry, name: '', undo: true, now, path: beside, there, list, named: true });
    if (plan.changed !== true || typeof plan.list !== 'string') return false;
    replaceText(fs, turn, beside, plan.list, like, locks);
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

/**
 * A lock file older than this that names no program was left by a change that
 * never ended: a change takes milliseconds.
 */
const LOCK_STALE_MS = 60_000;

/** A lock file younger than this is never taken away, even when its program has ended. */
const LOCK_MIN_AGE_MS = 2_000;

/**
 * How old a lock file must be before it is taken away when nobody here can
 * ask about its program, and that program had no `flock` to show that it
 * still runs, in milliseconds.
 */
const LOCK_PASSES_MS = 600_000;

/**
 * What this program writes in a lock file, new for every lock:
 * `pid@host/boot/namespace/started/node/tag` and a line end, as the core
 * writes it. What each part means, and how Node, Rust and Python treat each
 * other's locks, is in core/vouch-core/src/lock_owner.rs. In short: Node has
 * no `flock`, and its lock says so (`node`). So when a Node program in
 * another container ends in the middle of a change, its lock goes after ten
 * minutes. So does one whose program still runs, because a worker thread of it
 * may have been ended (`worker.terminate()`). A lock Rust or Python made in
 * another container says `flock`, and the system's `flock` command settles
 * whether its program still runs. Where there is no such command, that lock
 * goes after ten minutes too. A program that only stood still for that long
 * loses its turn and nothing else: {@link inTurns}.
 */
export function lockText(fs: Fs): string {
  const crypto = nodeBuiltin('node:crypto') as typeof import('node:crypto');
  myStart ??= started(fs, process.pid);
  const place = `${hostName()}/${bootId(fs)}/${namespace(fs)}`;
  return `${process.pid}@${place}/${myStart}/node/${crypto.randomBytes(8).toString('hex')}\n`;
}

/** The id this computer got when it started, or ''. Some containers get one of their own. */
function bootId(fs: Fs): string {
  if (myBoot === undefined) {
    myBoot = '';
    try {
      if (process.platform === 'darwin') {
        const childProcess = nodeBuiltin('node:child_process') as typeof import('node:child_process');
        const ran = childProcess.spawnSync('/usr/sbin/sysctl', ['-n', 'kern.bootsessionuuid'], {
          encoding: 'utf8',
          timeout: 10_000,
        });
        myBoot = String(ran.stdout ?? '').trim();
      } else {
        myBoot = String(fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
      }
    } catch {
      // none here
    }
  }
  return myBoot;
}

let myBoot: string | undefined;

/**
 * Whether the folder `lock` is in is on a disk of this computer, so that no
 * other computer changes files in it. Linux gives a file system that is not on
 * a disk, as every network folder, the device number 0:n. Not known elsewhere.
 */
function ownDisk(fs: Fs, lock: string): boolean {
  if (process.platform !== 'linux' && process.platform !== 'android') return false;
  try {
    return ((fs.statSync(parentOf(lock), { bigint: true }).dev >> 8n) & 0xfffn) !== 0n;
  } catch {
    return false;
  }
}

/**
 * Whether no program holds the system's lock (`flock`) on `folder`, asked with
 * the system's own command. Undefined when there is none.
 */
function flockIsFree(fs: Fs, folder: string): boolean | undefined {
  const command = ['/usr/bin/flock', '/bin/flock'].find((file) => fs.existsSync(file));
  if (command === undefined) return undefined;
  const childProcess = nodeBuiltin('node:child_process') as typeof import('node:child_process');
  let fd: number;
  try {
    fd = fs.openSync(folder, 'r');
  } catch {
    return undefined;
  }
  try {
    // It takes the lock on the open folder it is given, as number 3, and does not wait.
    const ran = childProcess.spawnSync(command, ['-n', '3'], {
      stdio: ['ignore', 'ignore', 'ignore', fd],
      timeout: 10_000,
    });
    return ran.status === 0 ? true : ran.status === 1 ? false : undefined;
  } finally {
    fs.closeSync(fd); // and lets go of it
  }
}

/** When this program started. It never changes, and on Windows it takes a moment to ask. */
let myStart: string | undefined;

function hostName(): string {
  return (nodeBuiltin('node:os') as typeof import('node:os')).hostname();
}

/** The inode of this program's namespace of program ids, or ''. */
function namespace(fs: Fs): string {
  try {
    return String(fs.statSync('/proc/self/ns/pid', { bigint: true }).ino);
  } catch {
    return ''; // none here
  }
}

/** The start time of a program that has ended and still has its number. */
const ENDED = 'ended';

/**
 * When the program with this number started, or {@link ENDED}: on Linux the
 * clock ticks after the computer started, on Windows 100 ns steps since 1601.
 * '' when it cannot be told, as on macOS.
 */
function started(fs: Fs, pid: number): string {
  if (process.platform === 'win32') {
    const childProcess = nodeBuiltin('node:child_process') as typeof import('node:child_process');
    const ran = childProcess.spawnSync(
      powershell(),
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', `(Get-Process -Id ${pid}).StartTime.ToFileTimeUtc()`],
      { encoding: 'utf8', windowsHide: true, timeout: 60_000 },
    );
    const said = String(ran.stdout ?? '').trim();
    return /^[0-9]+$/.test(said) ? said : '';
  }
  try {
    // A /proc of another namespace counts other programs.
    if (fs.readlinkSync('/proc/self') !== String(process.pid)) return '';
    const text = String(fs.readFileSync(`/proc/${pid}/stat`, 'latin1'));
    // The program's name, in brackets, may hold spaces and brackets itself.
    const fields = text.slice(text.lastIndexOf(') ') + 2).split(' ');
    // Its first thread may end while others go on.
    if (/^[ZXx]$/.test(fields[0]) && Number(fields[17]) <= 1) return ENDED;
    return fields[19] ?? '';
  } catch {
    return '';
  }
}

/**
 * What is known of the program that the text of the lock file `lock` names: it
 * ran on this computer and has ended ('gone'), it runs here now ('running'),
 * or it cannot be told: another computer, another container, a system that does
 * not say when a program started, or a Node program whose worker thread may have
 * ended. Then its lock goes once it is
 * {@link LOCK_PASSES_MS} old ('passes'), or never ('unknown'). 'unnamed': the
 * text names none.
 */
function ownerOf(fs: Fs, lock: string, text: string): 'gone' | 'running' | 'passes' | 'unknown' | 'unnamed' {
  const found = /^([0-9]+)@([^\n]*)\n$/.exec(text);
  const pid = Number(found?.[1]);
  if (found === null || pid <= 0 || pid > 0xffff_ffff) return 'unnamed';
  const parts = found[2].split('/');
  // Version 5.0.0 wrote the host and the namespace.
  if (parts.length <= 2) return 'passes';
  if (parts.length !== 6) return 'unknown';
  const [host, boot, space, at, kind] = parts;
  const here = boot === bootId(fs);
  const sameName = host.toLowerCase() === hostName().toLowerCase();
  // This computer before it was started again, or another one with its name.
  const before = sameName && !here && boot !== '' && bootId(fs) !== '';
  const disk = ownDisk(fs, lock);
  if (before && disk && kind !== 'flock') return 'gone';
  /** What nothing here says about the program itself. */
  const otherwise = (): 'gone' | 'running' | 'passes' | 'unknown' => {
    if (kind === 'node') return 'passes';
    // One kernel keeps every `flock` on a disk of this computer.
    if (kind === 'flock' && ((here && boot !== '') || disk)) {
      const free = flockIsFree(fs, parentOf(lock));
      return free === undefined ? 'passes' : free ? 'gone' : 'running';
    }
    return kind === 'flock' && before ? 'passes' : 'unknown';
  };
  // On Linux a program with no namespace to name may be in a container, and one
  // with no boot id may be on another computer: the first namespace has the
  // same number on every computer.
  const linux = process.platform === 'linux' || process.platform === 'android';
  const nowhere = linux && (space === '' || boot === '');
  if (nowhere || space !== namespace(fs) || !here || (boot === '' && !sameName)) return otherwise();
  try {
    process.kill(pid, 0); // asks only whether it is there
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ESRCH') return 'gone';
  }
  const now = started(fs, pid);
  if (now === ENDED) return 'gone';
  if (now === '' || at === '') return otherwise();
  if (now !== at) return 'gone';
  return kind === 'node' ? 'passes' : 'running'; // its worker thread may have been ended
}

/**
 * What to add to a refusal when nobody here can tell whether the program that
 * made `lock` still runs. '' when it does, or when there is none.
 */
export function leftHint(fs: Fs, lock: string): string {
  let owner: string;
  try {
    owner = ownerOf(fs, lock, String(fs.readFileSync(lock, 'utf8')));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return '';
    owner = 'passes'; // this user may not read it
  }
  if (owner === 'passes' || owner === 'unnamed') {
    const after = owner === 'passes' ? '10 minutes' : 'a minute';
    return `. If the program that made ${lock} has ended, that file goes away by itself ${after} after it was made`;
  }
  if (owner !== 'unknown') return '';
  return (
    `. If the program that made ${lock} has ended (it may have run on another computer or in another container), ` +
    'delete that file'
  );
}

/** The end of the name, after `<file>.`, of the new file a change makes. */
export const NEW_FILE = /^[0-9a-f]{16}\.tmp$/;

/** One try at a change, from taking the lock to the last file written. */
export class Turn {
  /** Another change took its lock, or its new file. */
  lost = false;
  /** Something was written, so it cannot start again. */
  wrote = false;

  /** `until`: how long it waits for another change, by the clock. */
  constructor(readonly until: number) {}

  /** Throws when one of `locks` is not this change's any more: `file` is then left as it is. */
  check(locks: readonly HeldFolder[], file: string): void {
    for (const held of locks) if (!held.stillOurs()) throw this.lose(held.lock, file);
  }

  /**
   * Steps 5 and 6 of a change ({@link inTurns}): put the new file in place of
   * `file` with `rename`, when `locks` are still its own. A new file that is
   * not there any more was taken away by the next change.
   */
  place(locks: readonly HeldFolder[], file: string, rename: () => void): void {
    this.check(locks, file);
    try {
      rename();
    } catch (error) {
      const held = locks.find(({ lock }) => lock !== '');
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT' || held === undefined) throw error;
      throw this.lose(held.lock, file);
    }
    this.wrote = true;
  }

  private lose(lock: string, file: string): Refusal {
    this.lost = true;
    return new Refusal(
      `another program took over the lock ${lock} before ${file} was changed, so it was not changed. Try again`,
    );
  }
}

/**
 * Do `change`, and do it again from the start when another program took over
 * before anything was written, for at most `waitMs`.
 *
 * A lock file can be taken away from a program that still runs, such as one
 * that was stopped for a long time. Looking at the lock before the rename is
 * not enough: the program can be stopped between the two. So every change goes
 * in this order, in every language and on every system:
 *
 * 1. Take the lock.
 * 2. Delete the new files that other changes made for each file it reads.
 * 3. Read.
 * 4. Write its own new file.
 * 5. See that the lock is still its own.
 * 6. Rename the new file over the old one.
 *
 * A new file that a slower program made before step 2 is gone, so its rename
 * fails. One it makes later is made after this change took the lock, so its
 * step 5 sees that. core/vouch-core/src/revoked_file.rs says more.
 */
export function inTurns<T>(waitMs: number, change: (turn: Turn) => T): T {
  const until = Date.now() + waitMs;
  for (;;) {
    const turn = new Turn(until);
    const again = (): boolean => turn.lost && !turn.wrote && Date.now() < until;
    try {
      const done = change(turn);
      if (!again()) return done;
    } catch (error) {
      if (!again()) throw error;
    }
  }
}

/** A folder held while a change is made. */
export interface HeldFolder {
  /** The lock file. */
  readonly lock: string;
  /** Whether the lock file is this change's still. */
  stillOurs(): boolean;
  /**
   * Delete the new files other changes made for `file`, which is in this
   * folder, before it is read. `ends`: how their names end after `<file>.`.
   */
  clearNewFiles(file: string, ends: RegExp): void;
  /** Let the folder go: the lock file is taken away when it is still ours. */
  release(): void;
}

/** There is no folder, or nothing in it can be changed, so there is no lock file. */
const NOT_HELD: HeldFolder = {
  lock: '',
  stillOurs: () => true,
  clearNewFiles: () => undefined,
  release: () => undefined,
};

/** Make the lock file `lock`, when none is there. Throws what the system says when it cannot. */
export function makeLock(fs: Fs, lock: string): HeldFolder {
  const ours = lockText(fs);
  const fd: number = fs.openSync(lock, 'wx', 0o644);
  try {
    try {
      // Whatever this user's usual mode is. It holds nothing secret, and a
      // program of another user has to see whose it is.
      if (process.platform !== 'win32') fs.fchmodSync(fd, 0o644);
    } catch {
      // this file system has no modes
    }
    const bytes = Buffer.from(ours, 'utf8');
    let written = 0;
    while (written < bytes.length) written += fs.writeSync(fd, bytes, written, bytes.length - written);
  } catch (error) {
    fs.closeSync(fd);
    // A full disk: take away what was written of it.
    letGo(fs, lock, (text) => ours.startsWith(text));
    throw error;
  }
  fs.closeSync(fd);
  return {
    lock,
    stillOurs: () => {
      try {
        return String(fs.readFileSync(lock, 'utf8')) === ours;
      } catch {
        return false; // gone, or cannot be read
      }
    },
    clearNewFiles: (file, ends) => clearNewFiles(fs, file, ends),
    release: () => letGo(fs, lock, (text) => text === ours),
  };
}

/** How long letting go of a lock, or deleting another change's new file, is tried again on Windows. */
const RELEASE_WAIT_MS = 2_000;

/**
 * Step 2 of a change ({@link inTurns}). Only files with exactly such a name go,
 * never a link or a folder. One that cannot be deleted refuses the change,
 * since its program could still put it in place.
 */
function clearNewFiles(fs: Fs, file: string, ends: RegExp): void {
  const path = nodeBuiltin('node:path') as typeof import('node:path');
  const real = realPath(file);
  const folder = path.dirname(real);
  const start = `${path.basename(real)}.`;
  let names: string[];
  try {
    names = fs.readdirSync(folder);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw new Refusal(cannotChange(folder, error));
  }
  for (const name of names) {
    if (!name.startsWith(start) || !ends.test(name.slice(start.length))) continue;
    const left = path.join(folder, name);
    const until = Date.now() + RELEASE_WAIT_MS;
    for (;;) {
      try {
        if (fs.lstatSync(left).isFile()) fs.unlinkSync(left);
        break;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') break;
        if (process.platform !== 'win32' || Date.now() >= until) {
          throw new Refusal(
            `cannot change ${file}: another change left ${left}, and it cannot be deleted: ${ioWords(error)}`,
          );
        }
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
  }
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
 * Hold the folder of `file` while the change is made: the lock file
 * `.vouch-revoked.lock` in it, made only when it is not there, holding
 * {@link lockText}. The Rust core and Python take the same file (and `flock`
 * too, which Node does not have). Then nothing another change made for `file`
 * is left; `ends` says how such a name ends. Waits until `until`. It goes on
 * with no lock only when the
 * folder is not there, or this user may not write it, so can change nothing
 * in it: the change says so itself. Access denied otherwise, or a busy file
 * system, is waited out like a lock that is held: on Windows a lock file
 * being let go refuses access for a moment. Anything else refuses.
 */
export function oneAtATime(fs: Fs, file: string, ends: RegExp, until: number): HeldFolder {
  const held = lockFolder(fs, folderOf(file), until);
  try {
    held.clearNewFiles(file, ends);
  } catch (error) {
    held.release();
    throw error;
  }
  return held;
}

function lockFolder(fs: Fs, folder: string, until: number): HeldFolder {
  const lock = joinPath(folder, LOCK_NAME);
  for (;;) {
    try {
      return makeLock(fs, lock);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      const denied = code === 'EACCES' || code === 'EPERM';
      if (code === 'ENOENT' || code === 'ENOTDIR') return NOT_HELD; // no such folder
      if (denied && !writable(fs, folder)) return NOT_HELD; // can change nothing there
      if (!denied && code !== 'EBUSY' && code !== 'EEXIST') {
        throw new Refusal(cannotChange(folder, error));
      }
      if (code === 'EEXIST' && clearIfLeftBehind(fs, lock)) continue;
    }
    if (Date.now() >= until) {
      throw new Refusal(
        `another program keeps the folder ${folder} locked. Nothing was changed. Try again when it is done` +
          leftHint(fs, lock),
      );
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
}

/**
 * Take the lock file away, when what it holds is `ours`: any other is another
 * change's. On Windows a program that looks at it can keep it for a moment,
 * so it is tried again for up to two seconds.
 */
function letGo(fs: Fs, lock: string, ours: (text: string) => boolean): void {
  const until = Date.now() + RELEASE_WAIT_MS;
  for (;;) {
    try {
      if (ours(String(fs.readFileSync(lock, 'utf8')))) fs.unlinkSync(lock);
      return;
    } catch (error) {
      const gone = (error as NodeJS.ErrnoException).code === 'ENOENT';
      if (gone || process.platform !== 'win32' || Date.now() >= until) return;
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
}

/** What is in a lock file: its text, 'gone', or 'unreadable' for one this user may not read. */
function readLock(fs: Fs, lock: string): { text: string } | 'gone' | 'unreadable' {
  try {
    return { text: String(fs.readFileSync(lock, 'utf8')) };
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT' ? 'gone' : 'unreadable';
  }
}

/**
 * Take away a lock file whose change ended without letting go. Its program has
 * ended, as far as {@link ownerOf} can tell; or it names no program and is
 * older than a minute; or nobody here can ask about its program, and it is
 * older than {@link LOCK_PASSES_MS}. Never one younger than two seconds.
 * Whether the lock may be tried again at once.
 *
 * Another change can clear the same file and make its own just before this
 * deletes it. That one then loses its turn, and starts again. Nothing is ever
 * put back: a program that let go of its lock meanwhile would never take it
 * away again.
 */
export function clearIfLeftBehind(fs: Fs, lock: string): boolean {
  let age: number;
  try {
    age = Date.now() - fs.lstatSync(lock).mtimeMs;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT'; // gone already
  }
  // Below zero when the clock was set back since it was made.
  if (age >= 0 && age < LOCK_MIN_AGE_MS) return false;
  const found = readLock(fs, lock);
  if (found === 'gone') return true;
  if (found === 'unreadable' && process.platform === 'win32') return false; // being let go: wait
  const owner = found === 'unreadable' ? 'passes' : ownerOf(fs, lock, found.text);
  const old = (owner === 'unnamed' && age > LOCK_STALE_MS) || (owner === 'passes' && age > LOCK_PASSES_MS);
  if (owner !== 'gone' && !old) return false;
  // Judging it can take a while, so it is looked at once more.
  const again = readLock(fs, lock);
  const same = typeof found === 'object' && typeof again === 'object' ? found.text === again.text : found === again;
  if (!same) return false;
  try {
    fs.unlinkSync(lock);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT';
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
 * of `like`. It refuses when `locks` are not ours any more. `same`,
 * when given, is asked just before the new file takes the
 * old one's place: false means the file changed since it was read, and
 * nothing is written (the answer is then false).
 */
function replaceText(
  fs: Fs,
  turn: Turn,
  file: string,
  text: string,
  like: string | undefined,
  locks: HeldFolder[],
  same?: () => boolean,
): boolean {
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
    turn.place(locks, file, () => fs.renameSync(temporary, real));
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

