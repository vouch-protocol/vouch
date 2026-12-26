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
 * revoked_file.rs), with one difference: Node has no file locks (`flock`).
 * Two changes from Node keep apart through a lock file in the list's folder
 * (`.vouch-revoked.lock`, taken away afterwards). A program in another
 * language does not see that file, so the list is also read again just
 * before the new one takes its place, and the whole change starts over when
 * another program changed it in the meantime.
 *
 * Status-list slots, which the computer that gave a grant publishes, stay
 * with the terminal command `vouch revoke` on that computer. These calls
 * change this server's list only.
 */

import { core, toJsonText } from '../core';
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

/** How many times a change starts over when another program changed the list. */
const TRIES = 20;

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
 * text), the path of a grant's file, or (to let it in again) a grant's digest.
 */
export type RevokeWhat = string | Record<string, unknown> | unknown[];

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
  const answer = revokedListFile({ fn, ...place, what: whatToSend(what), undoCall, redoCall });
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

/** Text that starts like JSON is a grant's JSON text, and goes as the grant itself. */
function whatToSend(what: unknown): unknown {
  if (typeof what !== 'string') return what;
  const trimmed = what.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return what;
  try {
    if (parseStrictJson(trimmed).problems.length === 0) return new JsonText(trimmed);
  } catch {
    // said below
  }
  throw new PolicyError('that text starts like a grant, but it is not JSON');
}

// ---------------------------------------------------------------------------
// The request, as the core's writer takes it
// ---------------------------------------------------------------------------

/**
 * `{"fn": "revoke" | "unrevoke" | "revoked", "policy", "list", "what", "new",
 * "now", "undoCall", "redoCall"}` to the answer the core's
 * `vouch_revoked_list_file` gives: `{"stopped", "entry", "path", "changed",
 * "first", "byHand", "undo", "message"}`, or `{"path", "entries"}`, or a
 * refusal, `{"error": text}`.
 */
export function revokedListFile(request: {
  fn: string;
  policy?: string | null;
  list?: string | null;
  what?: unknown;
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

/** The entry for what the request names. A grant file is read here. */
function entryFor(fs: Fs, request: Record<string, unknown>, undo: boolean, now: string): Record<string, unknown> {
  const asked: Record<string, unknown> = {
    what: request.what ?? null,
    undo,
    now,
    undoCall: request.undoCall ?? null,
    redoCall: request.redoCall ?? null,
  };
  if (typeof request.what === 'string') {
    const file = pyStrip(request.what);
    const digest = undo && file.length === 47 && file.startsWith('uEi');
    if (!digest && (isFile(fs, file) || file.endsWith('.json'))) {
      asked.what = readGrantFile(fs, file);
      asked.shown = file;
    }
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
  const ready = entryFor(fs, request, undo, now);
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
  for (let tries = 1; ; tries++) {
    const first = locate(fs, place, fresh);
    const folder = parentOf(realPath(first.path));
    const release = nodeLock(fs, folder);
    try {
      // Read again under the lock: another change may have made the policy
      // name its list in the meantime.
      const { path, asked } = locate(fs, place, fresh);
      if (parentOf(realPath(path)) !== folder) {
        if (tries >= TRIES) throw new Refusal(`another program kept changing ${place.policy}. Nothing was changed. Try again`);
        continue;
      }
      Object.assign(asked, {
        entry: ready.entry,
        name: ready.name,
        undo,
        now,
        new: fresh,
        undoCall: request.undoCall ?? null,
        redoCall: request.redoCall ?? null,
      });
      const [there, list] = listState(fs, path);
      asked.path = path;
      asked.there = there;
      asked.list = list;
      const plan = rule('revokedChange', asked);
      if (typeof plan.list === 'string') {
        // A program in another language does not see the lock above.
        const same = (): boolean => {
          const [nowThere, nowList] = listState(fs, path);
          return nowThere === there && nowList === list;
        };
        if (!replaceText(fs, path, plan.list, place.policy, same)) {
          if (tries >= TRIES) {
            throw new Refusal(
              `another program kept changing ${path} while this one tried to. Nothing was changed. Try again`,
            );
          }
          continue;
        }
      }
      let byHand = typeof plan.byHand === 'string' ? plan.byHand : null;
      if (typeof plan.policy === 'string' && place.policy !== undefined) {
        try {
          replaceText(fs, place.policy, plan.policy, undefined);
        } catch (error) {
          if (!(error instanceof Refusal)) throw error;
          byHand = error.message;
        }
      }
      return {
        stopped: ready.name,
        entry: ready.entry,
        path,
        changed: plan.changed,
        first: plan.first,
        byHand,
        undo: plan.undo,
        message: withByHand(String(plan.message ?? ''), byHand),
      };
    } finally {
      release();
    }
  }
}

/**
 * The list, and what the rules need to know about the policy: whether it
 * names its list, and its text when it does not.
 */
function locate(fs: Fs, place: Place, fresh: boolean): { path: string; asked: Record<string, unknown> } {
  const asked: Record<string, unknown> = {};
  if (place.policy !== undefined) {
    const policy = place.policy;
    const [named, text] = policyDocument(fs, policy);
    const path = joinPath(folderOf(policy), named ?? DEFAULT_NAME);
    const beside = named === undefined || !isAbsolute(named);
    refuseMountedAlone(fs, beside, policy, path);
    const listFolder = parentOf(realPath(path));
    if (listFolder !== folderOf(policy) && !isThere(fs, listFolder)) {
      if (!fresh) throw new Refusal(gone(path));
      try {
        fs.mkdirSync(listFolder, { recursive: true });
      } catch (error) {
        throw new Refusal(cannotChange(listFolder, error));
      }
    }
    asked.named = named !== undefined;
    if (named === undefined) asked.policy = text;
    asked.policyFile = policy;
    return { path, asked };
  }
  if (place.named !== undefined) {
    asked.named = true;
    return { path: pathAsWritten(place.named), asked };
  }
  throw new Refusal(IN_MEMORY);
}

/** The file that keeps two changes from Node in one folder apart. */
const LOCK_NAME = '.vouch-revoked.lock';

/** How long a change waits for another one on the same folder, in milliseconds. */
const LOCK_WAIT_MS = 10_000;

/** A lock left by a program that ended without letting go is taken over after this long. */
const LOCK_STALE_MS = 60_000;

/** ... or after this long, when the program that holds it is gone. */
const LOCK_DEAD_MS = 2_000;

/**
 * Hold `folder` while the change is made. Node has no `flock`, so the lock is
 * a file made only when it is not there (`.vouch-revoked.lock`, which holds
 * this process's id) and taken away afterwards. Two changes from Node never
 * work from the same old list. A program in another language takes the
 * operating system's lock instead, which this one does not see: the list is
 * then read again just before the new one takes its place.
 *
 * @returns what lets the folder go.
 */
function nodeLock(fs: Fs, folder: string): () => void {
  const file = joinPath(folder, LOCK_NAME);
  const until = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    let fd: number | undefined;
    try {
      fd = fs.openSync(file, 'wx', 0o600);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      // No such folder: what follows says so.
      if (code === 'ENOENT' || code === 'ENOTDIR') return () => undefined;
      if (code !== 'EEXIST') throw new Refusal(cannotChange(folder, error));
    }
    if (fd !== undefined) {
      try {
        fs.writeSync(fd, `${process.pid}
`);
      } finally {
        fs.closeSync(fd);
      }
      return () => {
        try {
          fs.unlinkSync(file);
        } catch {
          // gone already
        }
      };
    }
    if (lockLeftBehind(fs, file)) {
      try {
        fs.unlinkSync(file);
      } catch {
        // another change took it away first
      }
      continue;
    }
    if (Date.now() >= until) {
      throw new Refusal(
        `another program keeps the folder ${folder} locked. Nothing was changed. Try again when it is done`,
      );
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
}

/** A lock whose program is gone, or that is far older than any change takes. */
function lockLeftBehind(fs: Fs, file: string): boolean {
  try {
    const age = Date.now() - fs.statSync(file).mtimeMs;
    if (age > LOCK_STALE_MS) return true;
    // A change takes milliseconds. A younger lock may be one whose program
    // runs where this one cannot see it (another container).
    if (age < LOCK_DEAD_MS) return false;
    const pid = Number.parseInt(String(fs.readFileSync(file, 'utf8')).trim(), 10);
    if (!Number.isSafeInteger(pid) || pid <= 0) return false; // being written now
    try {
      process.kill(pid, 0);
      return false;
    } catch (error) {
      return (error as NodeJS.ErrnoException).code === 'ESRCH';
    }
  } catch {
    return false; // gone: the next try takes it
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
 * old one's place: false means another program changed it, and nothing is
 * written (the answer is then false).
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
  // A change that was killed may leave a file like this one behind. With no
  // lock, it may be another program's change at work, so it stays: the
  // terminal command clears them while it holds the folder.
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

/** Python's `str.strip()`: the whitespace it takes off both ends. */
function pyStrip(text: string): string {
  return text.replace(/^[\s\x1c-\x1f\x85]+|[\s\x1c-\x1f\x85]+$/g, '');
}
