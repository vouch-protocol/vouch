/**
 * Where the running totals behind a limit are kept, and the loop every limit
 * runs (new in 6.0.0).
 *
 * A limit that adds up over time (what an agent spent this month, the newest
 * epoch a governor signed) is one small text record in a {@link LimitStore}.
 * The store never adds numbers and never looks inside the text: the Rust core
 * does that. {@link MemoryLimitStore} keeps the records in this process and is
 * the default, shared by everything in the process. {@link FileLimitStore}
 * keeps them in one file, so they survive a restart.
 */

import { ruleCall } from '../core';
import { ownedByAnother } from '../file-mode';
import { realPath } from '../paths';
import { nodeBuiltin } from '../node-builtin';
import { oneAtATime } from '../guard/revoking';
import { hasLoneSurrogate, parseStrictJson } from '../policy/strict-json';
import { Rights, fix, judge, lookAndMake } from './windows-acl';

/**
 * Where a limit keeps its records. Both methods may answer at once or with a
 * promise.
 *
 * 1. `swap` writes `newText` only when the stored text is exactly `oldText`
 *    (`oldText` null: no record may exist). One step for every process that
 *    shares the store.
 * 2. It says true only once the write would survive a restart (the memory
 *    store cannot promise this).
 * 3. It throws when it cannot tell. It never guesses.
 * 4. It keeps a record until `keepUntil`, or for good. When full it throws.
 *    It never drops a live record.
 * 5. It never reads or changes the text.
 */
export interface LimitStore {
  /** The text stored under `key`, or null. Throws when it cannot say. */
  read(key: string): string | null | undefined | Promise<string | null | undefined>;
  /** Write `newText` under `key` if the stored text is still `oldText`. */
  swap(key: string, oldText: string | null, newText: string, keepUntil: Date | null): boolean | Promise<boolean>;
}

/** The most records a {@link MemoryLimitStore} keeps when not told otherwise. */
const MAX_RECORDS = 100_000;
/** The most text it keeps, keys and records together. */
const MAX_CHARS = 256 * 1024 * 1024;

interface Held {
  text: string;
  keepUntil: number | null;
  /** When it was written, by the clock and by time since this process began. */
  at: number;
  ran: number;
}

/** The clock, but never later than the time a record was written plus the time run since. */
function clockOf(held: { at: number; ran: number }): number {
  return Math.min(Date.now(), held.at + Math.max(0, performance.now() - held.ran));
}

/**
 * Keeps the records in this process, for one process only. The records end
 * with the process. When it is full, records past their `keepUntil` go first,
 * and then a new one is refused. Whether a record is past its time is judged
 * by how long this process has run since it was written, so a clock set ahead
 * never ends a record early.
 *
 * @example
 * ```ts
 * import { MemoryLimitStore } from '@vouch-protocol-official/sdk';
 *
 * const store = new MemoryLimitStore();
 * console.log(store.swap('spent', null, '40', null)); // true: nothing was there
 * console.log(store.swap('spent', null, '90', null)); // false: the record has changed
 * console.log(store.read('spent')); // '40'
 * ```
 */
export class MemoryLimitStore implements LimitStore {
  private readonly records = new Map<string, Held>();
  private chars = 0;
  private readonly maxRecords: number;
  private readonly maxChars: number;

  constructor(options: { maxRecords?: number; maxChars?: number } = {}) {
    this.maxRecords = wholeAbove(options.maxRecords ?? MAX_RECORDS, 'maxRecords');
    this.maxChars = wholeAbove(options.maxChars ?? MAX_CHARS, 'maxChars');
  }

  read(key: string): string | null {
    return this.records.get(key)?.text ?? null;
  }

  swap(key: string, oldText: string | null, newText: string, keepUntil: Date | null): boolean {
    const held = this.records.get(key);
    if ((held?.text ?? null) !== oldText) return false;
    const before = held === undefined ? 0 : key.length + held.text.length;
    const growth = key.length + newText.length - before;
    const full = (): boolean =>
      (held === undefined && this.records.size >= this.maxRecords) ||
      (growth > 0 && this.chars + growth > this.maxChars);
    if (full()) {
      this.dropEnded(key);
      if (full()) throw new Error('the limit store is full');
    }
    this.records.set(key, {
      text: newText,
      keepUntil: keepUntil === null ? null : keepUntil.getTime(),
      // A rewrite carries the time on, so a clock set ahead since never ends it early.
      at: held === undefined ? Date.now() : clockOf(held),
      ran: performance.now(),
    });
    this.chars += growth;
    return true;
  }

  private dropEnded(keeping: string): void {
    for (const [key, held] of this.records) {
      if (key === keeping || held.keepUntil === null) continue;
      if (held.keepUntil < clockOf(held)) {
        this.records.delete(key);
        this.chars -= key.length + held.text.length;
      }
    }
  }
}

function wholeAbove(value: number, name: string): number {
  if (!Number.isInteger(value) || value < 1) throw new Error(`${name} must be a whole number above zero`);
  return value;
}

let shared: MemoryLimitStore | undefined;

/**
 * The memory store everything in this process shares when given no store.
 *
 * @example
 * ```ts
 * import { defaultLimitStore } from '@vouch-protocol-official/sdk';
 *
 * console.log(defaultLimitStore() === defaultLimitStore()); // true: one store for the process
 * ```
 */
export function defaultLimitStore(): MemoryLimitStore {
  return (shared ??= new MemoryLimitStore());
}

/** `store`, or the process's own when none is given. */
export function limitStoreOrDefault(store: LimitStore | null | undefined): LimitStore {
  if (store === undefined || store === null) return defaultLimitStore();
  if (typeof store.read !== 'function' || typeof store.swap !== 'function') {
    throw new TypeError('a limit store has read(key) and swap(key, oldText, newText, keepUntil)');
  }
  return store;
}

/** The largest limit file read or written, in bytes. */
const MAX_FILE_BYTES = 16 * 1024 * 1024;

/** How long a change waits for another program to let go of the file's folder, when not told. */
const WAIT_SECONDS = 10;
/** The longest wait a store may be given: a day. */
const MAX_WAIT_SECONDS = 86_400;

/**
 * Why a path could not be used, in the words the core uses (Rust's error
 * kinds), so every language says the same. Node gives an error code, and
 * PowerShell the name of a .NET exception.
 */
const KINDS: Record<string, string> = {
  ENOENT: 'entity not found',
  ItemNotFoundException: 'entity not found',
  FileNotFoundException: 'entity not found',
  DirectoryNotFoundException: 'entity not found',
  EACCES: 'permission denied',
  EPERM: 'permission denied',
  UnauthorizedAccessException: 'permission denied',
  ENOTDIR: 'not a directory',
  EISDIR: 'is a directory',
  ELOOP: 'filesystem loop or indirection limit (e.g. symlink loop)',
  ENAMETOOLONG: 'invalid filename',
  PathTooLongException: 'invalid filename',
};

/** The core's words for an error code or exception name, or the name itself when it has none. */
function kindOf(code: unknown): string {
  const name = String(code ?? 'other error');
  return Object.prototype.hasOwnProperty.call(KINDS, name) ? KINDS[name] : name;
}

/** The file a path leads to, and the folder that holds it (its device and number there). */
interface Place {
  real: string;
  folder: string;
  /** On Windows: a new file for the next write, made for this user alone. */
  aside?: string;
  /** On Windows: whether the file itself was there, and so judged, at the check. */
  judged?: boolean;
}

/** The files this process has read or written, by the path it was given. */
const used = new Map<string, Place>();

const MAX_LINKS = 40;
const ELSEWHERE = 'Run: mkdir -m 700 ~/limits, and keep the limit file in that folder';

/** A path as a shell takes it, quoted when it needs to be, as the core quotes it. */
function quoted(path: string): string {
  if (path !== '' && /^[A-Za-z0-9@%+=:,./_-]+$/.test(path)) return path;
  return `'${path.split("'").join(`'"'"'`)}'`;
}

function myUid(): number | undefined {
  return process.geteuid?.();
}

function replaced(path: string): Error {
  return new Error(
    `the limit file ${path} is not the one this program used: it or its folder was replaced. ` +
      'Put the same one back, or start the program again with the right file'
  );
}

function look(folder: string): import('node:fs').Stats {
  try {
    return nodeBuiltin('node:fs').statSync(folder);
  } catch (error) {
    throw new Error(`cannot look at the limit file's folder: ${kindOf((error as NodeJS.ErrnoException).code)}`);
  }
}

/** The folder belongs to this user (or to root), and no other user can add a file to it. */
function checkFolder(folder: string): import('node:fs').Stats {
  const info = look(folder);
  if (!info.isDirectory()) throw new Error("the limit file's folder is not a folder");
  if (ownedByAnother(info) || info.mode & 0o022) {
    // Only a folder of this user's own, not meant to be shared, gets the chmod.
    const fix =
      info.uid === myUid() && !(info.mode & 0o1000)
        ? `Run: chmod go-w ${quoted(folder)}, and remove any file in it that you did not make, ` +
          'or keep the limit file in a folder of your own'
        : ELSEWHERE;
    throw new Error(`other users may change the folder of the limit file (${folder}). ${fix}`);
  }
  return info;
}

/**
 * Every folder above belongs to this user or to root, and no other user can
 * rename what is in it. A shared folder with the sticky bit, such as /tmp,
 * passes: only the owner of a folder in it may rename that folder.
 */
function checkAbove(folder: string): void {
  const nodePath = nodeBuiltin('node:path');
  for (let at = folder; nodePath.dirname(at) !== at; ) {
    at = nodePath.dirname(at);
    const info = look(at);
    if (ownedByAnother(info) || (info.mode & 0o022 && !(info.mode & 0o1000))) {
      const fix =
        info.uid === myUid()
          ? `Run: chmod go-w ${quoted(at)}, or keep the limit file in a folder of your own`
          : ELSEWHERE;
      throw new Error(`other users may rename folders in ${at}, above the limit file. ${fix}`);
    }
  }
}

/**
 * Every link on the way sits in a folder only this user can change, under
 * folders where nobody else can put another folder in its place.
 */
function checkLinks(path: string): void {
  const fs = nodeBuiltin('node:fs');
  const nodePath = nodeBuiltin('node:path');
  let at = '/';
  const left = path.split('/');
  let links = 0;
  while (left.length > 0) {
    const part = left.shift() as string;
    if (part === '' || part === '.') continue;
    if (part === '..') {
      at = nodePath.dirname(at);
      continue;
    }
    const step = nodePath.join(at, part);
    let target: string;
    try {
      target = fs.readlinkSync(step);
    } catch {
      at = step;
      continue;
    }
    if (++links > MAX_LINKS) throw new Error('too many links on the way to the limit file');
    checkFolder(at);
    checkAbove(at);
    if (nodePath.isAbsolute(target)) at = '/';
    left.unshift(...target.split('/'));
  }
}

/**
 * Where `path` leads, once everything on the way has been checked, and only if
 * it is still the place this process used before.
 */
function checkedPlace(path: string, makeAside = false): Place {
  const place = windows() ? windowsPlace(path, makeAside) : posixPlace(path);
  if (notTheOneUsed(path, place)) {
    if (place.aside !== undefined) nodeBuiltin('node:fs').rmSync(place.aside, { force: true });
    throw replaced(path);
  }
  return place;
}

function windows(): boolean {
  return process.platform === 'win32';
}

/** Whether this process used another file or folder under `path` before. */
function notTheOneUsed(path: string, place: Place): boolean {
  const before = used.get(path);
  return before !== undefined && (before.real !== place.real || before.folder !== place.folder);
}

/** Which folder it is: its device and its number there. */
function folderId(info: { dev: number | bigint; ino: number | bigint }): string {
  return `${info.dev}:${info.ino}`;
}

function posixPlace(path: string): Place {
  const nodePath = nodeBuiltin('node:path');
  checkLinks(path);
  checkFolder(nodePath.dirname(path));
  const real = realPath(path);
  const folder = nodePath.dirname(real);
  const info = checkFolder(folder);
  checkAbove(folder);
  return { real, folder: folderId(info) };
}

const ELSEWHERE_WINDOWS =
  'In Command Prompt run: mkdir "%LOCALAPPDATA%\\limits", and keep the limit file in that folder';

/** The root a Windows path starts with: a drive such as `C:\`, or a share. */
function rootOf(path: string): string {
  return nodeBuiltin('node:path').win32.parse(path).root;
}

/** The names of a Windows path, after its root. */
function namesOf(path: string): string[] {
  return path
    .slice(rootOf(path).length)
    .split(/[\\/]+/)
    .filter((name) => name !== '' && name !== '.');
}

/** What a path on the way to the limit file is, for an error. */
const WHAT: Record<Rights, string> = {
  file: 'the limit file',
  folder: "the limit file's folder",
  above: 'a folder above the limit file',
  root: 'a folder above the limit file',
};

/**
 * {@link checkedPlace} on Windows, as the core checks it: who owns each folder
 * on the way and the file, and who may change them, from Windows itself. One
 * run of PowerShell reads them all, and makes the new file for a write
 * (`makeAside`), so a read or a write asks Windows once.
 */
function windowsPlace(path: string, makeAside: boolean): Place {
  const fs = nodeBuiltin('node:fs') as typeof import('node:fs');
  const win = (nodeBuiltin('node:path') as typeof import('node:path')).win32;
  const crypto = nodeBuiltin('node:crypto') as typeof import('node:crypto');
  /** Each path to judge, and the rights only the trusted may hold on it. */
  const wanted: [string, Rights][] = [];
  const withAbove = (folder: string): void => {
    wanted.push([folder, 'folder']);
    for (let at = folder; win.dirname(at) !== at; ) {
      at = win.dirname(at);
      // The root of a drive cannot be renamed.
      wanted.push([at, win.dirname(at) === at ? 'root' : 'above']);
    }
  };
  // Every link on the way sits in a folder only this user can change, under
  // folders where nobody else can put another folder in its place.
  let at = rootOf(path);
  const left = namesOf(path);
  let links = 0;
  while (left.length > 0) {
    const part = left.shift() as string;
    if (part === '..') {
      at = win.dirname(at);
      continue;
    }
    const step = win.join(at, part);
    let target: string;
    try {
      target = fs.readlinkSync(step);
    } catch {
      at = step;
      continue;
    }
    if (++links > MAX_LINKS) throw new Error('too many links on the way to the limit file');
    withAbove(at);
    // A target such as `\folder` keeps the drive it is on.
    if (/^([a-zA-Z]:[\\/]|[\\/]{2})/.test(target)) at = rootOf(target);
    else if (/^[\\/]/.test(target)) at = rootOf(at);
    left.unshift(...namesOf(target));
  }
  wanted.push([win.dirname(path), 'folder']);
  const real = realPath(path);
  const folder = win.dirname(real);
  withAbove(folder);
  let info: import('node:fs').BigIntStats;
  try {
    info = fs.statSync(folder, { bigint: true });
  } catch (error) {
    throw new Error(
      `cannot look at the limit file's folder (${folder}): ${kindOf((error as NodeJS.ErrnoException).code)}`
    );
  }
  if (!info.isDirectory()) throw new Error("the limit file's folder is not a folder");
  const judged = fs.existsSync(real);
  if (judged) wanted.push([real, 'file']);
  const paths = [...new Set(wanted.map(([p]) => p))];
  const aside = makeAside ? `${real}.${crypto.randomBytes(8).toString('hex')}.new` : undefined;
  const looked = lookAndMake(paths, aside);
  try {
    for (const [p, rights] of wanted) {
      const found = looked.found[paths.indexOf(p)];
      if ('error' in found) throw new Error(`cannot look at ${WHAT[rights]} (${p}): ${kindOf(found.error)}`);
      const why = judge(found.owner, found.list, looked.user, rights);
      if (why === null) continue;
      const fixed = `${why}. To fix it, run: ${fix(p, looked.user, found.owner, found.list, rights)}`;
      if (rights === 'file') throw new Error(`other users may change the limit file (${p}): ${fixed}`);
      if (rights === 'folder') {
        throw new Error(`other users may change the folder of the limit file (${p}): ${fixed}. Or: ${ELSEWHERE_WINDOWS}`);
      }
      throw new Error(`other users may rename folders in ${p}, above the limit file: ${fixed}. Or: ${ELSEWHERE_WINDOWS}`);
    }
  } catch (error) {
    if (aside !== undefined) fs.rmSync(aside, { force: true });
    throw error;
  }
  return { real, folder: folderId(info), aside, judged };
}

/**
 * On Windows, after a write: the file and its folder are still the ones
 * checked before it. Only this user, the system and the Administrators may
 * change who may use them, so they need not be read again.
 */
function stillTheSame(path: string, place: Place): void {
  const fs = nodeBuiltin('node:fs') as typeof import('node:fs');
  const win = (nodeBuiltin('node:path') as typeof import('node:path')).win32;
  let folder: string;
  try {
    folder = folderId(fs.statSync(win.dirname(place.real), { bigint: true }));
  } catch {
    throw replaced(path);
  }
  if (realPath(path) !== place.real || folder !== place.folder) throw replaced(path);
}

/**
 * Keeps the records in one file, so they survive a restart. Several programs
 * on one computer can share the file: this SDK and every other Vouch Protocol
 * SDK, Python too, keep it the same way. Node only.
 * Give the file's full path, in a folder of your own. A file that is not there
 * is made on the first write, for its owner alone. A file or a folder that
 * other users may change, or a file that cannot be read, is an error, which a
 * limit answers with a refusal. Who may change the file is checked as the core
 * checks it, in every folder above it too. A program keeps to the file it
 * used: one that went away, or a folder put in its folder's place, is refused.
 * On Windows the owner and access list of the file and of each folder are
 * checked, as the core checks them, and the error names the `icacls` command
 * that fixes them. Node cannot read them, so Windows PowerShell does: each
 * read or change there takes a moment longer.
 *
 * A change waits up to `waitSeconds` (new in SDK 6.1.0; 10 when not given, at most a day) for
 * another program that is changing the file, and then throws, writing
 * nothing. A limit answers that with a refusal. A read never waits: a change
 * puts the whole new file in place at once.
 *
 * @example
 * ```ts
 * import { mkdtempSync } from 'node:fs';
 * import { tmpdir } from 'node:os';
 * import { join } from 'node:path';
 * import { FileLimitStore } from '@vouch-protocol-official/sdk';
 *
 * const path = join(mkdtempSync(join(tmpdir(), 'limits-')), 'limits.json');
 * new FileLimitStore(path).swap('spent', null, '40', null);
 * console.log(new FileLimitStore(path).read('spent')); // '40', read back from the file
 * ```
 */
export class FileLimitStore implements LimitStore {
  readonly path: string;
  /** How long a change waits for another program, in seconds. */
  readonly waitSeconds: number;

  constructor(path: string, options: { waitSeconds?: number } = {}) {
    const nodePath = nodeBuiltin('node:path');
    if (!nodePath || !nodeBuiltin('node:fs')) throw new Error('FileLimitStore needs Node: it keeps a file');
    if (typeof path !== 'string' || !nodePath.isAbsolute(path)) {
      throw new Error("give the limit file's full path: a short name would start at zero in another folder");
    }
    const wait = options.waitSeconds ?? WAIT_SECONDS;
    if (typeof wait !== 'number' || !(wait >= 0 && wait <= MAX_WAIT_SECONDS)) {
      throw new Error('"waitSeconds" must be a number of seconds, from 0 to 86400');
    }
    this.path = path;
    this.waitSeconds = wait;
  }

  read(key: string): string | null {
    return this.load(checkedPlace(this.path)).get(key) ?? null;
  }

  swap(key: string, oldText: string | null, newText: string, _keepUntil?: Date | null): boolean {
    const fs = nodeBuiltin('node:fs');
    const nodePath = nodeBuiltin('node:path');
    // What the core refuses is never written: the file must stay one every language reads.
    for (const [name, value] of [
      ['key', key],
      ['new', newText],
    ] as const) {
      if (typeof value !== 'string' || value === '') throw new Error(`"${name}" must be a non-empty string`);
    }
    if (oldText !== null && typeof oldText !== 'string') throw new Error('"old" must be text or null');
    for (const text of [key, oldText ?? '', newText]) {
      if (hasLoneSurrogate(text)) throw new Error('the limit file takes text with no lone surrogate');
    }
    // Checked before the lock, so no lock file is made in a folder that fails.
    const place = checkedPlace(this.path, true);
    let release: () => void;
    try {
      // The folder of the file its links lead to, as the core locks it.
      release = oneAtATime(fs, nodePath.dirname(place.real), this.waitSeconds * 1000);
    } catch (error) {
      if (place.aside !== undefined) fs.rmSync(place.aside, { force: true });
      throw error;
    }
    try {
      const records = this.load(place);
      if ((records.get(key) ?? null) !== oldText) return false;
      records.set(key, newText);
      const entries: Record<string, string> = Object.create(null);
      for (const [k, v] of records) entries[k] = v;
      const bytes = Buffer.from(JSON.stringify(entries), 'utf8');
      if (bytes.length > MAX_FILE_BYTES) throw new Error('the limit file is full');
      this.write(place, bytes);
      // The folder is still the one that was checked, or the write does not count.
      used.set(this.path, place);
      if (windows()) stillTheSame(this.path, place);
      else checkedPlace(this.path);
      return true;
    } finally {
      // The new file made for a write that did not happen.
      if (place.aside !== undefined) fs.rmSync(place.aside, { force: true });
      release();
    }
  }

  /** The records in the file at `place`. Empty only when there is no file yet. */
  private load(place: Place): Map<string, string> {
    const fs = nodeBuiltin('node:fs');
    const unreadable = (error: unknown): Error =>
      new Error(`cannot read the limit file: ${kindOf((error as NodeJS.ErrnoException).code)}`);
    let fd: number;
    try {
      // No link is followed and a pipe does not keep the open waiting.
      fd = fs.openSync(place.real, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        // Windows does not open a folder as a file: say what is there, as the core does.
        let there: import('node:fs').Stats | undefined;
        try {
          there = fs.lstatSync(place.real);
        } catch {
          // gone, or cannot be looked at
        }
        if (there !== undefined && !there.isFile()) throw new Error('the limit file is not a file');
        throw unreadable(error);
      }
      // Right for a new file, never for one already used.
      if (used.has(this.path)) throw replaced(this.path);
      return new Map();
    }
    if (windows() && place.judged === false) {
      // Made since the check, so its owner and access list were not read:
      // check again, now that it is there, before anything in it is read.
      fs.closeSync(fd);
      const again = checkedPlace(this.path);
      if (!again.judged || again.real !== place.real || again.folder !== place.folder) {
        throw new Error('the limit file changed while it was read. Nothing was read; try again');
      }
      return this.load(again);
    }
    let bytes: Buffer;
    try {
      // What was opened is what is checked, so a file swapped in is refused.
      const status = fs.fstatSync(fd);
      if (!status.isFile()) throw new Error('the limit file is not a file');
      // On Windows its owner and access list were read with its folders'.
      if (!windows() && status.uid !== myUid()) {
        throw new Error(`the limit file belongs to another user. Run: sudo chown ${myUid()} ${quoted(place.real)}`);
      }
      if (!windows() && status.mode & 0o022) {
        throw new Error(`other users may change the limit file. Run: chmod 600 ${quoted(place.real)}`);
      }
      if (status.size > MAX_FILE_BYTES) throw new Error('the limit file is too large');
      bytes = fs.readFileSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    let document: unknown;
    let problems: unknown[];
    try {
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
      ({ document, problems } = parseStrictJson(text));
    } catch {
      throw new Error('the limit file is not one of ours');
    }
    if (problems.length > 0 || document === null || typeof document !== 'object' || Array.isArray(document)) {
      throw new Error('the limit file is not one of ours');
    }
    const records = new Map<string, string>();
    for (const [key, value] of Object.entries(document)) {
      if (typeof value !== 'string') throw new Error('the limit file is not one of ours');
      records.set(key, value);
    }
    used.set(this.path, place);
    return records;
  }

  /** The new file in place of the old one, in one step, on the disk. */
  private write(place: Place, bytes: Buffer): void {
    const fs = nodeBuiltin('node:fs');
    const nodePath = nodeBuiltin('node:path');
    const crypto = nodeBuiltin('node:crypto');
    const path = place.real;
    // On Windows the new file was made for this user alone, as its folders were checked.
    const aside = place.aside ?? `${path}.${crypto.randomBytes(8).toString('hex')}.new`;
    try {
      const fd = place.aside === undefined ? fs.openSync(aside, 'wx', 0o600) : fs.openSync(aside, 'r+');
      try {
        fs.writeFileSync(fd, bytes);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      replaceFile(aside, path);
    } catch (error) {
      fs.rmSync(aside, { force: true });
      throw error;
    }
    // Windows cannot open a folder to flush it.
    if (windows()) return;
    const folder = fs.openSync(nodePath.dirname(path), 'r');
    try {
      fs.fsyncSync(folder);
    } finally {
      fs.closeSync(folder);
    }
  }
}

/**
 * `from` in place of `to`. Windows refuses for a moment while a reader or a
 * virus scanner has `to` open, so that is waited out, as the core does.
 */
function replaceFile(from: string, to: string): void {
  const fs = nodeBuiltin('node:fs');
  for (let tries = 0; ; tries++) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (!windows() || tries >= 40 || (code !== 'EPERM' && code !== 'EACCES' && code !== 'EBUSY')) throw error;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
  }
}

/** A finished answer of a limit rule. A rule may add members of its own. */
export interface LimitAnswer {
  allowed: boolean;
  reasons: string[];
  numbers: Record<string, unknown> | null;
  [member: string]: unknown;
}

/**
 * A limit refused a change. `reasons` are the codes.
 *
 * @example
 * ```ts
 * import { LimitRefusedError, ReputationEngine } from '@vouch-protocol-official/sdk';
 *
 * // A store that is down.
 * const engine = new ReputationEngine({
 *   read: () => {
 *     throw new Error('down');
 *   },
 *   swap: () => false,
 * });
 * try {
 *   await engine.getScore('did:web:agent.example');
 * } catch (error) {
 *   if (!(error instanceof LimitRefusedError)) throw error;
 *   console.log(error.reasons);
 * }
 * ```
 */
export class LimitRefusedError extends Error {
  readonly reasons: string[];
  constructor(reasons: string[]) {
    super(reasons.join(', ') || 'refused');
    this.name = 'LimitRefusedError';
    this.reasons = reasons;
  }
}

/** The answer, or a {@link LimitRefusedError} when it is not allowed. */
export function allowedOrThrow(answer: LimitAnswer): LimitAnswer {
  if (answer.allowed !== true) throw new LimitRefusedError(answer.reasons);
  return answer;
}

/** One rule of a limit in the core. A core error throws, which means refuse. */
export function limitsCall<T = Record<string, unknown>>(request: Record<string, unknown>): T {
  return ruleCall<T>('limitsRules', request);
}

/** How many times a swap may say false before the limit answers that it is busy. */
export const MAX_SWAPS = 20;

/** What the store said for `key`, as the request's `stored` member holds it. */
export async function readStored(store: LimitStore, key: string): Promise<Record<string, unknown>> {
  const text = await store.read(key);
  // Anything but text or nothing is sent as a number, which the core reads as
  // a record it cannot read, never as "nothing stored".
  return { [key]: text === null || text === undefined ? null : typeof text === 'string' ? text : 0 };
}

/** Swap in the new text: true, false, or a throw when the store did not say which. */
export async function swapStored(
  store: LimitStore,
  step: { key: string; old: string | null; new: string; keepUntil: string | null }
): Promise<boolean> {
  const until = step.keepUntil === null ? null : new Date(step.keepUntil);
  const wrote: unknown = await store.swap(step.key, step.old, step.new, until);
  if (wrote !== true && wrote !== false) throw new TypeError("the limit store's swap must say true or false");
  return wrote;
}

/** A short random wait after another writer got there first. */
export function stepAside(turn: number): Promise<void> {
  return new Promise((done) => setTimeout(done, Math.random() * Math.min(100, 2 ** turn)));
}

/**
 * The store loop of a limit rule (core/vouch-core/src/limit_record.rs): ask
 * the core, read or swap as it says, and give back the answer it finished.
 * Send a request that holds its own `now`, so every round sees the same time.
 */
export async function runLimit(store: LimitStore, request: Record<string, unknown>): Promise<LimitAnswer> {
  let stored: Record<string, unknown> | undefined;
  let swaps = 0;
  for (;;) {
    const step = limitsCall<{
      next: string;
      key: string;
      old: string | null;
      new: string;
      keepUntil: string | null;
      answer: LimitAnswer;
      ifFailed: LimitAnswer;
      ifSwapped: LimitAnswer;
      ifBusy: LimitAnswer;
    }>(stored === undefined ? request : { ...request, stored });
    if (step.next === 'done') return step.answer;
    if (step.next === 'read') {
      // A core that asks again for what it was just given would loop for good.
      if (stored !== undefined) throw new Error('the core asked for a record it was given');
      try {
        stored = await readStored(store, step.key);
      } catch {
        return step.ifFailed;
      }
    } else if (step.next === 'swap') {
      let wrote: boolean;
      try {
        wrote = await swapStored(store, step);
      } catch {
        return step.ifFailed;
      }
      if (wrote) return step.ifSwapped;
      if (++swaps >= MAX_SWAPS) return step.ifBusy;
      stored = undefined;
      await stepAside(swaps);
    } else {
      throw new Error('the core asked for a step this SDK does not know');
    }
  }
}

/** A time as the core reads one. */
export function protocolNow(now?: Date | string): string {
  if (typeof now === 'string') return now;
  return (now ?? new Date()).toISOString();
}
