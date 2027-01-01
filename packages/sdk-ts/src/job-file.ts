/**
 * The job counter in one folder on this computer, shared by every guard here
 * whatever language it is written in: `$VOUCH_DIR/jobs/<store id>/`
 * (default `~/.vouch/jobs/<store id>/`). `vouch job` makes it.
 *
 * The folder is the one the Rust core's counter keeps (`job_store.rs`), file
 * for file, so a Node guard and a Python, Go or Rust guard count one card's
 * lines in one place. Each take is one step around the core's `job.takeStep`,
 * which makes every decision; this file only reads and writes what the core
 * says to.
 *
 * A take holds the lock file `.vouch-job.lock` in the folder of every line it
 * touches, in the order of their key hex, so two takes never wait on each
 * other. The core takes the same lock file (and the system's `flock`, which
 * Node does not have), so they take turns. Writes go in this order: the
 * credential, then the count, then the value. A take that ends between two of
 * them never lets more through: with the credential kept and nothing counted,
 * the same call sent again is refused as used, and a new one takes the slot;
 * with the count kept and not the value, the line counts one more. What an
 * earlier take was writing for a line is deleted before the line is read, so
 * a take that lost its lock can no longer put it in place (`inTurns` in
 * ./guard/revoking says why the order matters).
 *
 * Node only. On Windows a file's mode does nothing, and the access list
 * decides who may change the folder. Node cannot read or set one itself, so
 * this package asks Windows PowerShell (`powershell.exe`, part of every
 * Windows) and lets the core judge what it says by the core's own rule: the
 * store's folder is made owned by this user, with an access list that names
 * this user alone and is handed down to everything made in it, and it is
 * refused when anyone else may change it or rename a folder above it. A
 * folder that passes is not asked about again by the same store object,
 * because nobody else can change who may change it once it passes.
 */

import { b58decode } from './multikey';
import { jobRule, jobTime, newJobIds, type JobCheck, type JobRequest, type JobStore, type JobStoreState, type JobTaken } from './job';
import { type HeldFolder, NEW_FILE, type Turn, clearIfLeftBehind, inTurns, leftHint, makeLock } from './guard/revoking';
import { nodeBuiltin } from './node-builtin';
import { vouchDir } from './readfile';
import type { VouchCredential } from './vc';

type Fs = any;
type Obj = Record<string, unknown>;

/** The format of `store.json` this package reads. */
const STORE_FORMAT = 1;
/** The lock file in each line's folder. */
const LOCK_NAME = '.vouch-job.lock';
/** How long a take waits for a line's lock, in milliseconds. */
const LOCK_WAIT_MS = 10_000;
/** For how long a take that lost its turn starts again, in milliseconds. */
const TURNS_MS = 60_000;
/** How the name of a count's new file ends: as now, or `<pid>.tmp` as 5.0.0 named it. */
const NEW_COUNT = /^([0-9a-f]{16}|[0-9]{1,10})\.tmp$/;
/** What a new file for the number of a call's open request is made for. */
const CALL = 'call';
/** The most requests a store files. */
const MAX_REQUESTS = 100_000;
/** The folders inside a store. */
const PARTS = ['lines', 'creds', 'requests', 'calls', 'approvals', 'used', 'members'];
/** The answer of the core's counter when a store's id is not the one asked for. */
const WRONG_STORE = 'job_wrong_store';
const HEX64 = /^[0-9a-fA-F]{64}$/;

/** What to do when Windows cannot be asked who may change the folder. */
const NO_POWERSHELL =
  'so the job counter folder cannot be checked. Give the guard a store of your own instead: ' +
  'new Guard(policy, { jobStore: new MemoryJobStore(storeId) })';

/**
 * Run a Windows PowerShell script with `request` in its environment and
 * parse the one JSON line it prints. PowerShell is named by its full path
 * under the Windows folder, so no other program of that name on the path
 * runs in its place, and the script goes as `-EncodedCommand`, so no quoting
 * can change it.
 */
function powershell(script: string, request: Obj): Obj {
  const child = nodeBuiltin('node:child_process') as typeof import('node:child_process');
  const windows = process.env.SystemRoot ?? process.env.windir ?? 'C:\\Windows';
  const program = pathOf().join(windows, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const whole =
    "$ErrorActionPreference = 'Stop'\n" +
    "$ProgressPreference = 'SilentlyContinue'\n" +
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n' +
    'try {\n' +
    '$request = $env:VOUCH_JOB_FOLDER_REQUEST | ConvertFrom-Json\n' +
    script +
    // The reason in plain text: PowerShell would wrap its own error in XML.
    '\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\n';
  let out: string;
  try {
    out = child.execFileSync(
      program,
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(whole, 'utf16le').toString('base64')],
      {
        env: { ...process.env, VOUCH_JOB_FOLDER_REQUEST: JSON.stringify(request) },
        encoding: 'utf8',
        windowsHide: true,
        timeout: 60_000,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
  } catch (error) {
    const said = String((error as { stderr?: unknown }).stderr ?? '').trim().split(/\r?\n/)[0];
    throw new Error(`Windows PowerShell did not answer (${said || messageOf(error)}), ${NO_POWERSHELL}`);
  }
  try {
    return JSON.parse(out.trim()) as Obj;
  } catch {
    throw new Error(`Windows PowerShell gave no answer this package reads, ${NO_POWERSHELL}`);
  }
}

/** This user's SID, asked of Windows once. */
let windowsUser: string | undefined;
function currentWindowsUser(): string {
  windowsUser ??= String(powershell('@{ user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value } | ConvertTo-Json -Compress', {}).user);
  return windowsUser;
}

/**
 * Make the store's folder as the core does on Windows: owned by this user,
 * with the core's access list for it, set as the folder is made, so nobody
 * else can get in first. A folder already there is left as it is, and
 * checked next.
 */
function makeWindowsFolder(fs: Fs, path: string): void {
  const parent = pathOf().dirname(path);
  try {
    fs.mkdirSync(parent, { recursive: true });
  } catch (error) {
    throw new Error(`cannot make ${parent}: ${messageOf(error)}`);
  }
  const { rule } = jobRule<{ rule: string }>('job.windowsFolderRule', { user: currentWindowsUser() });
  powershell(
    '$security = New-Object System.Security.AccessControl.DirectorySecurity\n' +
      '$security.SetSecurityDescriptorSddlForm($request.rule)\n' +
      '[void][System.IO.Directory]::CreateDirectory($request.path, $security)\n' +
      "'{}'",
    { path, rule },
  );
}

/**
 * The core's Windows rule for a job counter: nobody but this user, the
 * system and the Administrators may change anything in the store's folder
 * or what it hands down, or rename a folder above it. Windows PowerShell
 * reads each folder's security descriptor; the core judges them and names
 * the `icacls` command that fixes a refused one.
 */
function checkWindowsOwner(fs: Fs, folder: string): void {
  const path = pathOf();
  const folders = [folder];
  let above = path.dirname(fs.realpathSync.native(folder));
  for (;;) {
    folders.push(above);
    const next = path.dirname(above);
    if (next === above) break;
    above = next;
  }
  const said = powershell(
    '$descriptors = @(foreach ($p in $request.paths) { [Convert]::ToBase64String((Get-Acl -LiteralPath $p).GetSecurityDescriptorBinaryForm()) })\n' +
      '@{ descriptors = $descriptors } | ConvertTo-Json -Compress',
    { paths: folders },
  );
  const descriptors = Array.isArray(said.descriptors) ? said.descriptors : [said.descriptors];
  if (descriptors.length !== folders.length) throw new Error(`Windows PowerShell gave no answer this package reads, ${NO_POWERSHELL}`);
  const { problem } = jobRule<{ problem: string | null }>('job.windowsFolderCheck', {
    user: currentWindowsUser(),
    folders: folders.map((p, i) => ({ path: p, descriptor: descriptors[i] })),
  });
  if (problem) throw new Error(problem);
}

/**
 * Where job counters live: `$VOUCH_DIR/jobs` (default `~/.vouch/jobs`), read each time.
 *
 * @example
 * ```ts
 * import { jobsFolder } from '@vouch-protocol-official/sdk';
 *
 * console.log(jobsFolder()); // the jobs folder under ~/.vouch, or under $VOUCH_DIR
 * ```
 */
export function jobsFolder(env: Record<string, string | undefined> = process.env): string {
  return pathOf().join(vouchDir(env), 'jobs');
}

function fsOf(): Fs {
  const fs = nodeBuiltin('node:fs');
  if (!fs || typeof fs.openSync !== 'function') throw new Error('the job counter folder needs Node: it reads and writes files');
  return fs;
}

function pathOf(): typeof import('node:path') {
  return nodeBuiltin('node:path') as typeof import('node:path');
}

/** True for a store id: `st_` and 16 bytes in base58btc. */
function storeIdOk(text: string): boolean {
  if (typeof text !== 'string' || !text.startsWith('st_')) return false;
  try {
    return b58decode(text.slice(3)).length === 16;
  } catch {
    return false;
  }
}

function codeOf(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Whether anything is at `path` (a link counts, and is not followed). */
function there(fs: Fs, path: string): boolean {
  try {
    fs.lstatSync(path);
    return true;
  } catch (error) {
    if (codeOf(error) === 'ENOENT') return false;
    throw new Error(`cannot look at ${path}: ${messageOf(error)}`);
  }
}

/** A JSON file, or undefined when it is not there. */
function readJsonFile(fs: Fs, path: string): unknown {
  let text: string;
  try {
    text = String(fs.readFileSync(path, 'utf8'));
  } catch (error) {
    if (codeOf(error) === 'ENOENT') return undefined;
    throw new Error(`cannot read ${path}: ${messageOf(error)}`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${path} is not JSON`);
  }
}

/** Make a file that must not be there yet. False when it was. */
function makeNew(fs: Fs, path: string, text: string): boolean {
  let fd: number;
  try {
    fd = fs.openSync(path, 'wx', 0o600);
  } catch (error) {
    if (codeOf(error) === 'EEXIST') return false;
    throw new Error(`cannot make ${path}: ${messageOf(error)}`);
  }
  try {
    fs.writeFileSync(fd, text);
  } catch (error) {
    fs.closeSync(fd);
    // A full disk: take away what was written of it.
    fs.unlinkSync(path);
    throw error;
  }
  fs.closeSync(fd);
  return true;
}

/** `text` in a new file beside `path`, `<path>.<16 hex>.tmp`. */
function writeBeside(fs: Fs, path: string, text: string): string {
  const crypto = nodeBuiltin('node:crypto') as typeof import('node:crypto');
  const beside = `${path}.${crypto.randomBytes(8).toString('hex')}.tmp`;
  if (!makeNew(fs, beside, text)) throw new Error(`cannot write ${beside}`);
  return beside;
}

/** Replace a file whole: write a file beside it, then rename it over. */
function replace(fs: Fs, path: string, text: string): void {
  const beside = writeBeside(fs, path, text);
  try {
    fs.renameSync(beside, path);
  } catch (error) {
    fs.rmSync(beside, { force: true });
    throw error;
  }
}

/**
 * Replace `path` whole, as part of a take that holds `locks`. The new file is
 * first written beside `near`, in the folder of a line that every take which
 * writes `path` locks: the next one deletes what is left of it there
 * ({@link lockLine}).
 */
function replaceUnder(fs: Fs, turn: Turn, path: string, near: string, text: string, locks: HeldFolder[]): void {
  const beside = writeBeside(fs, near, text);
  try {
    turn.place(locks, path, () => fs.renameSync(beside, path));
  } catch (error) {
    fs.rmSync(beside, { force: true });
    throw error;
  }
}

/** A folder made for this user alone (0700). */
function makeFolder(fs: Fs, path: string): void {
  try {
    fs.mkdirSync(path, { recursive: true, mode: 0o700 });
  } catch (error) {
    throw new Error(`cannot make ${path}: ${messageOf(error)}`);
  }
}

/** The files in a folder, sorted, leaving out a write still in progress. */
function filesIn(fs: Fs, folder: string): string[] {
  let names: string[];
  try {
    names = fs.readdirSync(folder) as string[];
  } catch (error) {
    throw new Error(`cannot read ${folder}: ${messageOf(error)}`);
  }
  return names
    .filter((n) => !n.endsWith('.tmp'))
    .sort()
    .map((n) => pathOf().join(folder, n));
}

/**
 * The store's own folder must belong to this user, and nobody else may write
 * in it, or in a folder above it (unless that folder has the sticky bit, as
 * /tmp does): anyone who could would change the counts, or put another folder
 * in its place. The core's rule, word for word.
 */
function checkOwner(fs: Fs, folder: string, windowsChecked: Set<string>): void {
  let info: import('node:fs').Stats;
  try {
    info = fs.lstatSync(folder);
  } catch (error) {
    throw new Error(`cannot look at ${folder}: ${messageOf(error)}`);
  }
  if (!info.isDirectory()) throw new Error(`${folder} is not a folder`);
  if (process.platform === 'win32') {
    if (!windowsChecked.has(folder)) {
      checkWindowsOwner(fs, folder);
      windowsChecked.add(folder);
    }
    return;
  }
  const me = typeof process.geteuid === 'function' ? process.geteuid() : -1;
  if (info.uid !== me && info.uid !== 0) throw new Error(`${folder} belongs to another user`);
  if (info.mode & 0o022) throw new Error(`others may write in ${folder}, so its counts cannot be trusted`);
  const path = pathOf();
  let above = path.dirname(fs.realpathSync(folder));
  for (;;) {
    const up = fs.statSync(above);
    if (up.uid !== me && up.uid !== 0) {
      throw new Error(`${above} belongs to another user, who could swap the job counter in ${folder}`);
    }
    if (up.mode & 0o022 && !(up.mode & 0o1000)) {
      throw new Error(
        `others may write in ${above}, so they could swap the job counter in ${folder}. ` +
          `Make it yours alone with: chmod go-w "${above}"`,
      );
    }
    const next = path.dirname(above);
    if (next === above) break;
    above = next;
  }
}

/** The store a check is counted at: a device's own store, else the card's hub. */
function countingStore(check: JobCheck): unknown {
  return check.countStore ?? check.cardStore;
}

/** Which holder has the lock file now (its inode and when it was made), or '' when there is none. */
function holderOf(fs: Fs, lock: string): string {
  try {
    const info = fs.lstatSync(lock);
    return `${info.ino}:${info.mtimeMs}`;
  } catch {
    return '';
  }
}

/**
 * Hold one line's lock file until it is released. It waits
 * while the lock changes hands, and gives up only when one holder has kept it
 * for `waitMs`, as the core does: a queue that moves, however long, is
 * waited out.
 */
function lockLine(fs: Fs, folder: string, waitMs: number): HeldFolder {
  const lock = pathOf().join(folder, LOCK_NAME);
  let pause = 1;
  let seen = holderOf(fs, lock);
  let until = Date.now() + waitMs;
  for (;;) {
    let held: HeldFolder | undefined;
    try {
      held = makeLock(fs, lock);
    } catch (error) {
      const code = codeOf(error);
      // On Windows a lock file being let go refuses access for a moment.
      const denied = process.platform === 'win32' && (code === 'EPERM' || code === 'EACCES');
      if (code !== 'EEXIST' && !denied) throw new Error(`cannot make ${lock}: ${messageOf(error)}`);
    }
    if (held !== undefined) {
      try {
        // Before anything is read, so no earlier take can still write here.
        held.clearNewFiles(pathOf().join(folder, 'count'), NEW_COUNT);
        held.clearNewFiles(pathOf().join(folder, CALL), NEW_FILE);
        return held;
      } catch (error) {
        held.release();
        throw error;
      }
    }
    if (clearIfLeftBehind(fs, lock)) continue;
    const now = holderOf(fs, lock);
    if (now !== seen) {
      seen = now;
      until = Date.now() + waitMs;
    }
    if (Date.now() >= until) {
      throw new Error(
        `the job counter at ${folder} stayed locked by one holder for ${Math.round(waitMs / 1000)} s` +
          leftHint(fs, lock),
      );
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, pause);
    pause = Math.min(pause * 2, 8);
  }
}

/** A SHA-256 hex of text, as the core's `key_hex`. */
function keyHex(text: string): string {
  const crypto = nodeBuiltin('node:crypto') as typeof import('node:crypto');
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * The job counter in one folder on this computer, which every guard here
 * shares: Node, Python, Go, Rust and the other SDKs count one card's lines in
 * the same files. The default for a guard in Node with no `jobStore` of its
 * own.
 *
 * @example
 * ```ts
 * import { FileJobStore, newJobIds } from '@vouch-protocol-official/sdk';
 *
 * // `vouch job` makes one for each job; a guard finds it by the card's store id.
 * const store = new FileJobStore(newJobIds().storeId, { create: true });
 * console.log(store.read().lines); // []
 * ```
 */
export class FileJobStore implements JobStore {
  readonly storeId: string;
  /** The store's folder. */
  readonly folder: string;
  /** On Windows, the folders whose access lists passed for this store. */
  private readonly windowsChecked = new Set<string>();

  /**
   * @param storeId the id a card's `countedAt.store` names.
   * @param opts.folder the store's folder; default `$VOUCH_DIR/jobs/<storeId>`.
   * @param opts.create make the store. Without it, a store that is not there
   *   refuses every job call.
   */
  constructor(storeId: string, opts: { folder?: string; create?: boolean } = {}) {
    if (!storeIdOk(storeId)) throw new Error('the store id must be "st_" and 16 bytes in base58');
    this.storeId = storeId;
    this.folder = pathOf().resolve(opts.folder ?? pathOf().join(jobsFolder(), storeId));
    if (opts.create) {
      const fs = fsOf();
      if (process.platform === 'win32') makeWindowsFolder(fs, this.folder);
      else makeFolder(fs, this.folder);
      checkOwner(fs, this.folder, this.windowsChecked);
      makeNew(fs, this.at('store.json'), JSON.stringify({ format: STORE_FORMAT, storeId }));
      for (const part of PARTS) makeFolder(fs, this.at(part));
    }
  }

  private at(...parts: string[]): string {
    return pathOf().join(this.folder, ...parts);
  }

  /** The folder, checked: its owner, its format and its id. */
  private open(): Fs {
    const fs = fsOf();
    checkOwner(fs, this.folder, this.windowsChecked);
    const found = readJsonFile(fs, this.at('store.json')) as Obj | undefined;
    if (found === undefined || found === null || typeof found !== 'object') throw new Error(`no job counter at ${this.folder}`);
    if (found.format !== STORE_FORMAT) throw new Error(`${this.at('store.json')} is not a job counter this build reads`);
    if (found.storeId !== this.storeId) throw new Error(WRONG_STORE);
    return fs;
  }

  /** The file of the owner's signed stop of one card. */
  private stopFile(digest: string): string {
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(digest)) throw new Error('the card digest cannot name a file');
    return this.at('stops', `${digest}.json`);
  }

  /** True when calls under the card of `digest` may not run here. */
  private stoppedFor(fs: Fs, digest: unknown): boolean {
    if (there(fs, this.at('stopped'))) return true;
    return typeof digest === 'string' ? there(fs, this.stopFile(digest)) : false;
  }

  /** Keep each member of the check's family the first time it is seen. */
  private recordMembers(fs: Fs, check: JobCheck): void {
    for (const member of (check.family as Obj[] | undefined) ?? []) {
      if (typeof member?.did !== 'string') continue;
      const path = this.at('members', `${keyHex(member.did)}.json`);
      if (!there(fs, path)) makeNew(fs, path, JSON.stringify(member));
    }
  }

  /** The open request kept under a request key, and its approval, as they are on disk. */
  private openRequest(fs: Fs, requestKey: string): { request: Obj | null; approval: unknown } {
    let text: string;
    try {
      text = String(fs.readFileSync(this.at('calls', requestKey), 'utf8'));
    } catch (error) {
      if (codeOf(error) === 'ENOENT') return { request: null, approval: null };
      throw new Error(`cannot read ${this.at('calls', requestKey)}: ${messageOf(error)}`);
    }
    const n = /^\d+$/.test(text.trim()) ? Number(text.trim()) : undefined;
    if (n === undefined) return { request: null, approval: null };
    const request = readJsonFile(fs, this.at('requests', `${n}.json`)) as Obj | undefined;
    if (request === undefined || request === null) return { request: null, approval: null };
    const id = typeof request.requestId === 'string' ? request.requestId : '';
    let idOk = false;
    try {
      idOk = b58decode(id).length === 16;
    } catch {
      idOk = false;
    }
    if (!idOk || there(fs, this.at('used', id))) return { request: null, approval: null };
    let approval: unknown = null;
    try {
      // A file that is not JSON is no approval.
      approval = readJsonFile(fs, this.at('approvals', `${id}.json`)) ?? null;
    } catch {
      approval = null;
    }
    return { request, approval };
  }

  /** File the request the core made, under its request key. */
  private fileRequest(fs: Fs, turn: Turn, held: HeldFolder[], requestKey: string, made: Obj): number {
    // At a device on its own the id comes from the request itself, so the
    // owner's yes can be made for it far away.
    const alone = typeof made.store === 'string' ? made.store : undefined;
    const random = alone === undefined ? newJobIds().cardId : '';
    const idOf = (n: number): string =>
      alone === undefined
        ? random
        : jobRule<{ requestId: string }>('job.requestId', { cardDigest: made.cardDigest, store: alone, requestKey, n, boot: '' })
            .requestId;
    const folder = this.at('requests');
    let n = (fs.readdirSync(folder) as string[]).length + 1;
    for (;;) {
      if (n > MAX_REQUESTS) throw new Error('this job counter holds too many requests');
      if (makeNew(fs, pathOf().join(folder, `${n}.json`), JSON.stringify({ ...made, n, requestId: idOf(n) }))) break;
      n += 1;
    }
    turn.wrote = true;
    // The same call by the same caller always locks the same lines.
    const near = pathOf().join(pathOf().dirname(held[0].lock), CALL);
    replaceUnder(fs, turn, this.at('calls', requestKey), near, String(n), held);
    return n;
  }

  take(check: JobCheck, args: Record<string, unknown>, now?: string): JobTaken {
    if (countingStore(check) !== this.storeId) return { answer: 'wrong_store' };
    try {
      const at = now ?? jobTime();
      return inTurns(TURNS_MS, (turn) => this.takeLocked(this.open(), turn, check, args, at));
    } catch (error) {
      const why = messageOf(error);
      return why === WRONG_STORE ? { answer: 'wrong_store' } : { answer: 'unavailable', why };
    }
  }

  private takeLocked(fs: Fs, turn: Turn, check: JobCheck, args: Record<string, unknown>, now: string): JobTaken {
    const takes = check.takes as { keyHex?: unknown; valueDigest?: unknown }[] | undefined;
    if (!Array.isArray(takes) || takes.length === 0) throw new Error('the check has nothing for the counter to take');
    const keys = takes.map((t) => (typeof t.keyHex === 'string' ? t.keyHex : ''));
    if (keys.some((k) => !HEX64.test(k))) throw new Error("a take's key is not 64 hex digits");
    const held: HeldFolder[] = [];
    let out: JobTaken;
    try {
      for (const key of [...new Set(keys)].sort()) {
        const folder = this.at('lines', key);
        makeFolder(fs, pathOf().join(folder, 'v'));
        held.push(lockLine(fs, folder, LOCK_WAIT_MS));
      }
      // Before anything is counted, so a member that cannot be kept refuses
      // the call with nothing used.
      this.recordMembers(fs, check);
      // Everything below is decided on what the store holds now.
      const stored: Record<string, Obj> = {};
      for (const take of takes) {
        const key = String(take.keyHex);
        const folder = this.at('lines', key);
        const count = (readJsonFile(fs, pathOf().join(folder, 'count')) as Obj | undefined) ?? {};
        const entry: Obj = { n: count.n ?? 0, total: count.total ?? 0 };
        if (typeof take.valueDigest === 'string') {
          if (!HEX64.test(take.valueDigest)) throw new Error('a value digest is not 64 hex digits');
          entry.valueSeen = there(fs, pathOf().join(folder, 'v', take.valueDigest));
        }
        stored[key] = entry;
      }
      const cred = typeof check.credentialKey === 'string' ? check.credentialKey : '';
      if (!HEX64.test(cred)) throw new Error('the credential key is not 64 hex digits');
      const credPath = this.at('creds', cred);
      const requestKey = typeof check.requestKey === 'string' ? check.requestKey : '';
      if (!HEX64.test(requestKey)) throw new Error('the request key is not 64 hex digits');
      const { request, approval } = this.openRequest(fs, requestKey);
      const step = jobRule<{
        answer: string;
        full?: unknown;
        writes?: { keyHex: string; n: number; total: number; value?: string | null }[];
        useApproval?: string | null;
        request?: number;
        newRequest?: Obj;
      }>('job.takeStep', {
        check,
        arguments: args,
        stored,
        credentialSeen: there(fs, credPath),
        request,
        approval,
        stopped: this.stoppedFor(fs, check.cardDigest),
        now,
      });
      out = { answer: step.answer };
      if (step.full !== undefined) out.full = step.full;
      if (step.answer === 'allowed') {
        turn.check(held, this.folder);
        // The approval first: used once, whoever comes first.
        if (typeof step.useApproval === 'string') {
          turn.wrote = true;
          if (!makeNew(fs, this.at('used', step.useApproval), '')) return { answer: 'need_approval' };
          try {
            fs.unlinkSync(this.at('calls', requestKey));
          } catch {
            // gone already
          }
          out.usedApproval = step.useApproval;
        }
        // The credential before the count: a take that ends between the two
        // has counted nothing, and the same call sent again is refused as
        // used, so it is never counted twice.
        // Cannot happen under the locks; nothing is counted, so refuse.
        if (!makeNew(fs, credPath, '')) return { answer: 'already_used' };
        try {
          for (const write of step.writes ?? []) {
            const folder = this.at('lines', write.keyHex);
            const count = pathOf().join(folder, 'count');
            replaceUnder(fs, turn, count, count, JSON.stringify({ n: write.n, total: write.total }), held);
            if (typeof write.value === 'string') makeNew(fs, pathOf().join(folder, 'v', write.value), '');
          }
        } catch (error) {
          // Another take has the lock and nothing was counted: the credential
          // goes, so this take can start again. Should it stay, the take
          // that starts again refuses the call as used.
          // A credential that cannot be deleted stays: the error is the
          // take's own, with that said after it.
          if (turn.lost && !turn.wrote) {
            try {
              fs.rmSync(credPath, { force: true });
            } catch (cleanup) {
              if (error instanceof Error) {
                error.message += `. ${credPath} could not be deleted, so this call is refused as used: ${messageOf(cleanup)}`;
              }
            }
          }
          throw error;
        }
      } else if (step.newRequest !== undefined && step.newRequest !== null) {
        out.request = this.fileRequest(fs, turn, held, requestKey, step.newRequest);
      } else if (step.request !== undefined && step.request !== null) {
        out.request = step.request;
      }
    } finally {
      for (const lock of held.reverse()) lock.release();
    }
    return out;
  }

  free(check: JobCheck): JobTaken {
    if (countingStore(check) !== this.storeId) return { answer: 'wrong_store' };
    try {
      const fs = this.open();
      if (this.stoppedFor(fs, check.cardDigest)) return { answer: 'stopped' };
      this.recordMembers(fs, check);
      return { answer: 'allowed' };
    } catch (error) {
      const why = messageOf(error);
      return why === WRONG_STORE ? { answer: 'wrong_store' } : { answer: 'unavailable', why };
    }
  }

  stop(stop?: Record<string, unknown>, card?: VouchCredential | Record<string, unknown>, now?: string): void {
    const fs = this.open();
    if (stop !== undefined) {
      // A signed stop ends the card it was signed for, and no other.
      const { cardDigest } = jobRule<{ cardDigest: string }>('job.stopVerify', {
        stop,
        card: card ?? {},
        storeId: this.storeId,
        now: now ?? jobTime(),
      });
      const path = this.stopFile(cardDigest);
      makeFolder(fs, this.at('stops'));
      replace(fs, path, JSON.stringify(stop));
      return;
    }
    makeNew(fs, this.at('stopped'), '');
  }

  read(): JobStoreState {
    const fs = this.open();
    const path = pathOf();
    const lines: JobStoreState['lines'] = [];
    for (const folder of filesIn(fs, this.at('lines'))) {
      // A line a take only looked at (refused, nothing written) has no count yet.
      const count = readJsonFile(fs, path.join(folder, 'count')) as Obj | undefined;
      if (count === undefined) continue;
      let values = 0;
      try {
        values = filesIn(fs, path.join(folder, 'v')).length;
      } catch {
        values = 0;
      }
      lines.push({ keyHex: path.basename(folder), n: Number(count.n ?? 0), total: Number(count.total ?? 0), values });
    }
    const requests: JobRequest[] = [];
    for (const file of filesIn(fs, this.at('requests'))) {
      const r = readJsonFile(fs, file) as Obj | undefined;
      if (r === undefined || r === null) continue;
      const id = String(r.requestId ?? '');
      requests.push({
        ...(r as unknown as JobRequest),
        approved: there(fs, this.at('approvals', `${id}.json`)),
        used: there(fs, this.at('used', id)),
      });
    }
    requests.sort((a, b) => a.n - b.n);
    const members = filesIn(fs, this.at('members'))
      .map((file) => readJsonFile(fs, file) as { did: string; parent?: string | null } | undefined)
      .filter((m): m is { did: string; parent?: string | null } => m !== undefined && m !== null);
    const out: JobStoreState = { storeId: this.storeId, stopped: there(fs, this.at('stopped')), lines, requests, members };
    const stops = this.at('stops');
    if (there(fs, stops)) {
      const cards = filesIn(fs, stops)
        .map((p) => path.basename(p))
        .filter((n) => n.endsWith('.json'))
        .map((n) => n.slice(0, -'.json'.length));
      if (cards.length > 0) out.stoppedCards = cards;
    }
    return out;
  }

  approve(n: number, approval: Record<string, unknown>, card: VouchCredential | Record<string, unknown>, now?: string): void {
    const fs = this.open();
    if (!Number.isInteger(n) || n < 1) throw new Error(`there is no request ${n}`);
    const filed = readJsonFile(fs, this.at('requests', `${n}.json`)) as Obj | undefined;
    if (filed === undefined || filed === null) throw new Error(`there is no request ${n}`);
    if (this.stoppedFor(fs, filed.cardDigest)) throw new Error('this job was stopped, so nothing can be approved');
    const when = now ?? jobTime();
    jobRule('approval.verify', { approval, card, request: filed, now: when });
    const id = String(filed.requestId ?? '');
    if (there(fs, this.at('used', id))) throw new Error(`request ${n} was approved and used already`);
    const path = this.at('approvals', `${id}.json`);
    const text = JSON.stringify(approval);
    if (!makeNew(fs, path, text)) {
      // One that still checks out stays. Anything else there is replaced.
      let stillGood = true;
      try {
        jobRule('approval.verify', { approval: readJsonFile(fs, path), card, request: filed, now: when });
      } catch {
        stillGood = false;
      }
      if (stillGood) throw new Error(`request ${n} is approved already`);
      replace(fs, path, text);
    }
  }
}
