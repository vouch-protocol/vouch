/**
 * The lock file every audit trail writer takes around a write, in every
 * language: `<trail>.lock`, holding `pid@host`. Node has no system file lock,
 * so this file is what makes writers in Node, Python and the core take turns.
 * What holds when it goes while a write is under way is at {@link takeTrailTurn}.
 * Node only; not part of the package's public names.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { nameAfter } from './paths';

/** A busy lock is tried again after this pause, for at most LOCK_WAIT_MS, as in Python. */
const LOCK_PAUSE_MS = 20;
export const LOCK_WAIT_MS = 60_000;
/** What a trail lock file holds: the writer's process number and computer, `pid@host`. */
// eslint-disable-next-line no-control-regex
const LOCK_OWNER = /^([1-9][0-9]{0,9})@([^\u0000-\u001f\u007f-\u009f]{1,255})$/u;

function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * The file operations the lock uses. Tests put stand-ins here to make one
 * fail; nothing else changes them.
 */
export const trailLockIo = {
  link: fs.linkSync,
  rename: fs.renameSync,
  rm: fs.rmSync,
  writeFile: fs.writeFileSync,
};

/**
 * How a trail file is read (`AuditTrail`). Tests put stand-ins here to count
 * the reads; nothing else changes them.
 */
export const trailFileIo = {
  /** The whole text, for a read or an export. */
  readWhole: (fd: number): Buffer => fs.readFileSync(fd),
  /** Bytes from `position` into `buffer`; how many were read. */
  readAt: (fd: number, buffer: Buffer, position: number): number => fs.readSync(fd, buffer, 0, buffer.length, position),
  /** Waits until what was written is on disk. */
  sync: (fd: number): void => fs.fsyncSync(fd),
  /** Told each time an open or an append checks the file: `whole` when from its first line on. */
  scanned: (whole: boolean): void => {
    void whole;
  },
};

/**
 * The lock's text, and whether it is there but cannot be read. A lock that
 * is gone, or (on Windows) is being deleted, gives no text and false.
 */
function readLock(lockPath: string): { text: string | null; unreadable: boolean } {
  let fd: number;
  try {
    // Without following a link or waiting: a pipe in the lock's place must
    // not hold this up.
    fd = fs.openSync(lockPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return { text: null, unreadable: false };
    if ((code === 'EPERM' || code === 'EACCES') && process.platform === 'win32') {
      return { text: null, unreadable: false };
    }
    return { text: null, unreadable: true };
  }
  try {
    if (!fs.fstatSync(fd).isFile()) return { text: null, unreadable: true };
    const buffer = Buffer.alloc(LOCK_TEXT_MAX);
    const read = fs.readSync(fd, buffer, 0, LOCK_TEXT_MAX, 0);
    return { text: buffer.subarray(0, read).toString('utf8'), unreadable: false };
  } catch {
    return { text: null, unreadable: true };
  } finally {
    fs.closeSync(fd);
  }
}

function lockText(lockPath: string): string | null {
  return readLock(lockPath).text;
}

function exists(file: string): boolean {
  try {
    fs.lstatSync(file);
    return true;
  } catch {
    return false;
  }
}

/** The longest lock text that is read, as in Python and the core. */
const LOCK_TEXT_MAX = 1024;
/** A lock this old that holds no owner (empty or garbled) is stale. */
const ORPHAN_AGE_MS = 60_000;
/** How long a release keeps trying to delete the lock, as in Python and the core. */
const RELEASE_WAIT_MS = 2_000;
/** The end of the names writers give the files they make next to a lock. */
const LEFTOVER = /^\.(new|stale|copy|turn)(\.[0-9]+\.[0-9a-f]+)$/;
/** What link() fails with where a folder takes no hard links. */
const NO_LINKS = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'EXDEV', 'EMLINK', 'ENOSYS', 'EINVAL']);

function olderThan(lockPath: string, ms: number): boolean {
  try {
    return Date.now() - fs.statSync(lockPath).mtimeMs >= ms;
  } catch {
    return false;
  }
}

/**
 * Whether a failure to make the lock means another writer holds it: it is
 * there, or (on Windows) it is still there while being deleted.
 */
function busy(error: unknown, lockPath: string): boolean {
  const code = (error as NodeJS.ErrnoException).code;
  return code === 'EEXIST' || ((code === 'EPERM' || code === 'EACCES') && exists(lockPath));
}

/** The error for a lock file or a turn file that cannot be made, in the core's words. */
function cannotMake(lockPath: string, error: unknown, kind = 'lock'): Error {
  const code = (error as NodeJS.ErrnoException).code;
  const reason =
    code === 'EACCES' || code === 'EPERM' ? 'permission denied' : String((error as Error).message).toLowerCase();
  const trail = lockPath.endsWith('.lock') ? lockPath.slice(0, -'.lock'.length) : lockPath;
  return Object.assign(new Error(`could not make the ${kind} file of the trail file ${trail} (${reason})`), {
    code,
    cannotMake: true,
  });
}

/**
 * Makes the lock file holding `me`, only if there is none, and says whether
 * it did. The text goes to a file of its own first, which is then linked to
 * the lock's name: the link fails if a lock is there, and a lock is never
 * seen empty or half written. Where the folder takes no links, the lock is
 * made with 'wx' and written.
 */
export function makeLock(lockPath: string, me: string): boolean {
  const own = `${lockPath}.new.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  try {
    try {
      trailLockIo.writeFile(own, me, { flag: 'wx', mode: 0o600 });
    } catch (error) {
      throw cannotMake(lockPath, error);
    }
    trailLockIo.link(own, lockPath);
    return true;
  } catch (error) {
    if ((error as { cannotMake?: boolean }).cannotMake) throw error;
    if (busy(error, lockPath)) return false;
    const code = (error as NodeJS.ErrnoException).code ?? '';
    // Its own file is gone when it stood still for a minute: try again.
    if (code === 'ENOENT') return false;
    if (!NO_LINKS.has(code) && code !== 'EACCES') throw error;
  } finally {
    fs.rmSync(own, { force: true });
  }
  let fd: number;
  try {
    fd = fs.openSync(lockPath, 'wx', 0o600);
  } catch (error) {
    if (busy(error, lockPath)) return false;
    throw error;
  }
  try {
    fs.writeSync(fd, me);
  } finally {
    fs.closeSync(fd);
  }
  return true;
}

/**
 * Deletes this writer's own lock. On Windows a delete can fail for a moment
 * while another writer reads the lock, so it is tried again for up to two
 * seconds; then a warning names the file to delete by hand.
 */
export function releaseLock(lockPath: string, me: string): void {
  if (lockText(lockPath) !== me) return;
  const until = Date.now() + RELEASE_WAIT_MS;
  for (;;) {
    try {
      trailLockIo.rm(lockPath, { force: true });
      return;
    } catch (error) {
      if (Date.now() >= until) {
        console.warn(
          `the audit trail's lock file ${lockPath} could not be deleted (${(error as Error).message}). ` +
            'Delete it once no program is writing the trail.',
        );
        return;
      }
      pause(LOCK_PAUSE_MS);
    }
  }
}

/**
 * The turn files of others next to the lock ({@link takeTrailTurn}), each with
 * the name of its copy; `mine` is the name of this one. Deletes this user's
 * other files left by a writer that stopped part way, once they are a minute old.
 */
function othersTurns(lockPath: string, mine: string): { turn: string; copy: string }[] {
  const folder = path.dirname(lockPath);
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
  const others: { turn: string; copy: string }[] = [];
  for (const name of fs.readdirSync(folder)) {
    const end = LEFTOVER.exec(nameAfter(name, path.basename(lockPath)) ?? '');
    if (end === null) continue;
    const file = path.join(folder, name);
    if (end[1] === 'turn') {
      if (name !== mine) others.push({ turn: file, copy: `${lockPath}.copy${end[2]}` });
      continue;
    }
    try {
      const st = fs.lstatSync(file);
      if (!st.isFile() || (uid !== undefined && st.uid !== uid)) continue;
      if (Date.now() - st.mtimeMs >= ORPHAN_AGE_MS) fs.rmSync(file, { force: true });
    } catch {
      // Gone already, or not ours.
    }
  }
  return others;
}

function processEnded(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ESRCH';
  }
}

/**
 * Clears the lock when it names a program on this computer that has ended,
 * and reports whether it did; false means wait. The lock is first moved to a
 * name of its own, so its name is free at once. It is never put back: when
 * another writer took the lock in between, that writer's turn is over, and it
 * takes another ({@link takeTrailTurn}). A lock of another computer, or one this user cannot read, is refused at once,
 * since this one cannot tell whether that program still runs.
 */
function clearStaleLock(lockPath: string): boolean {
  const { text, unreadable } = readLock(lockPath);
  if (text === null) {
    if (!unreadable) return false;
    throw new Error(
      `the audit trail's lock file ${lockPath} cannot be read, so another program may hold it. ` +
        `If no program is writing the trail, delete ${lockPath}`,
    );
  }
  const owner = LOCK_OWNER.exec(text);
  if (owner === null) {
    // Holding no owner: a writer of a folder without links, part way
    // through. Only one left that long is cleared.
    if (!olderThan(lockPath, ORPHAN_AGE_MS)) return false;
  } else if (owner[2].toLowerCase() !== os.hostname().toLowerCase()) {
    throw new Error(
      `the audit trail is locked by program ${owner[1]} on ${owner[2]}. ` +
        `If that program has surely ended, delete ${lockPath}`,
    );
  }
  if (owner !== null && !processEnded(Number(owner[1]))) return false;
  const moved = `${lockPath}.stale.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  try {
    trailLockIo.rename(lockPath, moved);
  } catch {
    return false; // Gone already, or not ours to move (a shared folder): wait.
  }
  fs.rmSync(moved, { force: true });
  return true;
}

/**
 * Takes the trail's lock file, made so only one writer gets it (see makeLock),
 * and returns what lets it go. Python and every other SDK take the same file, with
 * the same rules, as well as their system lock. A lock left by a program on
 * this computer that has ended is cleared; a lock of another computer is
 * refused at once. Waits at most a minute, then refuses.
 */
export function takeTrailLock(trailPath: string, waitMs: number = LOCK_WAIT_MS): () => void {
  const lockPath = `${trailPath}.lock`;
  const me = `${process.pid}@${os.hostname()}`;
  const until = Date.now() + waitMs;
  for (;;) {
    if (makeLock(lockPath, me)) {
      // Let go only of this writer's own lock.
      return () => releaseLock(lockPath, me);
    }
    if (clearStaleLock(lockPath)) continue;
    if (Date.now() >= until) {
      throw new Error(
        `the audit trail stays locked by another program. If no program is writing it, delete ${lockPath}`,
      );
    }
    pause(LOCK_PAUSE_MS + crypto.randomInt(LOCK_PAUSE_MS));
  }
}

/** A writer's turn at the trail. */
export interface TrailTurn {
  /** Whether another program took it over: then nothing it wrote counts yet. */
  lost(): boolean;
  /** Lets the next writer go. */
  end(): void;
}

/**
 * Takes a turn at the trail: the lock, and a file next to it,
 * `<trail>.lock.turn.<pid>.<hex>`, that is there for as long as the turn is.
 * Gives undefined when another program took the turn over: take another.
 *
 * A lock says who may write, but it can go while its writer stands still: two
 * writers may clear one old lock, or a person deletes it. So in every language
 * a writer does this:
 *
 * 1. take the lock;
 * 2. make its turn file;
 * 3. look for the turn files of others. There is one only when another turn was
 *    not brought to its end. Then write a mark in it, delete the copy that turn
 *    was making (`.copy.` in place of `.turn.`), make a copy of the trail, move
 *    that over the trail, and only then delete the marked file;
 * 4. open the trail, and see that its own turn file has no mark;
 * 5. read, and write its line at the end;
 * 6. see that its turn file has no mark. Only then is the line recorded;
 * 7. delete its turn file, then its lock.
 *
 * A writer that stood still finds its turn file marked or gone, and what it
 * still writes goes to the old file, which nobody reads any more. It takes
 * another turn and looks first whether the copy has its line. core/vouch-core/src/trail_file.rs
 * says more.
 */
export function takeTrailTurn(trailPath: string, waitMs: number = LOCK_WAIT_MS): TrailTurn | undefined {
  const lockPath = `${trailPath}.lock`;
  const release = takeTrailLock(trailPath, waitMs);
  const name = `.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const [file, copy] = [`${lockPath}.turn${name}`, `${lockPath}.copy${name}`];
  const lost = (): boolean => (fs.lstatSync(file, { throwIfNoEntry: false })?.size ?? 1) > 0;
  const end = (): void => {
    for (const own of [copy, file]) removeIfPossible(own);
    release();
  };
  let taken = false;
  try {
    try {
      fs.closeSync(fs.openSync(file, 'wx', 0o600));
    } catch (error) {
      throw cannotMake(lockPath, error, 'turn');
    }
    const others = othersTurns(lockPath, path.basename(file));
    if (others.length > 0) {
      try {
        for (const other of others) {
          mark(other.turn);
          fs.rmSync(other.copy, { force: true });
        }
        if (!copyOver(trailPath, copy, lost)) return undefined;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code ?? '';
        // Windows moves nothing over a file that a program has open.
        const inUse = process.platform === 'win32' && ['EPERM', 'EACCES', 'EBUSY'].includes(code);
        if (inUse || code === 'ENOENT' || lost()) {
          pause(LOCK_PAUSE_MS);
          return undefined;
        }
        throw new Error(
          `a program stopped while it wrote to the audit trail ${trailPath}, and its turn could not be ` +
            `brought to an end (${(error as Error).message}). Nothing was written. Try again; if this ` +
            `stays, and no program is writing the trail, delete ${others[0].turn}`,
        );
      }
      for (const other of others) removeIfPossible(other.turn);
    }
    taken = true;
    return { lost, end };
  } finally {
    if (!taken) end();
  }
}

/** How often a trail is read again while another program puts a copy in its place, and the pause before each. */
const READ_TRIES = 100;
const READ_PAUSE_MS = 10;

/**
 * What `read` gives, read again while another program puts a copy in the
 * trail's place. The file that was read may then hold a line that the copy
 * lacks: one written late, by a writer that stood still. `read` calls
 * `settled` with the file once it was read, while that is still open, and hears
 * whether no copy was on its way. The order matters: a copy that is gone by the
 * first look was moved over the trail, and the second look sees that.
 */
export function readSettled<T>(trailPath: string, read: (settled: (fd: number) => boolean) => T): T {
  for (let left = READ_TRIES - 1; ; left--) {
    let again = false;
    let got: T | undefined;
    let failed: { error: unknown } | undefined;
    try {
      got = read((fd) => {
        const settled = !replaced(trailPath, fd);
        again = !settled && left > 0;
        return settled;
      });
    } catch (error) {
      failed = { error };
    }
    if (again) {
      pause(READ_PAUSE_MS);
      continue;
    }
    if (failed) throw failed.error;
    return got as T;
  }
}

function replaced(trailPath: string, fd: number): boolean {
  let names: string[] = [];
  try {
    names = fs.readdirSync(path.dirname(trailPath));
  } catch {
    // A folder this user may not list.
  }
  const base = `${path.basename(trailPath)}.lock`;
  if (names.some((name) => LEFTOVER.exec(nameAfter(name, base) ?? '')?.[1] === 'copy')) return true;
  const [now, read] = [fs.statSync(trailPath, { bigint: true, throwIfNoEntry: false }), fs.fstatSync(fd, { bigint: true })];
  return now === undefined || now.dev !== read.dev || now.ino !== read.ino;
}

function removeIfPossible(file: string): void {
  try {
    fs.rmSync(file, { force: true });
  } catch {
    // Open in another program, on Windows. The next writer looks at it again.
  }
}

/** Writes the mark in the turn file of another, if it is still there. */
function mark(turnFile: string): void {
  const { O_WRONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  let fd: number;
  try {
    fd = fs.openSync(turnFile, O_WRONLY | (O_NOFOLLOW ?? 0) | (O_NONBLOCK ?? 0));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw error;
  }
  try {
    fs.writeSync(fd, 'x');
  } finally {
    fs.closeSync(fd);
  }
}

/** Copies the trail and moves the copy over it, if there is a trail. False when the turn is lost. */
function copyOver(trailPath: string, copy: string, lost: () => boolean): boolean {
  const { O_RDONLY } = fs.constants;
  const noFollow = fs.constants.O_NOFOLLOW ?? 0;
  let from: number;
  try {
    from = fs.openSync(trailPath, O_RDONLY | noFollow | (fs.constants.O_NONBLOCK ?? 0));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return true;
    throw error;
  }
  try {
    const stat = fs.fstatSync(from);
    if (!stat.isFile()) throw new Error(`${trailPath} is not a regular file`);
    const to = fs.openSync(copy, 'wx', 0o600);
    try {
      // Who takes this turn over marks it first, and then deletes the copy: one
      // made after that is seen here, one made before is gone when it is moved.
      if (lost()) return false;
      const part = Buffer.allocUnsafe(Math.max(4096, Math.min(stat.size, 1 << 20)));
      let last = 0x0a;
      // A line that is being written at this moment is there in full soon.
      for (let tries = 0; tries < 20; tries++) {
        for (;;) {
          const n = fs.readSync(from, part, 0, part.length, null);
          if (n === 0) break;
          for (let done = 0; done < n; ) done += fs.writeSync(to, part, done, n - done);
          last = part[n - 1];
        }
        if (last === 0x0a) break;
        pause(10);
      }
      if (process.platform !== 'win32') {
        try {
          if (fs.fstatSync(to).gid !== stat.gid) fs.fchownSync(to, stat.uid, stat.gid);
        } catch {
          // Not a group this user may give a file to.
        }
        fs.fchmodSync(to, stat.mode & 0o7777);
      }
      fs.fsyncSync(to);
    } finally {
      fs.closeSync(to);
    }
  } finally {
    fs.closeSync(from);
  }
  fs.renameSync(copy, trailPath);
  if (process.platform !== 'win32') {
    const folder = fs.openSync(path.dirname(trailPath), O_RDONLY);
    try {
      fs.fsyncSync(folder);
    } finally {
      fs.closeSync(folder);
    }
  }
  return true;
}
