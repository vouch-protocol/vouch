/**
 * The lock file every audit trail writer takes around a write, in every
 * language: `<trail>.lock`, holding `pid@host`. Node has no system file lock,
 * so this file is what makes writers in Node, Python and the core take turns.
 * Node only; not part of the package's public names.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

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
/** The end of the names writers give their part-made and moved lock files. */
const LEFTOVER = /^\.(new|stale)\.[0-9]+\.[0-9a-f]+$/;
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

/** The error for a lock that cannot be made, in the core's words. */
function cannotMake(lockPath: string, error: unknown): Error {
  const code = (error as NodeJS.ErrnoException).code;
  const reason =
    code === 'EACCES' || code === 'EPERM' ? 'permission denied' : String((error as Error).message).toLowerCase();
  const trail = lockPath.endsWith('.lock') ? lockPath.slice(0, -'.lock'.length) : lockPath;
  return Object.assign(new Error(`could not make the lock file of the trail file ${trail} (${reason})`), {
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
 * Deletes this user's `<lock>.new.*` and `<lock>.stale.*` files left by a
 * writer that stopped part way, once they are a minute old.
 */
function sweepLeftovers(lockPath: string): void {
  const folder = path.dirname(lockPath);
  const base = path.basename(lockPath);
  let names: string[];
  try {
    names = fs.readdirSync(folder);
  } catch {
    return;
  }
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
  for (const name of names) {
    if (!name.startsWith(base) || !LEFTOVER.test(name.slice(base.length))) continue;
    const file = path.join(folder, name);
    try {
      const st = fs.lstatSync(file);
      if (!st.isFile() || (uid !== undefined && st.uid !== uid)) continue;
      if (Date.now() - st.mtimeMs >= ORPHAN_AGE_MS) fs.rmSync(file, { force: true });
    } catch {
      // Gone already, or not ours.
    }
  }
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
 * name of its own, and removed only if the moved file still holds the same
 * text: if another writer took the lock in between, its lock is put back. A
 * lock of another computer, or one this user cannot read, is refused at once,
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
  try {
    if (lockText(moved) === text) return true;
    // A live writer's lock was moved: put it back, unless a new one is there.
    try {
      trailLockIo.link(moved, lockPath);
    } catch {
      // Another writer holds the lock now; the trail's own checks still stop
      // two writers from breaking the chain.
    }
    return false;
  } finally {
    fs.rmSync(moved, { force: true });
  }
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
  sweepLeftovers(lockPath);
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
