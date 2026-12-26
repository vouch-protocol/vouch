/**
 * The lock file every audit trail writer takes around a write, in every
 * language: `<trail>.lock`, holding `pid@host`. Node has no system file lock,
 * so this file is what makes writers in Node, Python and the core take turns.
 * Node only; not part of the package's public names.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';

/** A busy lock is tried again after this pause, for at most LOCK_WAIT_MS, as in Python. */
const LOCK_PAUSE_MS = 20;
export const LOCK_WAIT_MS = 60_000;
/** What a trail lock file holds: the writer's process number and computer, `pid@host`. */
const LOCK_OWNER = /^([1-9][0-9]{0,9})@([^\u0000-\u001f\u007f-\u009f]{1,255})$/u;

function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function lockText(lockPath: string): string | null {
  try {
    return fs.readFileSync(lockPath, 'utf8');
  } catch {
    return null;
  }
}

/** A lock this old that holds no owner (empty, unreadable or garbled) is stale. */
const ORPHAN_AGE_MS = 60_000;
/** How long a release keeps trying to delete the lock, as in Python and the core. */
const RELEASE_WAIT_MS = 2_000;

function olderThan(lockPath: string, ms: number): boolean {
  try {
    return Date.now() - fs.statSync(lockPath).mtimeMs >= ms;
  } catch {
    return false;
  }
}

/**
 * Makes the lock file holding `me`, only if there is none, and says whether
 * it did. The text goes to a file of its own first, which is then linked to
 * the lock's name: the link fails if a lock is there, and a lock is never
 * seen empty or half written. Where the folder takes no links, the lock is
 * made with 'wx' and written.
 */
export function makeLock(lockPath: string, me: string, link: typeof fs.linkSync = fs.linkSync): boolean {
  const own = `${lockPath}.new.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  fs.writeFileSync(own, me, { flag: 'wx', mode: 0o600 });
  try {
    link(own, lockPath);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
  } finally {
    fs.rmSync(own, { force: true });
  }
  let fd: number;
  try {
    fd = fs.openSync(lockPath, 'wx', 0o600);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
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
export function releaseLock(lockPath: string, me: string, remove: typeof fs.rmSync = fs.rmSync): void {
  if (lockText(lockPath) !== me) return;
  const until = Date.now() + RELEASE_WAIT_MS;
  for (;;) {
    try {
      remove(lockPath, { force: true });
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
 * and reports whether it did. The lock is first moved to a name of its own,
 * and removed only if the moved file still names that same program: if
 * another writer took the lock in between, its lock is put back. A lock of
 * another computer is refused at once, since this one cannot tell whether
 * that program still runs.
 */
function clearStaleLock(lockPath: string): boolean {
  const text = lockText(lockPath);
  const owner = text === null ? null : LOCK_OWNER.exec(text);
  if (owner === null) {
    // Unreadable or holding no owner: a writer of a folder without links,
    // part way through. Only one left that long is cleared.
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
    fs.renameSync(lockPath, moved);
  } catch {
    return true; // Somebody else moved it first: try again.
  }
  try {
    if (lockText(moved) === text) return true;
    // A live writer's lock was moved: put it back, unless a new one is there.
    try {
      fs.linkSync(moved, lockPath);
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
