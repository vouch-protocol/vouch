/**
 * Who else can change a file: the rule the policy file and the key file share.
 */
import * as fs from 'fs';
import * as path from 'path';

/** True when the file belongs to a user other than this one and root. */
export function ownedByAnother(st: fs.Stats): boolean {
  if (process.platform === 'win32') return false;
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
  return uid !== undefined && st.uid !== uid && st.uid !== 0;
}

/**
 * True when a user other than the file's owner (and root) can change it.
 * Group write is allowed only on the owner's own private group.
 */
export function othersCanWrite(st: fs.Stats): boolean {
  if (process.platform === 'win32') return false;
  if (ownedByAnother(st)) return true;
  if (st.mode & 0o002) return true;
  if (st.mode & 0o020) {
    // Group write is harmless only on the owner's own private group: the
    // owner's primary group, which resolves, lists no other member and is no
    // other user's primary group.
    try {
      const users = fs.readFileSync('/etc/passwd', 'utf8').split('\n').map((l) => l.split(':'));
      const owner = users.find((u) => u.length >= 4 && u[2] === String(st.uid));
      if (!owner || owner[3] !== String(st.gid)) return true;
      if (users.some((u) => u.length >= 4 && u[3] === String(st.gid) && u[2] !== String(st.uid))) return true;
      const line = fs.readFileSync('/etc/group', 'utf8').split('\n').find((l) => l.split(':')[2] === String(st.gid));
      if (!line) return true;
      const members = (line.split(':')[3] ?? '').split(',').filter(Boolean);
      return members.some((m) => m !== owner[0]);
    } catch {
      return true;
    }
  }
  return false;
}

/** Why a key file owned by another user is refused. */
export const KEY_FILE_NOT_OWNED = 'the key file belongs to another user, so it is not used; it must belong to you';
/** Why a key file that root handed over is refused. */
export const KEY_FILE_FROM_ROOT =
  'the key file belongs to root and its permissions are too open, so it is not used; give it to ' +
  'the user that runs this program (chown) and run chmod 600 on it, or in Kubernetes set ' +
  'defaultMode: 0440 on the Secret and fsGroup on the pod';
/** Why a key file reached through another user's link is refused. */
export const KEY_FILE_LINK_NOT_OWNED =
  'the key file is reached through a link that belongs to another user, so it is not used';
/** Why a key file other users can read is refused. */
export const KEY_FILE_READABLE =
  'the key file can be read by other users, so it is not used; make it private with chmod 600';
/** Why a key file other users can change is refused. */
export const KEY_FILE_WRITABLE =
  'the key file can be changed by other users, so it is not used; make it private with chmod 600';

/**
 * The owner-only rule on an opened key file's `fstat`, or null when it holds:
 * a regular file, owned by the current user, with no permission at all for
 * the group or other users (mode 0600 or 0400). Root may hand a program its
 * key too, as Kubernetes does: a file of root's that its group may read, and
 * nobody else (mode 0640 or less). That holds for a program that runs as
 * root as well, since many containers do. Always null on Windows.
 */
export function privateFileProblem(st: fs.Stats): string | null {
  if (process.platform === 'win32') return null;
  if (!st.isFile()) return 'the key file is not a regular file';
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
  if (st.uid === 0) return st.mode & 0o037 ? KEY_FILE_FROM_ROOT : null;
  if (uid !== undefined && st.uid !== uid) return KEY_FILE_NOT_OWNED;
  if (st.mode & 0o022 || othersCanWrite(st)) return KEY_FILE_WRITABLE;
  if (st.mode & 0o077) return KEY_FILE_READABLE;
  return null;
}

/**
 * A key file named through a link, or through a link to a link: each one must
 * belong to the current user or root, so nobody else can point it at another
 * file. Null when they do, when `file` is not a link, and on Windows.
 */
export function linkOwnerProblem(file: string): string | null {
  if (process.platform === 'win32') return null;
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
  let at = file;
  try {
    // The system itself stops at 40 links.
    for (let hops = 0; hops < 255; hops++) {
      const st = fs.lstatSync(at);
      if (!st.isSymbolicLink()) return null;
      if (uid !== undefined && st.uid !== uid && st.uid !== 0) return KEY_FILE_LINK_NOT_OWNED;
      const to = fs.readlinkSync(at);
      // Joined as text: path.join would take "a/.." out before a link is followed.
      at = to.startsWith('/') ? to : `${path.dirname(at)}/${to}`;
    }
  } catch {
    // the open that follows reports it
  }
  return null;
}

/** Thrown by {@link readPrivateFile} when a file breaks the owner-only rule. */
export class PrivateFileError extends Error {}

/**
 * Read a private file (a key file, a token) under the owner-only rule. The
 * file is opened first, without blocking on a FIFO, and the rule is checked on
 * that open descriptor, so it cannot be swapped in between. A link is
 * followed when the link itself belongs to the current user or root. At most
 * `limit + 1` bytes are read. On Windows the file is read with no check.
 *
 * @throws PrivateFileError the file breaks the rule.
 * @throws NodeJS.ErrnoException it cannot be opened or read.
 */
export function readPrivateFile(file: string, limit: number): Buffer {
  const link = linkOwnerProblem(file);
  if (link) throw new PrivateFileError(link);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOCTTY ?? 0);
  const fd = fs.openSync(file, process.platform === 'win32' ? 'r' : flags);
  try {
    const problem = privateFileProblem(fs.fstatSync(fd));
    if (problem) throw new PrivateFileError(problem);
    const buffer = Buffer.alloc(limit + 1);
    let length = 0;
    while (length < buffer.length) {
      const got = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (got === 0) break;
      length += got;
    }
    return buffer.subarray(0, length);
  } finally {
    fs.closeSync(fd);
  }
}
