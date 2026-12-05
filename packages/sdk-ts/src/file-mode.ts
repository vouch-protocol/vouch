/**
 * Who else can change a file: the rule the policy file and the key file share.
 */
import * as fs from 'fs';

/**
 * True when a user other than the file's owner (and root) can change it.
 * Group write is allowed only on the owner's own private group.
 */
export function othersCanWrite(st: fs.Stats): boolean {
  if (process.platform === 'win32') return false;
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
  if (uid !== undefined && st.uid !== uid && st.uid !== 0) return true;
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
