/**
 * Whose the links to a private file are. Its own module, with the file system
 * passed in, because the sidecar client runs in a browser too.
 */

type Files = Pick<typeof import('fs'), 'lstatSync' | 'readlinkSync'>;

/**
 * True when `file` is reached through a link that belongs to a user other
 * than `uid` and root: whoever owns a link can point it at another file. A
 * link that leads to a link is followed. False when `uid` is not known.
 */
export function throughForeignLink(fs: Files, file: string, uid: number | undefined): boolean {
  let at = file.replace(/\/+$/, '') || file; // "link/" is looked at as what it leads to
  try {
    // The system itself stops at 40 links.
    for (let hops = 0; hops < 255; hops++) {
      const st = fs.lstatSync(at);
      if (!st.isSymbolicLink()) return false;
      if (uid !== undefined && st.uid !== uid && st.uid !== 0) return true;
      const to = fs.readlinkSync(at);
      // Joined as text: path.join would take "a/.." out before a link is followed.
      at = to.startsWith('/') ? to : at.slice(0, at.lastIndexOf('/') + 1) + to;
    }
  } catch {
    // the open that follows reports it
  }
  return false;
}
