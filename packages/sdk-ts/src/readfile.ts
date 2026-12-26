/** Reading a file that may be swapped for something else while a program runs. */
import * as fs from 'fs';
import * as os from 'os';

import { inFolder } from './paths';

/**
 * `file` with a leading `~` read the way Python's `os.path.expanduser` and the
 * Go SDK read it: `~` and `~/` are the home folder (`home`), and `~name/` is
 * that user's home folder. What follows the home folder stays inside it, as in
 * Python: `~//key` is the home folder's `key`. On Windows, `~\key` is the same.
 * Give the result to `pathAsFound` or `pathAsWritten` from `./paths`. Node can look up
 * only the user it runs as, so `~name/` for anyone else is refused.
 *
 * @param setting what `file` is, for the message, such as `VOUCH_KEY`
 * @throws Error `file` names the home folder of another user
 */
export function expandHome(file: string, home: string = os.homedir(), setting?: string): string {
  if (!file.startsWith('~')) return file;
  // Windows also takes a backslash between folders.
  const between = process.platform === 'win32' ? /[/\\]+/ : /\/+/;
  const at = file.search(between);
  const name = at < 0 ? file.slice(1) : file.slice(1, at);
  const rest = at < 0 ? '' : file.slice(at).replace(between, '');
  let base = home;
  if (name) {
    let me: os.UserInfo<string> | undefined;
    try {
      me = os.userInfo();
    } catch {
      me = undefined;
    }
    if (me === undefined || name !== me.username || !me.homedir) {
      throw new Error(
        `${setting === undefined ? file : `${setting}=${file}`} names the home folder of ${name}, which this SDK ` +
          `cannot look up; set ${setting ?? 'it'} to the full path`,
      );
    }
    base = me.homedir;
  }
  return rest ? inFolder(base, rest) : base;
}

/** What `read` gives once it gives the same twice: the owner of a file may be writing it at this moment. */
export function settled(read: () => Buffer): Buffer {
  let text = read();
  for (let i = 0; i < 50; i += 1) {
    const again = read();
    if (again.equals(text)) break;
    text = again;
  }
  return text;
}

/**
 * What `file` holds, at most `limit` + 1 bytes of it. A pipe would keep the
 * caller waiting, and a device never ends. So it is opened without waiting,
 * then looked at, and only a plain file is read.
 *
 * @throws Error it cannot be opened, or it is not a file
 */
export function readRegularFile(file: string, limit: number): Buffer {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error('it is not a file');
    return settled(() => {
      const text = Buffer.alloc(Math.min(fs.fstatSync(fd).size, limit) + 1);
      return text.subarray(0, fs.readSync(fd, text, 0, text.length, 0));
    });
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Vouch Protocol's own folder: `$VOUCH_DIR`, default `~/.vouch`. A leading `~`
 * is read by {@link expandHome}.
 *
 * @throws Error `$VOUCH_DIR` names another user's home folder
 */
export function vouchDir(env: Record<string, string | undefined> = process.env): string {
  const value = (env.VOUCH_DIR ?? '').trim();
  // The home folder as Python and Go see it: Windows has it in USERPROFILE.
  const home = (process.platform === 'win32' ? env.USERPROFILE : env.HOME) || os.homedir();
  if (!value) return inFolder(home, '.vouch');
  return expandHome(value, home, 'VOUCH_DIR');
}

/** A file name as a POSIX shell reads it. */
export const shellQuote = (text: string): string =>
  /^[A-Za-z0-9_@%+=:,./-]+$/.test(text) ? text : `'${text.replace(/'/g, `'"'"'`)}'`;
