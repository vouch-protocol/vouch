/** Reading a file that may be swapped for something else while a program runs. */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/** `file` in full, with a leading `~` as the user's home folder. */
export function fullPath(file: string): string {
  return path.resolve(file === '~' || file.startsWith('~/') ? os.homedir() + file.slice(1) : file);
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

/** Vouch Protocol's own folder: `$VOUCH_DIR`, default `~/.vouch`. */
export function vouchDir(env: Record<string, string | undefined> = process.env): string {
  const value = (env.VOUCH_DIR ?? '').trim();
  // The home folder as Python and Go see it: Windows has it in USERPROFILE.
  const home = (process.platform === 'win32' ? env.USERPROFILE : env.HOME) || os.homedir();
  if (!value) return path.join(home, '.vouch');
  return value.startsWith('~') ? path.join(home, value.slice(1)) : value;
}

/** A file name as a POSIX shell reads it. */
export const shellQuote = (text: string): string =>
  /^[A-Za-z0-9_@%+=:,./-]+$/.test(text) ? text : `'${text.replace(/'/g, `'"'"'`)}'`;
