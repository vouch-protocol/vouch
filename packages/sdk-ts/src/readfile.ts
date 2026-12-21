/** Reading a file that may be swapped for something else while a program runs. */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/** `file` in full, with a leading `~` as the user's home folder. */
export function fullPath(file: string): string {
  return path.resolve(file === '~' || file.startsWith('~/') ? os.homedir() + file.slice(1) : file);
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
    const parts: Buffer[] = [];
    for (let left = limit + 1; left > 0; ) {
      const part = Buffer.alloc(Math.min(left, 64 * 1024));
      const read = fs.readSync(fd, part, 0, part.length, null);
      if (read === 0) break;
      parts.push(part.subarray(0, read));
      left -= read;
    }
    return Buffer.concat(parts);
  } finally {
    fs.closeSync(fd);
  }
}
