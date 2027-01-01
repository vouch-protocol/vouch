/**
 * Paths as the system reads them: a link is followed before the `..` after it.
 * With `current` a link to `/srv/app/release`, `current/../policy.json` is
 * `/srv/app/policy.json`. `path.resolve`, `path.join` and the JavaScript
 * `fs.realpathSync` work on the text alone, so they would name the file next to
 * the link. (On Windows the system works on the text alone too, and so does
 * this module.)
 */
import * as fs from 'fs';
import * as path from 'path';

const goesUp = (file: string): boolean => file.split('/').includes('..');

/**
 * `file` from the root, for one that is read again later. A `..` after a folder
 * stays, so when that folder is a link and leads elsewhere, so does this.
 */
export function pathAsWritten(file: string): string {
  if (path.sep !== '/') return path.resolve(file);
  const parts = file.split('/').filter((part) => part !== '' && part !== '.');
  if (file.startsWith('/')) return `/${parts.join('/')}`;
  // The folder this runs in is named by its real path, so what is above it is known.
  let from = process.cwd();
  while (parts[0] === '..') {
    parts.shift();
    from = path.dirname(from);
  }
  return parts.length ? joinPosix(from, parts.join('/')) : from;
}

/**
 * The same file by a path from the root with no `..` in it, for what a person
 * reads, for a setting, and to find what lies next to it. It is what
 * `path.resolve` gives whenever that names the same file.
 *
 * It names the file a link leads to now. When the link is later pointed
 * elsewhere, this still names the old file, so for a file read again later use
 * `pathAsWritten`.
 *
 * A path through a folder that is not there keeps its `..`: the system finds
 * nothing at it, and must not find another file instead.
 */
export function pathAsFound(file: string): string {
  const whole = pathAsWritten(file);
  if (path.sep !== '/' || !goesUp(whole)) return whole;
  let [folder, name] = splitPosix(whole);
  if (name === '..') [folder, name] = [whole, ''];
  try {
    if (!fs.statSync(folder).isDirectory()) return whole;
  } catch {
    return whole;
  }
  const short = path.resolve(whole);
  const real = realPath(folder);
  return realPath(name ? path.dirname(short) : short) === real ? short : path.join(real, name);
}

/**
 * `name` inside the folder `dir`, joined as Python's `os.path.join` joins
 * them. Nothing is tidied: "link/../keys" stays as written, so the operating
 * system follows the link before it applies "..", as it does for Python.
 */
export function inFolder(dir: string, name: string): string {
  if (path.sep !== '/') return path.join(dir, name);
  return joinPosix(dir, name);
}

/** Python's `posixpath.join` for two parts. */
function joinPosix(a: string, b: string): string {
  if (b.startsWith('/')) return b;
  if (a === '' || a.endsWith('/')) return a + b;
  return `${a}/${b}`;
}

/** Python's `posixpath.split`. */
function splitPosix(p: string): [string, string] {
  const at = p.lastIndexOf('/') + 1;
  let head = p.slice(0, at);
  const tail = p.slice(at);
  if (head && head !== '/'.repeat(head.length)) head = head.replace(/\/+$/, '');
  return [head, tail];
}

/**
 * Python's `posixpath._joinrealpath` (not strict): the parts of `rest` are
 * added to `start` one at a time, each link is followed where it is met, and
 * ".." then takes away the last part of what was found. A part that cannot be
 * looked at is kept as written. A loop of links stops the walk, and the rest
 * is kept as written; the second value is then false.
 */
function joinRealpath(start: string, rest: string, seen: Map<string, string | null>): [string, boolean] {
  let found = start;
  let remaining = rest;
  if (remaining.startsWith('/')) {
    remaining = remaining.slice(1);
    found = '/';
  }
  while (remaining) {
    const slash = remaining.indexOf('/');
    const name = slash >= 0 ? remaining.slice(0, slash) : remaining;
    remaining = slash >= 0 ? remaining.slice(slash + 1) : '';
    if (!name || name === '.') continue;
    if (name === '..') {
      if (found) {
        const [head, tail] = splitPosix(found);
        found = tail === '..' ? joinPosix(joinPosix(head, '..'), '..') : head;
      } else {
        found = '..';
      }
      continue;
    }
    const next = joinPosix(found, name);
    let target: string | undefined;
    try {
      if (fs.lstatSync(next).isSymbolicLink()) target = fs.readlinkSync(next);
    } catch {
      // kept as written
    }
    if (target === undefined) {
      found = next;
      continue;
    }
    if (seen.has(next)) {
      const known = seen.get(next);
      if (known !== null && known !== undefined) {
        found = known;
        continue;
      }
      return [joinPosix(next, remaining), false];
    }
    seen.set(next, null);
    const [linked, ok] = joinRealpath(found, target, seen);
    if (!ok) return [joinPosix(linked, remaining), false];
    found = linked;
    seen.set(next, found);
  }
  return [found, true];
}

/**
 * The real path of `p`, the way Python's `os.path.realpath` finds it: each
 * link is followed before the ".." after it applies, and parts that do not
 * exist yet are kept as written.
 */
export function realPath(p: string): string {
  if (path.sep !== '/') {
    try {
      return fs.realpathSync.native(p);
    } catch {
      const parent = path.dirname(path.resolve(p));
      if (parent === path.resolve(p)) return parent;
      return path.join(realPath(parent), path.basename(p));
    }
  }
  // Python's abspath: made absolute, then tidied.
  return path.resolve(joinRealpath('', p, new Map())[0]);
}

/**
 * What follows `name` in the file name `found`, or undefined. On a Mac and on
 * Windows `Limits.json` and `limits.json` are one file, so the case of `name`
 * does not count there. What follows it is given as it is: the programs write
 * it themselves, always in small letters, so a file whose random digits are
 * capitals is not one of theirs and stays, on every system.
 */
export function nameAfter(found: string, name: string): string | undefined {
  const oneCase = process.platform === 'darwin' || process.platform === 'win32';
  const [whole, start] = oneCase ? [found.toLowerCase(), name.toLowerCase()] : [found, name];
  return whole.startsWith(start) ? found.slice(found.length - (whole.length - start.length)) : undefined;
}
