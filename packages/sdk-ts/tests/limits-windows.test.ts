/**
 * The limit file on Windows: who may change it is read from Windows, and
 * the core judges it (core/vouch-core/src/windows_acl.rs). The core reads an
 * access list from its bytes, so those cases run everywhere; the rest run on
 * Windows only.
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { FileLimitStore } from '../src';
import { limitsCall } from '../src/limits/store';
import { lookAndMake, powershell } from '../src/limits/windows-acl';

const USER = 'S-1-5-21-1-2-3-1001';
const EVERYONE = 'S-1-1-0';
const SYSTEM = 'S-1-5-18';
const ADMINISTRATORS = 'S-1-5-32-544';
const TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
const FULL = 0x001f_01ff;
const DELETE = 0x0001_0000;
const FILE_DELETE_CHILD = 0x0040;
const INHERIT_ONLY = 0x08;

type Ace = [kind: number, flags: number, rights: number, who: string];

/** A SID in its binary form. */
function sid(text: string): number[] {
  const parts = text.split('-').slice(1).map(BigInt);
  const bytes = [Number(parts[0]), parts.length - 2];
  for (let i = 5; i >= 0; i--) bytes.push(Number((parts[1] >> BigInt(8 * i)) & 0xffn));
  for (const part of parts.slice(2)) {
    const n = Number(part);
    bytes.push(n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff);
  }
  return bytes;
}

const u16 = (n: number): number[] => [n & 0xff, (n >>> 8) & 0xff];
const u32 = (n: number): number[] => [...u16(n & 0xffff), ...u16(n >>> 16)];

/** An access list with these entries. */
function list(entries: Ace[]): Uint8Array {
  const body: number[] = [];
  for (const [kind, flags, rights, who] of entries) {
    const whoBytes = sid(who);
    body.push(kind, flags, ...u16(8 + whoBytes.length), ...u32(rights), ...whoBytes);
  }
  return new Uint8Array([2, 0, ...u16(8 + body.length), ...u16(entries.length), 0, 0, ...body]);
}

/** A security descriptor in its self-relative binary form. */
function descriptor(owner: string, acl: Uint8Array | null, daclPresent = true): Uint8Array {
  const ownerBytes = sid(owner);
  const control = 0x8000 | (daclPresent ? 0x0004 : 0);
  const listAt = acl === null ? 0 : 20 + ownerBytes.length;
  const head = [1, 0, ...u16(control), ...u32(20), ...u32(0), ...u32(0), ...u32(listAt)];
  return new Uint8Array([...head, ...ownerBytes, ...(acl ?? [])]);
}

/** What the core says about one place on the way to the limit file. */
function problem(is: string, descriptorBytes: Uint8Array): string | null {
  const places = [{ path: 'C:\\l', is, descriptor: Buffer.from(descriptorBytes).toString('base64') }];
  return limitsCall<{ problem: string | null }>({ fn: 'limits.windowsCheck', user: USER, places }).problem;
}

const judged = (owner: string, entries: Ace[], is: string): string | null => problem(is, descriptor(owner, list(entries)));

describe('who may change the limit file on Windows', () => {
  it('runs PowerShell from the Windows folder, never from PATH', () => {
    const end = '\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
    expect(powershell({ SystemRoot: 'D:\\WINDOWS' })).toBe(`D:\\WINDOWS${end}`);
    expect(powershell({ SystemRoot: 'D:\\WINDOWS\\' })).toBe(`D:\\WINDOWS${end}`);
    for (const odd of [undefined, '', 'WINDOWS', '\\\\server\\share', 'C:\\a;b', 'C:\\%x%']) {
      expect(powershell({ SystemRoot: odd, PATH: 'C:\\evil' })).toBe(`C:\\Windows${end}`);
    }
    expect(powershell({ windir: 'E:\\other' })).toBe(`C:\\Windows${end}`);
  });

  it('lets only the user, the system and the Administrators change it', () => {
    const ours: Ace[] = [
      [0, 0, FULL, USER],
      [0, 0, FULL, SYSTEM],
      [0, 0, FULL, ADMINISTRATORS],
      [0, 0, 0x0012_0089, EVERYONE], // read only
    ];
    for (const owner of [USER, SYSTEM, ADMINISTRATORS]) expect(judged(owner, ours, 'file')).toBeNull();
    expect(judged(EVERYONE, ours, 'file')).toMatch(/owned by Everyone \(S-1-1-0\)/);
    for (const right of [0x2, 0x4, 0x1_0000, 0x4_0000, 0x4000_0000]) {
      expect(judged(USER, [[0, 0, right, EVERYONE]], 'file')).toContain(EVERYONE);
    }
    expect(problem('file', descriptor(USER, null))).toMatch(/no access list/);
    // A list that says it is longer than it is.
    expect(() => problem('file', descriptor(USER, new Uint8Array([2, 0, 99, 0, 1, 0, 0, 0])))).toThrow(/cannot be read/);
    expect(judged(USER, [[9, 0, FULL, EVERYONE]], 'file')).toMatch(/kind this check does not read/);
    // Denied, and handed down to new files only: neither gives anything.
    const nothing: Ace[] = [
      [1, 0, FULL, EVERYONE],
      [0, INHERIT_ONLY, FULL, EVERYONE],
    ];
    expect(judged(USER, nothing, 'file')).toBeNull();
  });

  it('lets others add to a folder above, never rename in it', () => {
    const add: Ace[] = [[0, 0, 0x6, EVERYONE]];
    expect(judged(TRUSTED_INSTALLER, add, 'above')).toBeNull();
    expect(judged(TRUSTED_INSTALLER, add, 'folder')).not.toBeNull();
    expect(judged(USER, add, 'folder')).not.toBeNull();
    const remove: Ace[] = [[0, 0, DELETE, EVERYONE]];
    expect(judged(USER, remove, 'above')).not.toBeNull();
    const app: Ace[] = [[0, 0, FULL, 'S-1-15-3-1024-5']];
    expect(judged(USER, app, 'above')).toBeNull();
    expect(judged(USER, app, 'file')).not.toBeNull();
    expect(judged(USER, remove, 'root')).toBeNull();
    expect(judged(USER, [[0, 0, FILE_DELETE_CHILD, EVERYONE]], 'root')).not.toBeNull();
  });

  // Adding a folder is adding to the folder, and what the folder hands down
  // to new files, such as the lock file, counts too.
  it('refuses a folder others may add to, or that hands their rights down', () => {
    const OI_IO = 0x01 | INHERIT_ONLY;
    expect(judged(USER, [[0, 0, 0x4, EVERYONE]], 'folder')).toContain('Everyone (S-1-1-0)');
    const handed: Ace[] = [[0, OI_IO, 0x0013_01bf, 'S-1-5-32-545']];
    expect(judged(USER, handed, 'folder')).toContain('Users (S-1-5-32-545)');
    expect(judged(USER, [[0, 0x02 | INHERIT_ONLY, FULL, EVERYONE]], 'folder')).not.toBeNull();
    // Read only, the creator, or the trusted: nothing to fear.
    const fine: Ace[] = [
      [0, OI_IO, 0x0012_0089, EVERYONE],
      [0, OI_IO, FULL, 'S-1-3-0'],
      [0, 0x03, FULL, USER],
      [0, OI_IO, FULL, SYSTEM],
    ];
    expect(judged(USER, fine, 'folder')).toBeNull();
    // Above the folder, what is handed down is judged where it lands.
    expect(judged(USER, handed, 'above')).toBeNull();
    expect(judged(USER, [[9, OI_IO, FULL, EVERYONE]], 'folder')).toMatch(/kind this check does not read/);
    expect(judged(USER, handed, 'folder')).toContain('/remove:g "*S-1-5-32-545"');
  });

  it('names who to remove, and the owner to change, in the fix', () => {
    const command = judged(EVERYONE, [[0, 0, FULL, EVERYONE]], 'file');
    expect(command).toContain('/setowner');
    expect(command).toContain(`/remove:g "*${EVERYONE}"`);
    expect(problem('folder', descriptor(USER, null))).toContain(
      `icacls "C:\\l" /inheritance:r /grant:r "*${USER}:(OI)(CI)F". Or: In Command Prompt run: mkdir "%LOCALAPPDATA%\\limits"`,
    );
  });

  it('refuses a security descriptor it cannot read', () => {
    const acl = list([[0, 0, FULL, USER]]);
    expect(problem('file', descriptor(USER, acl))).toBeNull();
    // A list that is there but null, and none at all: anyone may do anything.
    expect(problem('file', descriptor(USER, null))).toMatch(/no access list/);
    expect(problem('file', descriptor(USER, acl, false))).toMatch(/no access list/);
    // Not self-relative, cut short, or with no owner: not one to read.
    const absolute = descriptor(USER, acl);
    absolute[3] = 0;
    const noOwner = descriptor(USER, acl);
    noOwner.set(u32(0), 4);
    for (const bytes of [absolute, noOwner, descriptor(USER, acl).subarray(0, 30)]) {
      expect(() => problem('file', bytes)).toThrow(/cannot be read/);
    }
  });
});

const onWindows = process.platform === 'win32';

/** Change who may use `path`, with the `icacls` that comes with Windows. */
function icacls(path: string, ...args: string[]): void {
  execFileSync('icacls', [path, ...args], { stdio: 'pipe' });
}

/** A new folder of this user's own, in the user's temporary folder. */
const ownFolder = (): string => mkdtempSync(join(tmpdir(), 'vouch-limit-'));

describe.runIf(onWindows)('the limit file on Windows', () => {
  it('keeps a record for this user alone, whatever the folder hands down', () => {
    const folder = ownFolder();
    // The folder hands this entry down to new files, unless they refuse it.
    icacls(folder, '/grant', `*${EVERYONE}:(OI)(IO)R`);
    const path = join(folder, 'limits.json');
    expect(new FileLimitStore(path).read('k')).toBeNull();
    expect(new FileLimitStore(path).swap('k', null, 'one', null)).toBe(true);
    expect(new FileLimitStore(path).swap('k', null, 'two', null)).toBe(false);
    expect(new FileLimitStore(path).swap('k', 'one', 'two', null)).toBe(true);
    expect(new FileLimitStore(path).read('k')).toBe('two');
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ k: 'two', 'vouch:file': expect.any(String) });
    // One entry, for this user.
    const script =
      `(Get-Acl -LiteralPath '${path}').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])` +
      ' | ForEach-Object { "$($_.IdentityReference.Value) $($_.AccessControlType)" }';
    const said = execFileSync(powershell(), ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8' });
    expect(said.trim()).toBe(`${lookAndMake([]).user} Allow`);
  });

  it('refuses a file everyone may write, and names the fix', () => {
    const path = join(ownFolder(), 'limits.json');
    expect(new FileLimitStore(path).swap('k', null, 'one', null)).toBe(true);
    icacls(path, '/grant', `*${EVERYONE}:W`);
    expect(() => new FileLimitStore(path).read('k')).toThrow(/S-1-1-0.*icacls/);
    expect(() => new FileLimitStore(path).swap('k', 'one', 'two', null)).toThrow(/S-1-1-0/);
    // The fix the refusal names.
    icacls(path, '/remove:g', `*${EVERYONE}`);
    expect(new FileLimitStore(path).read('k')).toBe('one');
  });

  it('refuses a folder, or one above it, that everyone may change', () => {
    const top = ownFolder();
    const folder = join(top, 'mine');
    mkdirSync(folder);
    const path = join(folder, 'limits.json');
    expect(new FileLimitStore(path).swap('k', null, 'one', null)).toBe(true);
    for (const [changed, said] of [
      [folder, /folder of the limit file/],
      [top, /above the limit file/],
    ] as const) {
      icacls(changed, '/grant', `*${EVERYONE}:F`);
      expect(() => new FileLimitStore(path).read('k')).toThrow(said);
      expect(() => new FileLimitStore(path).swap('k', 'one', 'two', null)).toThrow(said);
      icacls(changed, '/remove:g', `*${EVERYONE}`);
      expect(new FileLimitStore(path).read('k')).toBe('one');
    }
  });

  // Adding a folder is adding to the folder, and a new file, such as the lock
  // file every language takes, gets what the folder hands down.
  it('refuses a folder others may add to, or that hands them rights', () => {
    const folder = ownFolder();
    const path = join(folder, 'limits.json');
    expect(new FileLimitStore(path).swap('k', null, 'one', null)).toBe(true);
    for (const grant of ['(AD)', '(OI)(IO)M', '(CI)(IO)F']) {
      icacls(folder, '/grant', `*${EVERYONE}:${grant}`);
      expect(() => new FileLimitStore(path).read('k')).toThrow(/Everyone \(S-1-1-0\).*icacls/);
      icacls(folder, '/remove:g', `*${EVERYONE}`);
      expect(new FileLimitStore(path).read('k')).toBe('one');
    }
  });

  // Windows' own files belong to TrustedInstaller, so one of them stands for
  // a file another user made: giving a file away takes rights a test does not have.
  it('refuses a file owned by someone else', () => {
    const path = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'kernel32.dll');
    expect(() => new FileLimitStore(path).read('k')).toThrow(/owned by S-1-5-80-/);
  });
});
