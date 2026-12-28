/**
 * Who may change the limit file on Windows, read the way the Rust core reads
 * it (core/vouch-core/src/windows_acl.rs), so this SDK and the others share
 * one file under one rule.
 *
 * File modes such as 0o600 do nothing on Windows. What decides is the access
 * list (DACL): entries that each name a user or group by its SID, a string
 * like `S-1-5-21-...`, and what it may do. The owner, and everyone the list
 * lets write, must be the current user, the system or the Administrators.
 * Both can take any file anyway, as root can on Linux.
 *
 * Node cannot read an access list, so Windows PowerShell, which comes with
 * Windows, reads them, and makes a new file whose list names this user
 * alone. Reading a list is plain TypeScript over its bytes, so it is tested
 * on every system.
 */

import { nodeBuiltin } from '../node-builtin';

const SYSTEM = 'S-1-5-18';
const ADMINISTRATORS = 'S-1-5-32-544';
/** An entry that applies to whoever owns the file. */
const OWNER_RIGHTS = 'S-1-3-4';
/** Owns Windows' own folders, the root of the system drive among them. Trusted only in folders above the file. */
const TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';

const ACCESS_ALLOWED = 0;
const ACCESS_DENIED = [1, 6, 10, 12];
/** The entry is handed down to files, or to folders, made inside a folder. */
const OBJECT_INHERIT = 0x01;
const CONTAINER_INHERIT = 0x02;
/** The entry applies only to what is made inside a folder, not to it. */
const INHERIT_ONLY = 0x08;
/** In an entry handed down, it stands for whoever makes the new file. */
const CREATOR_OWNER = 'S-1-3-0';

const FILE_WRITE_DATA = 0x0002; // on a folder: add a file
const FILE_APPEND_DATA = 0x0004; // on a folder: add a folder
const FILE_WRITE_EA = 0x0010;
const FILE_DELETE_CHILD = 0x0040;
const FILE_WRITE_ATTRIBUTES = 0x0100;
const DELETE = 0x0001_0000;
/** Ways to give oneself any right: WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED, GENERIC_ALL. */
const TAKE_OVER = 0x0004_0000 | 0x0008_0000 | 0x0200_0000 | 0x1000_0000;
const GENERIC_WRITE = 0x4000_0000;

/**
 * What only trusted users may hold: `file` to change, replace, delete or
 * re-permission the file; `folder` to add or delete files or folders in its
 * folder, or delete the folder (what the folder hands down to the files made
 * in it, the lock file among them, counts as `file`); `above` to rename a folder above it, or what is in one
 * (adding to it is allowed); `root` the same for the root of a drive, which
 * cannot be renamed.
 */
export type Rights = 'file' | 'folder' | 'above' | 'root';

function mask(rights: Rights): number {
  switch (rights) {
    case 'file':
      return (
        FILE_WRITE_DATA |
        FILE_APPEND_DATA |
        FILE_WRITE_EA |
        FILE_DELETE_CHILD |
        FILE_WRITE_ATTRIBUTES |
        DELETE |
        TAKE_OVER |
        GENERIC_WRITE
      );
    case 'folder':
      return FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE | TAKE_OVER | GENERIC_WRITE;
    case 'above':
      return FILE_DELETE_CHILD | DELETE | TAKE_OVER;
    case 'root':
      return FILE_DELETE_CHILD | TAKE_OVER;
  }
}

function trusts(rights: Rights, sid: string, user: string): boolean {
  // Above the folder, Windows itself puts entries for sandboxed apps
  // (`S-1-15-...`), on `AppData\Local` for one. Such an entry never lets
  // another user in: it only says what an app may do for a user who already may.
  const above = rights === 'above' || rights === 'root';
  return (
    sid === user ||
    sid === SYSTEM ||
    sid === ADMINISTRATORS ||
    (above && (sid === TRUSTED_INSTALLER || sid.startsWith('S-1-15-')))
  );
}

/** A binary SID in its `S-1-...` form, or null for bytes that are not a whole one. */
export function sidString(data: Uint8Array): string | null {
  if (data.length < 8) return null;
  const count = data[1];
  if (data.length < 8 + 4 * count) return null;
  let authority = 0n;
  for (const b of data.subarray(2, 8)) authority = (authority << 8n) | BigInt(b);
  let text = `S-${data[0]}-${authority}`;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  for (let i = 0; i < count; i++) text += `-${view.getUint32(8 + 4 * i, true)}`;
  return text;
}

/** One entry of an access list. `rights` and `sid` are read for the allowed and denied kinds only. */
interface Entry {
  kind: number;
  flags: number;
  rights: number;
  sid: string;
}

/** The entries of an access list, or null for bytes that are not a whole one. */
function entries(list: Uint8Array): Entry[] | null {
  if (list.length < 8) return null;
  const view = new DataView(list.buffer, list.byteOffset, list.byteLength);
  const size = view.getUint16(2, true);
  const count = view.getUint16(4, true);
  if (size > list.length || size < 8) return null;
  const found: Entry[] = [];
  let at = 8;
  for (let i = 0; i < count; i++) {
    if (at + 4 > size) return null;
    const [kind, flags] = [list[at], list[at + 1]];
    const length = view.getUint16(at + 2, true);
    if (length < 4 || at + length > size) return null;
    let [rights, sid] = [0, ''];
    if (kind === ACCESS_ALLOWED || kind === 1) {
      if (length < 8) return null;
      rights = view.getUint32(at + 4, true);
      const who = sidString(list.subarray(at + 8, at + length));
      if (who === null) return null;
      sid = who;
    }
    found.push({ kind, flags, rights, sid });
    at += length;
  }
  return found;
}

/**
 * Whether a folder's entry is handed down to what is made in it. Only the
 * limit file's folder is judged for that: a file made there, such as the lock
 * file, gets those entries.
 */
function handedDown(entry: Entry, rights: Rights): boolean {
  return rights === 'folder' && (entry.flags & (OBJECT_INHERIT | CONTAINER_INHERIT)) !== 0;
}

/** Whether the entry gives any of `rights`, to the folder or file itself or to what the folder hands it down to. */
function gives(entry: Entry, rights: Rights): boolean {
  const here = (entry.flags & INHERIT_ONLY) === 0 && (entry.rights & mask(rights)) !== 0;
  // Whoever makes a file there gets the creator's entries, and only the trusted may make one.
  const made = handedDown(entry, rights) && entry.sid !== CREATOR_OWNER && (entry.rights & mask('file')) !== 0;
  return here || made;
}

/** Who besides the trusted the list gives any of `rights`. */
function others(found: Entry[], user: string, rights: Rights): string[] {
  const who = found
    .filter((e) => e.kind === ACCESS_ALLOWED && gives(e, rights))
    .filter((e) => e.sid !== OWNER_RIGHTS && !trusts(rights, e.sid, user))
    .map((e) => e.sid);
  return [...new Set(who)].sort();
}

/**
 * Why someone who is not trusted could use `rights`, or null. `list` is null
 * when there is no access list: then anyone may do anything. The owner can
 * always rewrite the list, so it has to be trusted too. An entry that cannot
 * be read counts against it.
 */
export function judge(owner: string, list: Uint8Array | null, user: string, rights: Rights): string | null {
  if (!trusts(rights, owner, user)) return `it is owned by ${owner}`;
  if (list === null) return 'it has no access list, so everyone can change it';
  const found = entries(list);
  if (found === null) return 'its access list cannot be read';
  const unknown = found.find(
    (e) =>
      e.kind !== ACCESS_ALLOWED &&
      !ACCESS_DENIED.includes(e.kind) &&
      ((e.flags & INHERIT_ONLY) === 0 || handedDown(e, rights))
  );
  if (unknown) return `its access list has an entry of a kind this check does not read (${unknown.kind})`;
  const who = others(found, user, rights);
  return who.length > 0 ? `other users or groups can change it: ${who.map(named).join(', ')}` : null;
}

/** The names Windows gives the groups every Windows has. */
const NAMES: Record<string, string> = {
  'S-1-1-0': 'Everyone',
  'S-1-5-11': 'Authenticated Users',
  'S-1-5-32-545': 'Users',
  'S-1-5-32-546': 'Guests',
  'S-1-5-4': 'Interactive',
  'S-1-5-7': 'Anonymous',
  'S-1-3-0': 'Creator Owner',
  'S-1-3-1': 'Creator Group',
};

/** A SID with its name, such as `Everyone (S-1-1-0)`, as the core shows it. Other SIDs are shown as they are. */
function named(sid: string): string {
  return Object.prototype.hasOwnProperty.call(NAMES, sid) ? `${NAMES[sid]} (${sid})` : sid;
}

/** The `icacls` commands that leave `path` to `user`. They name users by SID, so they work in Command Prompt and PowerShell. */
export function fix(path: string, user: string, owner: string, list: Uint8Array | null, rights: Rights): string {
  const inherit = rights === 'file' ? '' : '(OI)(CI)';
  let command = `icacls "${path}" /inheritance:r /grant:r "*${user}:${inherit}F"`;
  const who = others((list && entries(list)) ?? [], user, rights);
  if (who.length > 0) command += ' /remove:g' + who.map((sid) => ` "*${sid}"`).join('');
  if (!trusts(rights, owner, user)) {
    command = `icacls "${path}" /setowner "*${user}" (as an administrator), then ${command}`;
  }
  return command;
}

/** Everyone the list allows anything (for tests). */
export function allowed(list: Uint8Array): string[] {
  return (entries(list) ?? []).filter((e) => e.kind === ACCESS_ALLOWED).map((e) => e.sid);
}

/** Who owns a file or folder, and its access list (null when it has none). */
export interface Security {
  owner: string;
  list: Uint8Array | null;
}

/**
 * The owner and access list in a security descriptor in its self-relative
 * binary form (what `GetSecurityDescriptorBinaryForm` gives), or null for
 * bytes that are not a whole one.
 */
export function parseDescriptor(bytes: Uint8Array): Security | null {
  if (bytes.length < 20) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const control = view.getUint16(2, true);
  const SELF_RELATIVE = 0x8000;
  const DACL_PRESENT = 0x0004;
  if ((control & SELF_RELATIVE) === 0) return null;
  const ownerAt = view.getUint32(4, true);
  const listAt = view.getUint32(16, true);
  if (ownerAt === 0 || ownerAt + 8 > bytes.length) return null;
  const owner = sidString(bytes.subarray(ownerAt, ownerAt + 8 + 4 * bytes[ownerAt + 1]));
  if (owner === null) return null;
  // No list, or one that is there but null: anyone may do anything.
  if ((control & DACL_PRESENT) === 0 || listAt === 0) return { owner, list: null };
  if (listAt + 8 > bytes.length) return null;
  const size = view.getUint16(listAt + 2, true);
  if (listAt + size > bytes.length) return null;
  return { owner, list: bytes.slice(listAt, listAt + size) };
}

/** What Windows said about the paths it was asked about. */
export interface Looked {
  /** The SID of the user this process runs as. */
  user: string;
  /** For each path, in order: its owner and list, or the name of the error that stopped the look. */
  found: (Security | { error: string })[];
}

/** Text PowerShell reads back as itself, whatever is in it. */
function literal(text: string): string {
  return `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(text, 'utf8').toString('base64')}'))`;
}

/**
 * Windows PowerShell by its full path, from the Windows folder, never looked up
 * on PATH: a program of the same name earlier on PATH is never run. A
 * SystemRoot that is not a plain folder on a drive counts as missing.
 */
export function powershell(env: NodeJS.ProcessEnv = process.env): string {
  const given = env.SystemRoot ?? '';
  const root = /^[A-Za-z]:\\[^"*?<>|;%]*$/.test(given) ? given.replace(/\\+$/, '') : 'C:\\Windows';
  return `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
}

/**
 * Ask Windows who owns each of `paths` and who may change it, and make the
 * file `make` (when given) with an access list that names this user alone. The
 * list is set as the file is made, so there is no moment when someone else
 * could open it. One run of PowerShell does it all.
 *
 * Why PowerShell: Node has no call that reads a file's owner or access list
 * (`fs.stat` gives 0 for the owner on Windows), and a native add-on would be a
 * new dependency. `icacls` prints the list in the system's own language and
 * leaves out the owner. PowerShell ships with Windows and hands back the
 * security descriptor as bytes, which the checks above read the core's way.
 * It is started with -NoProfile and -NonInteractive, so no profile script runs.
 */
export function lookAndMake(paths: string[], make?: string): Looked {
  const lines = [
    "$ErrorActionPreference = 'Stop'",
    "$ProgressPreference = 'SilentlyContinue'",
    '$user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
    '"user $user"',
    `foreach ($p in @(${paths.map(literal).join(', ')})) {`,
    '  try {',
    '    $sd = (Get-Acl -LiteralPath $p).GetSecurityDescriptorBinaryForm()',
    '    "ok " + [Convert]::ToBase64String($sd)',
    '  } catch { "error " + $_.Exception.GetType().Name }',
    '}',
  ];
  if (make !== undefined) {
    lines.push(
      'try {',
      '  $rule = New-Object Security.AccessControl.FileSecurity',
      // P: take no entries from the folder. FA: all access.
      '  $rule.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;$user)")',
      `  $made = New-Object IO.FileStream(${literal(make)}, [IO.FileMode]::CreateNew,` +
        ' [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None, 4096,' +
        ' [IO.FileOptions]::None, $rule)',
      '  $made.Close()',
      '  "made"',
      '} catch { "error " + $_.Exception.GetType().Name }'
    );
  }
  const script = Buffer.from(lines.join('\n'), 'utf16le').toString('base64');
  const childProcess = nodeBuiltin('node:child_process') as typeof import('node:child_process');
  const ran = childProcess.spawnSync(
    powershell(),
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', script],
    {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 60_000,
      maxBuffer: 16 * 1024 * 1024,
    }
  );
  const said = String(ran.stdout ?? '')
    .split(/\r?\n/)
    .filter((line) => line !== '');
  const user = said[0]?.startsWith('user S-') ? said[0].slice(5) : null;
  const expected = 1 + paths.length + (make === undefined ? 0 : 1);
  if (ran.error || ran.status !== 0 || user === null || said.length !== expected) {
    const why = ran.error ? ((ran.error as NodeJS.ErrnoException).code ?? ran.error.message) : `exit ${ran.status}`;
    throw new Error(`cannot ask Windows who may change the limit file: PowerShell did not answer (${why})`);
  }
  const found = said.slice(1, 1 + paths.length).map((line) => {
    if (!line.startsWith('ok ')) return { error: line.replace(/^error /, '') };
    const security = parseDescriptor(new Uint8Array(Buffer.from(line.slice(3), 'base64')));
    return security ?? { error: 'an unreadable security descriptor' };
  });
  if (make !== undefined && said[expected - 1] !== 'made') {
    throw new Error(`cannot write the limit file: ${said[expected - 1].replace(/^error /, '')}`);
  }
  return { user, found };
}
