/**
 * Who may change the limit file on Windows, asked of Windows itself.
 *
 * File modes such as 0o600 do nothing on Windows. What decides is the owner
 * and the access list. Node cannot read them, so Windows PowerShell, which
 * comes with Windows, does, and makes a new file whose list names this user
 * alone. The core judges what it says (the rule `limits.windowsCheck`), so
 * this SDK and the others share one file under one rule.
 */

import { nodeBuiltin } from '../node-builtin';

/** What Windows said about the paths it was asked about. */
export interface Looked {
  /** The SID of the user this process runs as. */
  user: string;
  /** For each path, in order: its security descriptor in base64, or the name of the error that stopped the look. */
  found: ({ descriptor: string } | { error: string })[];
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
 * security descriptor as bytes, which the core reads.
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
    return line.startsWith('ok ') ? { descriptor: line.slice(3) } : { error: line.replace(/^error /, '') };
  });
  if (make !== undefined && said[expected - 1] !== 'made') {
    throw new Error(`cannot write the limit file: ${said[expected - 1].replace(/^error /, '')}`);
  }
  return { user, found };
}
