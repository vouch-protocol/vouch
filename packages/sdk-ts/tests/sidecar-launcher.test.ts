/**
 * vouch-sidecar-ts finds the Go sidecar binary and runs it with the flags it
 * was given; with no binary it says how to get one.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import {
  BINARY_ENV,
  BinaryNotFoundError,
  INSTALL_HELP,
  findSidecarBinary,
  runSidecar,
} from '../src/sidecar/launcher';

function fakeBinary(dir: string, body: string): string {
  const file = path.join(dir, 'vouch-sidecar');
  fs.writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  return file;
}

describe.skipIf(process.platform === 'win32')('vouch-sidecar-ts launcher', () => {
  it('uses VOUCH_SIDECAR_BIN, then the PATH, then where go install puts it', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vsl-'));
    const named = fakeBinary(dir, 'exit 0');
    expect(findSidecarBinary({ [BINARY_ENV]: named, PATH: '' })).toBe(named);
    expect(findSidecarBinary({ PATH: dir, HOME: '/nonexistent' })).toBe(named);
    const gobin = fs.mkdtempSync(path.join(os.tmpdir(), 'vsl-go-'));
    fs.mkdirSync(path.join(gobin, 'go', 'bin'), { recursive: true });
    const installed = fakeBinary(path.join(gobin, 'go', 'bin'), 'exit 0');
    expect(findSidecarBinary({ PATH: '', HOME: gobin })).toBe(installed);
  });

  it('says how to get the binary when there is none', () => {
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'vsl-none-'));
    expect(() => findSidecarBinary({ PATH: empty, HOME: empty })).toThrow(BinaryNotFoundError);
    expect(() => findSidecarBinary({ PATH: empty, HOME: empty })).toThrow(INSTALL_HELP);
    // A named file that is not a program is refused, never skipped.
    const notProgram = path.join(empty, 'notes.txt');
    fs.writeFileSync(notProgram, 'x');
    expect(() => findSidecarBinary({ [BINARY_ENV]: notProgram })).toThrow(/not an executable file/);
  });

  it('runs the binary with the flags as given and returns its exit status', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vsl-run-'));
    const out = path.join(dir, 'args');
    const binary = fakeBinary(dir, `printf '%s\\n' "$@" > ${out}; exit 3`);
    const code = await runSidecar(binary, ['--did', 'did:web:a.example', '--key', 'keyring:did:web:a.example']);
    expect(code).toBe(3);
    expect(fs.readFileSync(out, 'utf8')).toBe('--did\ndid:web:a.example\n--key\nkeyring:did:web:a.example\n');
  });

  it('the command exits 127 with the install help when no binary is found', async () => {
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'vsl-cli-'));
    const bundled = path.join(empty, 'cli.js');
    const { spawnSync } = await import('child_process');
    const esbuild = path.join(__dirname, '..', 'node_modules', '.bin', 'esbuild');
    const build = spawnSync(esbuild, [
      path.join(__dirname, '..', 'src', 'sidecar', 'cli.ts'),
      '--bundle', '--platform=node', `--outfile=${bundled}`, '--log-level=error',
    ], { encoding: 'utf8' });
    expect(build.status).toBe(0);
    const result = spawnSync(process.execPath, [bundled, '--help'], {
      env: { PATH: empty, HOME: empty },
      encoding: 'utf8',
    });
    expect(result.status).toBe(127);
    expect(result.stderr).toContain('go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest');
  });
});
