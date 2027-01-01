// `npm run build:local` builds the SDK from a copy of the repo, with the WASM
// core from that copy. These runs use --dry-run, which checks the setup and
// prints the steps without building anything.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const here = resolve(__dirname, '..');
const script = join(here, 'scripts', 'build-local.mjs');

function dryRun(env: Record<string, string> = {}) {
  return spawnSync(process.execPath, [script, '--dry-run'], {
    cwd: here,
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

describe('npm run build:local', () => {
  it('is the script package.json runs', () => {
    const pkg = JSON.parse(readFileSync(join(here, 'package.json'), 'utf8'));
    expect(pkg.scripts['build:local']).toBe('node scripts/build-local.mjs');
    // It never rewrites the core-wasm dependency: a checkout stays clean.
    expect(readFileSync(script, 'utf8')).not.toMatch(/npm pkg set|writeFileSync/);
  });

  it('refuses outside a copy of the repo, and says where to run it', () => {
    const empty = mkdtempSync(join(tmpdir(), 'no-core-wasm-'));
    try {
      const r = dryRun({ VOUCH_CORE_WASM_DIR: empty });
      expect(r.status).toBe(1);
      expect(r.stderr).toContain('has no build-npm.sh');
      expect(r.stderr).toContain('git clone https://github.com/vouch-protocol/vouch');
      expect(r.stdout).not.toContain('npm run build');
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });

  it('builds the core before the SDK, and changes nothing on a dry run', () => {
    const r = dryRun();
    if (r.status !== 0 && /Rust is not installed/.test(r.stderr)) {
      // With no Rust it stops before any step, with the fix to run.
      expect(r.stderr).toContain('https://rustup.rs');
      return;
    }
    expect(r.status, r.stderr).toBe(0);
    const out = r.stdout;
    const core = out.indexOf('bash build-npm.sh');
    const copy = out.indexOf('copy ');
    const build = out.indexOf('npm run build');
    expect(core).toBeGreaterThan(-1);
    expect(copy).toBeGreaterThan(core);
    expect(build).toBeGreaterThan(copy);
    expect(out).toContain(join('node_modules', '@vouch-protocol-official', 'core-wasm'));
    expect(out).toContain('dry run: nothing was changed');
  });
});
