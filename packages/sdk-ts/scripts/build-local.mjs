#!/usr/bin/env node
// Build the SDK from a copy of the repo, with the WASM core built from the
// same copy. Use it when the code here needs a core-wasm newer than npm has.
//
//   npm run build:local              # build everything
//   npm run build:local -- --dry-run # print the steps and stop
//
// The steps, in order:
//   1. add the Rust wasm32 target, if it is missing
//   2. install wasm-pack 0.13.1, if it is missing (the version CI uses)
//   3. build core-wasm from core/wasm (core/wasm/build-npm.sh)
//   4. npm install, if node_modules is missing
//   5. put that core-wasm in node_modules, without changing package.json
//   6. npm run build
//
// A later `npm install` or `npm ci` puts npm's core-wasm back. Run this again
// after one.

import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repo = resolve(here, '..', '..');
const wasmDir = process.env.VOUCH_CORE_WASM_DIR || join(repo, 'core', 'wasm');
const pkgDir = join(wasmDir, 'pkg');
const target = join(here, 'node_modules', '@vouch-protocol-official', 'core-wasm');
const dryRun = process.argv.includes('--dry-run');
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';

function say(line) {
  console.log(`build:local: ${line}`);
}

function stop(line) {
  console.error(`build:local: ${line}`);
  process.exit(1);
}

function works(cmd, args) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', shell: process.platform === 'win32' });
  return r.status === 0 ? r.stdout : null;
}

function run(cmd, args, cwd) {
  say(`${cmd} ${args.join(' ')}${cwd === here ? '' : `   (in ${cwd})`}`);
  if (dryRun) return;
  const r = spawnSync(cmd, args, {
    cwd,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  if (r.status !== 0) stop(`this step failed: ${cmd} ${args.join(' ')}`);
}

if (!existsSync(join(wasmDir, 'build-npm.sh'))) {
  stop(
    `${wasmDir} has no build-npm.sh. Run this from a copy of the Vouch Protocol repo ` +
      '(git clone https://github.com/vouch-protocol/vouch), in packages/sdk-ts.',
  );
}
const targets =
  works('cargo', ['--version']) === null ? null : works('rustup', ['target', 'list', '--installed']);
if (targets === null) {
  stop('Rust is not installed. Install it from https://rustup.rs, then run npm run build:local again.');
}
if (!targets.split(/\s+/).includes('wasm32-unknown-unknown')) {
  run('rustup', ['target', 'add', 'wasm32-unknown-unknown'], here);
}
if (works('wasm-pack', ['--version']) === null) {
  run('cargo', ['install', 'wasm-pack', '--locked', '--version', '0.13.1'], here);
}
run('bash', ['build-npm.sh'], wasmDir);
if (!existsSync(join(here, 'node_modules'))) {
  run(npm, ['install', '--no-audit', '--no-fund'], here);
}
say(`copy ${pkgDir} to ${target}`);
if (!dryRun) {
  if (!existsSync(join(pkgDir, 'package.json'))) stop(`${pkgDir} was not built`);
  rmSync(target, { recursive: true, force: true });
  cpSync(pkgDir, target, { recursive: true });
}
run(npm, ['run', 'build'], here);
say(dryRun ? 'dry run: nothing was changed' : 'done: dist/ is built with the core from this repo');
