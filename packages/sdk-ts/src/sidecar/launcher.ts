/**
 * Finding, downloading and running the Go sidecar binary (`vouch-sidecar`).
 *
 * Where it looks, in order:
 *
 * 1. VOUCH_SIDECAR_BIN, the path to the binary;
 * 2. `vouch-sidecar` on the PATH;
 * 3. the download cache, ~/.vouch/bin;
 * 4. $GOBIN, $GOPATH/bin and ~/go/bin (a binary built from source).
 *
 * When none is found, the `vouch-sidecar-ts` command downloads the ready-made
 * binary for this platform from the sidecar's GitHub release (tag
 * `sidecar-v<version>`). The release carries a SHA256SUMS file, and this
 * package carries its own copy of the hashes for the sidecar version it pins
 * (sidecar-hashes.json, filled in when that release is cut). For a pinned
 * version the binary must match the pinned hash and SHA256SUMS must say the
 * same. The version this package names (SIDECAR_VERSION) is never downloaded
 * without a pinned hash. Any other version, chosen with VOUCH_SIDECAR_VERSION
 * and not pinned here, must match SHA256SUMS, and a warning says the pin is
 * not there. A binary that fails the check is deleted and never run. Every
 * redirect is checked, and an https download is never followed to plain http.
 * A cached binary is hashed again before it is used, against the pin, or, for
 * a version with no pin, against the SHA256SUMS hash recorded next to it when
 * it was downloaded; one that does not match is deleted. ~/.vouch,
 * ~/.vouch/bin and the cached binary must be this user's own: a symbolic link,
 * or anything other users can change, is never used. Set
 * VOUCH_SIDECAR_NO_DOWNLOAD=1 to turn the download off; the command then says
 * how to get a binary and exits with status 127.
 *
 * `findSidecarBinary` never downloads. Only `findOrDownloadSidecarBinary`
 * (what the command uses) and `downloadSidecarBinary` do.
 *
 * `vouch-sidecar-ts --help` (or `-h`) never downloads. When a binary is
 * already installed it prints the sidecar's own flags; when none is, it prints
 * what the command does and how it gets the binary, and exits with status 0.
 */

import { spawn } from 'child_process';
import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as https from 'https';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

import { othersCanWrite } from '../file-mode';
import { inFolder } from '../paths';
import pinnedHashesFile from './sidecar-hashes.json';

export const BINARY_ENV = 'VOUCH_SIDECAR_BIN';
export const BINARY_NAME = 'vouch-sidecar';
export const NOT_FOUND_STATUS = 127;

/** The sidecar release this package downloads (the `sidecar-v<version>` tag). */
export const SIDECAR_VERSION = '0.8.0';
/** Download a different sidecar release. */
export const VERSION_ENV = 'VOUCH_SIDECAR_VERSION';
/** Where the releases are, for a mirror: https only (plain http only on this machine). */
export const RELEASES_ENV = 'VOUCH_SIDECAR_RELEASES';
/** Set to 1 to never download. */
export const NO_DOWNLOAD_ENV = 'VOUCH_SIDECAR_NO_DOWNLOAD';
export const RELEASES_URL = 'https://github.com/vouch-protocol/vouch/releases/download';
export const CHECKSUMS_NAME = 'SHA256SUMS';

/** The platforms the release builds a binary for, as `<os>-<cpu>`. */
export const PLATFORMS = ['linux-amd64', 'linux-arm64', 'darwin-amd64', 'darwin-arm64', 'windows-amd64'];

const MAX_BINARY_BYTES = 256 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES = 64 * 1024;
const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 60_000;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const SUM_LINE_RE = /^([0-9a-fA-F]{64}) [ *](\S+)$/;
const DIGEST_RE = /^[0-9a-f]{64}$/;
/** Next to a cached binary of a version with no pin: the SHA-256 it was checked against when downloaded. */
const DIGEST_SUFFIX = '.sha256';

export const INSTALL_HELP =
  'vouch-sidecar-ts runs the Go sidecar binary (vouch-sidecar), and none was found.\n' +
  'Get it one of these ways:\n' +
  '  download the binary for your platform from a sidecar-v* release at\n' +
  '    https://github.com/vouch-protocol/vouch/releases (check it against SHA256SUMS)\n' +
  '  docker run ghcr.io/vouch-protocol/sidecar:latest   (the container image)\n' +
  '  build it from source: bash go-sidecar/build-native.sh, then\n' +
  '    go build ./cmd/vouch-sidecar in go-sidecar (needs Rust, Go and a C compiler)\n' +
  `Or set ${BINARY_ENV} to the path of a vouch-sidecar binary you already have.`;

/** The arguments that ask for help. The Go flag package accepts all three. */
export const HELP_FLAGS = ['-h', '--help', '-help'];

/** Whether args ask for help: a help flag before any `--`. */
export function wantsHelp(args: string[]): boolean {
  for (const arg of args) {
    if (arg === '--') return false;
    if (HELP_FLAGS.includes(arg)) return true;
  }
  return false;
}

/** What `vouch-sidecar-ts --help` prints when no binary is installed yet. */
export function launcherHelp(env: NodeJS.ProcessEnv = process.env): string {
  let v = SIDECAR_VERSION;
  try {
    v = sidecarVersion(env);
  } catch {
    // A bad VOUCH_SIDECAR_VERSION is reported when the command runs.
  }
  const cache = cacheDir(env);
  return (
    'usage: vouch-sidecar-ts [flags]\n' +
    '\n' +
    'Runs the Vouch Protocol signing sidecar, the Go program vouch-sidecar, with\n' +
    "the flags you give it. The sidecar holds the agent's key and signs what the\n" +
    'agent is about to do.\n' +
    '\n' +
    'The vouch-sidecar binary is not installed yet, so its flags cannot be listed\n' +
    'here. The first `vouch-sidecar-ts` run downloads the ready-made binary for this\n' +
    `platform from the sidecar-v${v} release, checks its SHA-256 against the\n` +
    `hash pinned in this package and the release's ${CHECKSUMS_NAME}, and saves it in\n` +
    `${cache}. After that, \`vouch-sidecar-ts --help\` lists every flag.\n` +
    '\n' +
    'Where it looks for the binary, in order:\n' +
    `  ${BINARY_ENV}, vouch-sidecar on the PATH, ${cache},\n` +
    '  then $GOBIN, $GOPATH/bin and ~/go/bin\n' +
    '\n' +
    'Environment:\n' +
    `  ${BINARY_ENV}           the path of a vouch-sidecar binary to run\n` +
    `  ${VERSION_ENV}       download a different sidecar release\n` +
    `  ${RELEASES_ENV}      download from a mirror (https only)\n` +
    `  ${NO_DOWNLOAD_ENV}=1  never download\n`
  );
}

export class BinaryNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BinaryNotFoundError';
  }
}

/** The sidecar binary could not be downloaded, or the download failed its
 * SHA-256 check. Nothing was installed. */
export class DownloadRefusedError extends BinaryNotFoundError {
  constructor(message: string) {
    super(message);
    this.name = 'DownloadRefusedError';
  }
}

/** Pinned hashes: {version: {asset: sha256}}. */
export type PinnedHashes = Record<string, Record<string, string>>;

export interface PlatformOptions {
  /** A `process.platform` value (default: this one). */
  platform?: string;
  /** A `process.arch` value (default: this one). */
  arch?: string;
}

export interface FindOptions extends PlatformOptions {
  /** The pinned hashes to hold the release to (default: the ones shipped in this package). */
  pinnedHashes?: unknown;
  /** Where progress lines go (default: standard error). */
  log?: (line: string) => void;
}

export type DownloadOptions = FindOptions;

function executable(file: string): boolean {
  try {
    if (!fs.statSync(file).isFile()) return false;
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function osName(platform?: string): string {
  const name = platform ?? process.platform;
  return name === 'win32' ? 'windows' : name;
}

function exeSuffix(osTag: string): string {
  return osTag === 'windows' ? '.exe' : '';
}

function home(env: NodeJS.ProcessEnv): string {
  return env.HOME || os.homedir();
}

/** This platform as the release names it, for example `linux-amd64`. */
export function platformTag(opts: PlatformOptions = {}): string {
  const osTag = osName(opts.platform);
  const raw = (opts.arch ?? process.arch).toLowerCase();
  const cpu = ({ x64: 'amd64', x86_64: 'amd64', aarch64: 'arm64' } as Record<string, string>)[raw] ?? raw;
  const tag = `${osTag}-${cpu}`;
  if (!PLATFORMS.includes(tag)) {
    throw new DownloadRefusedError(`there is no ready-made vouch-sidecar binary for ${tag}.\n${INSTALL_HELP}`);
  }
  return tag;
}

/** The release asset for a platform tag, for example `vouch-sidecar-linux-amd64`. */
export function assetName(tag: string): string {
  return `${BINARY_NAME}-${tag}${exeSuffix(tag.split('-')[0])}`;
}

/** Where downloaded binaries are kept: ~/.vouch/bin. */
export function cacheDir(env: NodeJS.ProcessEnv = process.env): string {
  return inFolder(inFolder(home(env), '.vouch'), 'bin');
}

function sidecarVersion(env: NodeJS.ProcessEnv): string {
  let v = env[VERSION_ENV] || SIDECAR_VERSION;
  if (v.startsWith('v')) v = v.slice(1);
  if (!VERSION_RE.test(v)) {
    throw new DownloadRefusedError(`${VERSION_ENV} is ${JSON.stringify(v)}, which is not a version like 1.2.3`);
  }
  return v;
}

function cachedPath(env: NodeJS.ProcessEnv, v: string, osTag: string): string {
  return inFolder(cacheDir(env), `${BINARY_NAME}-${v}${exeSuffix(osTag)}`);
}

/**
 * Why `file` may not hold or be a binary this launcher runs, or undefined. It
 * must be a real directory (or regular file), not a symbolic link, and no user
 * other than its owner (this user or root) may change it.
 */
function unsafe(file: string, wantDir: boolean): string | undefined {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(file);
  } catch (error) {
    return `${file} cannot be read: ${error instanceof Error ? error.message : String(error)}`;
  }
  if (st.isSymbolicLink()) return `${file} is a symbolic link`;
  if (wantDir && !st.isDirectory()) return `${file} is not a directory`;
  if (!wantDir && !st.isFile()) return `${file} is not a regular file`;
  if (othersCanWrite(st)) return `${file} can be changed by other users`;
  return undefined;
}

/**
 * Why the home folder may not hold the download cache, or undefined: another
 * user can change it, and so could swap ~/.vouch for their own.
 */
function unsafeHome(env: NodeJS.ProcessEnv): string | undefined {
  if (process.platform === 'win32') return undefined;
  const home = path.dirname(path.dirname(cacheDir(env)));
  let st: fs.Stats;
  try {
    st = fs.statSync(home);
  } catch (error) {
    return `${home} cannot be read: ${error instanceof Error ? error.message : String(error)}`;
  }
  if (!st.isDirectory()) return `${home} is not a directory`;
  if (othersCanWrite(st)) return `${home} can be changed by other users`;
  return undefined;
}

/** Why the download cache (the home folder, ~/.vouch and ~/.vouch/bin) may not be used, or undefined. */
function unsafeCache(env: NodeJS.ProcessEnv): string | undefined {
  const home = unsafeHome(env);
  if (home !== undefined) return home;
  const folder = cacheDir(env);
  for (const dir of [path.dirname(folder), folder]) {
    const problem = unsafe(dir, true);
    if (problem !== undefined) return problem;
  }
  return undefined;
}

/** Create the download cache, private to this user, and check it. */
function prepareCache(env: NodeJS.ProcessEnv): string {
  const folder = cacheDir(env);
  const top = path.dirname(folder);
  fs.mkdirSync(path.dirname(top), { recursive: true });
  const homeProblem = unsafeHome(env);
  if (homeProblem !== undefined) {
    throw new DownloadRefusedError(`refused to download into ${folder}: ${homeProblem}. Nothing was installed.`);
  }
  // Each level is created, then checked before anything is made inside it,
  // so a symbolic link in place of ~/.vouch is refused before bin is made
  // through it.
  for (const dir of [top, folder]) {
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    const levelProblem = unsafe(dir, true);
    if (levelProblem !== undefined) {
      throw new DownloadRefusedError(`refused to download into ${folder}: ${levelProblem}. Nothing was installed.`);
    }
  }
  const problem = unsafeCache(env);
  if (problem !== undefined) {
    throw new DownloadRefusedError(`refused to download into ${folder}: ${problem}. Nothing was installed.`);
  }
  return folder;
}

/** The SHA-256 recorded for a cached binary, or undefined when there is no usable record. */
function readRecord(record: string): string | undefined {
  if (unsafe(record, false) !== undefined) return undefined;
  let text: string;
  try {
    text = fs.readFileSync(record, 'ascii').slice(0, 200);
  } catch {
    return undefined;
  }
  const digest = text.endsWith('\n') ? text.slice(0, -1) : text;
  return DIGEST_RE.test(digest) ? digest : undefined;
}

function loopback(host: string): boolean {
  const bare = host.replace(/^\[|\]$/g, '');
  if (bare === 'localhost') return true;
  if (net.isIPv4(bare)) return bare.split('.')[0] === '127';
  if (net.isIPv6(bare)) return bare === '::1' || /^(0{1,4}:){7}0{0,3}1$/.test(bare);
  return false;
}

/** https anywhere, plain http only to this machine. */
function allowed(url: string): boolean {
  let parts: URL;
  try {
    parts = new URL(url);
  } catch {
    return false;
  }
  if (!parts.hostname) return false;
  return parts.protocol === 'https:' || (parts.protocol === 'http:' && loopback(parts.hostname));
}

/** An address for a message: a password can stand before an `@`, and a key
 * after a `?`. */
function shown(url: string): string {
  const [address, query] = url.replace(/\/\/[^/]*@/, '//...@').split('#')[0].split('?', 2);
  return query === undefined ? address : `${address}?...`;
}

function releasesUrl(env: NodeJS.ProcessEnv): string {
  const base = (env[RELEASES_ENV] || RELEASES_URL).replace(/\/+$/, '');
  if (base.includes('@')) {
    // A password can hold a mark that ends the name of a host, so no part of
    // such an address is safe to show.
    throw new DownloadRefusedError(
      `${RELEASES_ENV} has an @ in it. A download address takes no user name and no ` +
        'password: leave them out'
    );
  }
  if (!allowed(base)) {
    throw new DownloadRefusedError(
      `${RELEASES_ENV} is ${JSON.stringify(shown(base))}: binaries are downloaded over https only ` +
        '(plain http only from this machine)'
    );
  }
  return base;
}

/** Fetch url into sink, refusing more than limit bytes, any answer but 200 and
 * a redirect to anything but https (an https URL is never followed to plain http). */
function fetchInto(url: string, limit: number, sink: (chunk: Buffer) => void, hops = 0): Promise<void> {
  return new Promise((resolve, reject) => {
    if (!allowed(url)) {
      reject(new DownloadRefusedError(`${shown(url)} is not https`));
      return;
    }
    const secure = new URL(url).protocol === 'https:';
    const get = secure ? https.get : http.get;
    const request = get(url, { timeout: TIMEOUT_MS, headers: { 'User-Agent': 'vouch-sidecar-ts' } }, (response) => {
      const status = response.statusCode ?? 0;
      if (status >= 300 && status < 400 && response.headers.location) {
        response.resume();
        if (hops >= MAX_REDIRECTS) {
          reject(new DownloadRefusedError(`${shown(url)} redirected too many times`));
          return;
        }
        let next: string;
        try {
          next = new URL(response.headers.location, url).toString();
        } catch {
          reject(new DownloadRefusedError(`${shown(url)} redirected to a location that is not a URL`));
          return;
        }
        // Never from https to plain http, not even to this machine.
        if (!allowed(next) || (secure && new URL(next).protocol !== 'https:')) {
          reject(new DownloadRefusedError(`${shown(url)} redirected to ${shown(next)}, which is not https`));
          return;
        }
        fetchInto(next, limit, sink, hops + 1).then(resolve, reject);
        return;
      }
      if (status !== 200) {
        response.resume();
        reject(new DownloadRefusedError(`${shown(url)} could not be downloaded (HTTP ${status})`));
        return;
      }
      let total = 0;
      let done = false;
      const fail = (error: Error) => {
        if (done) return;
        done = true;
        response.destroy();
        reject(error);
      };
      response.on('data', (chunk: Buffer) => {
        if (done) return;
        total += chunk.length;
        if (total > limit) {
          fail(new DownloadRefusedError(`${shown(url)} is larger than ${limit} bytes`));
          return;
        }
        try {
          sink(chunk);
        } catch (error) {
          fail(error instanceof Error ? error : new Error(String(error)));
        }
      });
      response.on('end', () => {
        if (done) return;
        if (!response.complete) {
          fail(new DownloadRefusedError(`${shown(url)} could not be downloaded: the connection was cut`));
          return;
        }
        done = true;
        resolve();
      });
      response.on('error', (error) => fail(new DownloadRefusedError(`${shown(url)} could not be downloaded: ${error.message}`)));
      response.on('aborted', () => fail(new DownloadRefusedError(`${shown(url)} could not be downloaded: the connection was cut`)));
    });
    request.on('timeout', () => request.destroy(new Error('timed out')));
    request.on('error', (error) => reject(new DownloadRefusedError(`${shown(url)} could not be downloaded: ${error.message}`)));
  });
}

/** SHA256SUMS (the `sha256sum` output format) as {file name: hex digest}. */
export function parseChecksums(text: string): Record<string, string> {
  const sums: Record<string, string> = Object.create(null);
  text.split(/\r?\n/).forEach((line, index) => {
    if (!line.trim()) return;
    const match = SUM_LINE_RE.exec(line);
    if (!match) {
      throw new DownloadRefusedError(`${CHECKSUMS_NAME} line ${index + 1} is not '<sha256>  <file>'`);
    }
    const [, digest, name] = match;
    if (name in sums) throw new DownloadRefusedError(`${CHECKSUMS_NAME} lists ${name} more than once`);
    sums[name] = digest.toLowerCase();
  });
  return sums;
}

/** Check the pinned hashes are {version: {asset: sha256}}; anything else refuses every download. */
export function checkPinnedHashes(data: unknown): PinnedHashes {
  const bad = (why: string) => new DownloadRefusedError(`the pinned sidecar hashes ${why}`);
  if (typeof data !== 'object' || data === null || Array.isArray(data)) throw bad('are not a JSON object');
  const pins: PinnedHashes = Object.create(null);
  for (const [v, assets] of Object.entries(data as Record<string, unknown>)) {
    if (!VERSION_RE.test(v) || typeof assets !== 'object' || assets === null || Array.isArray(assets)) {
      throw bad(`have a bad entry ${JSON.stringify(v)}`);
    }
    const entry: Record<string, string> = Object.create(null);
    for (const [name, digest] of Object.entries(assets as Record<string, unknown>)) {
      if (typeof digest !== 'string' || !DIGEST_RE.test(digest)) throw bad(`have a bad hash for ${v} ${name}`);
      entry[name] = digest;
    }
    pins[v] = entry;
  }
  return pins;
}

/** The pinned hashes shipped in this package. */
export function loadPinnedHashes(): PinnedHashes {
  return checkPinnedHashes(pinnedHashesFile as unknown);
}

function pinsFor(opts: FindOptions, v: string): Record<string, string> | undefined {
  const pins = opts.pinnedHashes === undefined ? loadPinnedHashes() : checkPinnedHashes(opts.pinnedHashes);
  return Object.prototype.hasOwnProperty.call(pins, v) ? pins[v] : undefined;
}

/**
 * The SHA-256 of a cached binary, read from one descriptor opened without
 * following a link; the opened file must be a regular file no other user can
 * change.
 */
function fileSha256(file: string): string {
  const hash = createHash('sha256');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || othersCanWrite(st)) throw new Error(`${file} is not a regular file of this user's own`);
    const buffer = Buffer.alloc(1024 * 1024);
    for (;;) {
      const n = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (n === 0) break;
      hash.update(buffer.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function sameDigest(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}

/**
 * Download the sidecar binary for this platform into ~/.vouch/bin.
 *
 * SHA256SUMS is fetched first. For a pinned version, the pinned hash is the
 * one the binary must match and SHA256SUMS must agree with it before the
 * binary is fetched; for any other version, the SHA256SUMS entry is used. The
 * binary is written to a temporary file next to its final name and its
 * SHA-256 is compared with the expected hash. Only a match is made executable
 * and renamed into place. Anything else leaves nothing behind.
 *
 * Resolves to the path of the installed binary; rejects with
 * DownloadRefusedError otherwise.
 */
export async function downloadSidecarBinary(
  env: NodeJS.ProcessEnv = process.env,
  opts: DownloadOptions = {}
): Promise<string> {
  const log = opts.log ?? ((line: string) => process.stderr.write(`${line}\n`));
  const tag = platformTag(opts);
  const osTag = tag.split('-')[0];
  const v = sidecarVersion(env);
  const release = `${releasesUrl(env)}/sidecar-v${v}`;
  const asset = assetName(tag);
  const pinnedAssets = pinsFor(opts, v);
  if (pinnedAssets === undefined && v === SIDECAR_VERSION) {
    throw new DownloadRefusedError(
      `this package has no pinned hashes for sidecar-v${v}, the version it downloads, ` +
        `so it cannot check the download. Nothing was installed.\n${INSTALL_HELP}`
    );
  }

  const chunks: Buffer[] = [];
  await fetchInto(`${release}/${CHECKSUMS_NAME}`, MAX_CHECKSUMS_BYTES, (chunk) => chunks.push(chunk));
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
  } catch {
    throw new DownloadRefusedError(`${CHECKSUMS_NAME} of sidecar-v${v} is not text`);
  }
  const sums = parseChecksums(text);
  const listed = sums[asset];
  if (listed === undefined) {
    throw new DownloadRefusedError(`${CHECKSUMS_NAME} of sidecar-v${v} has no entry for ${asset}`);
  }
  let expected: string;
  let source: string;
  if (pinnedAssets === undefined) {
    expected = listed;
    source = CHECKSUMS_NAME;
    log(
      `vouch-sidecar-ts: WARNING: no pinned hash for sidecar-v${v} in this package ` +
        `(${VERSION_ENV} is set), checking against ${CHECKSUMS_NAME} only`
    );
  } else {
    const pinned = Object.prototype.hasOwnProperty.call(pinnedAssets, asset) ? pinnedAssets[asset] : undefined;
    if (pinned === undefined) {
      throw new DownloadRefusedError(`this package pins sidecar-v${v} but has no hash for ${asset}. Nothing was installed.`);
    }
    if (!sameDigest(pinned, listed)) {
      throw new DownloadRefusedError(
        `refused ${asset} of sidecar-v${v}: ${CHECKSUMS_NAME} says ${listed}, ` +
          `but the hash pinned in this package is ${pinned}. Nothing was installed.`
      );
    }
    expected = pinned;
    source = `the pinned hash and ${CHECKSUMS_NAME}`;
  }

  log(`vouch-sidecar-ts: downloading ${asset} (sidecar-v${v})`);
  const folder = prepareCache(env);
  const final = cachedPath(env, v, osTag);
  const partial = inFolder(folder, `.${asset}.${randomBytes(8).toString('hex')}.part`);
  const fd = fs.openSync(partial, 'wx', 0o600);
  let installed = false;
  try {
    const digest = createHash('sha256');
    try {
      await fetchInto(`${release}/${asset}`, MAX_BINARY_BYTES, (chunk) => {
        digest.update(chunk);
        fs.writeSync(fd, chunk);
      });
    } finally {
      fs.closeSync(fd);
    }
    const got = digest.digest('hex');
    if (!sameDigest(got, expected)) {
      throw new DownloadRefusedError(
        `refused ${asset} of sidecar-v${v}: its SHA-256 is ${got}, ` +
          `but ${source} says ${expected}. Nothing was installed.`
      );
    }
    fs.chmodSync(partial, 0o700);
    if (pinnedAssets === undefined) {
      // A version with no pin keeps the hash it was checked against, so the
      // cached binary is checked again before every run.
      const recordPart = inFolder(folder, `.digest.${randomBytes(8).toString('hex')}.part`);
      try {
        fs.writeFileSync(recordPart, `${expected}\n`, { mode: 0o600, flag: 'wx' });
        fs.renameSync(recordPart, final + DIGEST_SUFFIX);
      } catch (error) {
        try {
          fs.unlinkSync(recordPart);
        } catch {
          // Already gone.
        }
        throw error;
      }
    }
    fs.renameSync(partial, final);
    installed = true;
  } finally {
    if (!installed) {
      try {
        fs.unlinkSync(partial);
      } catch {
        // Already gone.
      }
    }
  }
  log(`vouch-sidecar-ts: SHA-256 matches ${source}, installed ${final}`);
  return final;
}

/**
 * The cached binary for this version, when it may be run. The cache folders
 * and the binary must be this user's own: no symbolic link, and nothing other
 * users can change. A cached binary of a pinned version is hashed again and
 * must match the pin; one that does not is deleted. A cached binary of this
 * package's own version with no pin is never run. A cached binary of another
 * version with no pin is hashed again and must match the SHA256SUMS hash
 * recorded when it was downloaded; one with no record is never run.
 */
function checkedCache(env: NodeJS.ProcessEnv, opts: FindOptions): string | undefined {
  let v: string;
  let tag: string;
  let pinnedAssets: Record<string, string> | undefined;
  try {
    v = sidecarVersion(env);
    tag = platformTag(opts);
    pinnedAssets = pinsFor(opts, v);
  } catch (error) {
    if (error instanceof DownloadRefusedError) return undefined;
    throw error;
  }
  const cached = cachedPath(env, v, tag.split('-')[0]);
  const log = opts.log ?? ((line: string) => process.stderr.write(`${line}\n`));
  let present = true;
  try {
    fs.lstatSync(cached);
  } catch {
    present = false;
  }
  if (!present) return undefined;
  const problem = unsafeCache(env) ?? unsafe(cached, false);
  if (problem !== undefined) {
    log(`vouch-sidecar-ts: not running the cached binary: ${problem}`);
    return undefined;
  }
  if (!executable(cached)) return undefined;
  let pinned: string | undefined;
  if (pinnedAssets === undefined) {
    if (v === SIDECAR_VERSION) return undefined;
    pinned = readRecord(cached + DIGEST_SUFFIX);
  } else {
    const asset = assetName(tag);
    pinned = Object.prototype.hasOwnProperty.call(pinnedAssets, asset) ? pinnedAssets[asset] : undefined;
  }
  let ok = false;
  try {
    ok = pinned !== undefined && sameDigest(fileSha256(cached), pinned);
  } catch {
    return undefined;
  }
  if (ok) return cached;
  const against = pinnedAssets !== undefined ? 'pinned in this package' : 'it was checked against';
  log(`vouch-sidecar-ts: the cached ${cached} does not match the hash ${against}; deleted it`);
  for (const file of [cached, cached + DIGEST_SUFFIX]) {
    try {
      fs.unlinkSync(file);
    } catch {
      // Already gone.
    }
  }
  return undefined;
}

/** The path of the Go sidecar binary; throws BinaryNotFoundError when there is
 * none. Never downloads. */
export function findSidecarBinary(env: NodeJS.ProcessEnv = process.env, opts: FindOptions = {}): string {
  const named = env[BINARY_ENV];
  if (named) {
    if (!executable(named)) {
      throw new BinaryNotFoundError(`${BINARY_ENV} is ${JSON.stringify(named)}, which is not an executable file`);
    }
    return named;
  }
  const osTag = osName(opts.platform);
  const exe = BINARY_NAME + exeSuffix(osTag);
  // Only folders named by a full path count, as in the Rust core: a
  // relative one, such as "." or an empty entry, would run whatever
  // vouch-sidecar sits in the current folder.
  for (const folder of (env.PATH ?? '').split(path.delimiter).filter((f) => path.isAbsolute(f))) {
    const candidate = inFolder(folder, exe);
    if (executable(candidate)) return candidate;
  }
  const cached = checkedCache(env, opts);
  if (cached !== undefined) return cached;
  const folders: string[] = [];
  if (env.GOBIN) folders.push(env.GOBIN);
  for (const gopath of (env.GOPATH ?? '').split(path.delimiter).filter(Boolean)) {
    folders.push(inFolder(gopath, 'bin'));
  }
  folders.push(inFolder(inFolder(home(env), 'go'), 'bin'));
  for (const folder of folders.filter((f) => path.isAbsolute(f))) {
    const candidate = inFolder(folder, exe);
    if (executable(candidate)) return candidate;
  }
  throw new BinaryNotFoundError(INSTALL_HELP);
}

/** findSidecarBinary, then, when there is none and VOUCH_SIDECAR_NO_DOWNLOAD
 * is not set, downloadSidecarBinary. */
export async function findOrDownloadSidecarBinary(
  env: NodeJS.ProcessEnv = process.env,
  opts: DownloadOptions = {}
): Promise<string> {
  try {
    return findSidecarBinary(env, opts);
  } catch (error) {
    const noDownload = env[NO_DOWNLOAD_ENV] ?? '';
    const mayDownload = noDownload === '' || noDownload === '0';
    if (env[BINARY_ENV] || !(error instanceof BinaryNotFoundError) || !mayDownload) throw error;
  }
  return downloadSidecarBinary(env, opts);
}

/**
 * Run the binary with args, its input and output joined to this process's,
 * passing on Ctrl-C and a stop signal. Resolves to its exit status.
 */
export function runSidecar(binary: string, args: string[]): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(binary, args, { stdio: 'inherit' });
    const forward = (signal: NodeJS.Signals) => () => child.kill(signal);
    const onInt = forward('SIGINT');
    const onTerm = forward('SIGTERM');
    process.on('SIGINT', onInt);
    process.on('SIGTERM', onTerm);
    child.on('error', reject);
    child.on('exit', (code, signal) => {
      process.off('SIGINT', onInt);
      process.off('SIGTERM', onTerm);
      resolve(code ?? (signal ? 128 + (os.constants.signals[signal] ?? 1) : 1));
    });
  });
}
