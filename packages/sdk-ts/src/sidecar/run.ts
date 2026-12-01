/**
 * The command line of the TypeScript sidecar (`vouch-sidecar-ts`).
 *
 *   vouch-sidecar-ts                                   # the identity `vouch init` saved
 *   vouch-sidecar-ts --allowlist vouch-allowlist.json  # only sign the listed actions
 *   vouch-sidecar-ts --default-validity 10m --max-validity 2h
 *   vouch-sidecar-ts --did did:web:localhost --dev     # throwaway key, local testing
 *
 * The flags, environment variables and startup checks are the ones the Go and
 * Python sidecars use, in the same order.
 */

import { once } from 'node:events';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';

import { postQuantumAvailable } from '../data-integrity-hybrid';
import { resolveIdentity } from './identity';
import {
  checkExposure,
  createSidecarServer,
  DEFAULT_HOST,
  DEFAULT_PORT,
  DEFAULT_VALIDITY_ENV,
  HOST_ENV,
  isLoopbackHost,
  KEY_EPHEMERAL,
  loadAllowlist,
  MAX_VALIDITY_ENV,
  noPostQuantumKeyMessage,
  PASSPHRASE_ENV,
  PASSWORD_ENV,
  POST_QUANTUM_PACKAGE_MISSING,
  SEED_ENV,
  Sidecar,
  SidecarError,
  TOKEN_ENV,
  validityWindow,
  type PostQuantumSource,
} from './server';

const PROGRAM = 'vouch-sidecar-ts';

/** The parsed command line. */
export interface SidecarArgs {
  did?: string;
  host: string;
  port: number;
  key?: string;
  dev: boolean;
  allowlist?: string;
  defaultValidity: string;
  maxValidity: string;
  hybrid: boolean;
  verbose: boolean;
  help: boolean;
}

/** A command line that cannot be understood. */
export class UsageError extends Error {}

export const USAGE = `usage: ${PROGRAM} [options]

Run the Vouch Protocol signing sidecar: it holds the agent's key and signs
what the agent is about to do.

options:
  --did DID                Agent DID (default VOUCH_DID). Optional when the keystore holds exactly one identity
  --host HOST              Address to listen on (default ${DEFAULT_HOST}, or ${HOST_ENV})
  --port PORT              HTTP listen port (default ${DEFAULT_PORT})
  --key FILE               Path to a private Ed25519 JWK file or an identity file, in place of the keystore
  --dev                    Use a random key for this run only (local testing)
  --allowlist FILE         Path to an allow-list JSON file; only the actions it names are signed
  --default-validity TIME  How long a credential lasts when the caller does not say, for example 5m
  --max-validity TIME      Longest validity a caller may ask for, for example 1h
  --hybrid                 Sign with the post-quantum proof set (Ed25519 plus ML-DSA-44)
  --verbose                Log every request
  -h, --help               Show this help

environment:
  VOUCH_DID                the saved identity to sign as, when --did is not given
  ${SEED_ENV}       the signing key as 64 hex characters, in place of the keystore
  ${PASSPHRASE_ENV}     the passphrase of a locked identity (${PASSWORD_ENV} works too)
  ${TOKEN_ENV}      a bearer token the signing endpoints require (needed beyond 127.0.0.1)
  ${DEFAULT_VALIDITY_ENV}, ${MAX_VALIDITY_ENV}  defaults for the two validity flags
`;

const VALUE_FLAGS = new Set([
  'did',
  'host',
  'port',
  'key',
  'allowlist',
  'default-validity',
  'max-validity',
]);
const BOOLEAN_FLAGS = new Set(['dev', 'hybrid', 'verbose', 'help']);

/** Parse the flags. Environment variables give the defaults the Go sidecar gives. */
export function parseArgs(argv: string[], env: NodeJS.ProcessEnv = process.env): SidecarArgs {
  const args: SidecarArgs = {
    host: env[HOST_ENV] || DEFAULT_HOST,
    port: DEFAULT_PORT,
    dev: false,
    defaultValidity: env[DEFAULT_VALIDITY_ENV] || '5m',
    maxValidity: env[MAX_VALIDITY_ENV] || '1h',
    hybrid: false,
    verbose: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h') {
      args.help = true;
      continue;
    }
    if (!arg.startsWith('--')) throw new UsageError(`unexpected argument: ${arg}`);
    const eq = arg.indexOf('=');
    const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
    if (BOOLEAN_FLAGS.has(name)) {
      if (eq >= 0) throw new UsageError(`--${name} takes no value`);
      if (name === 'dev') args.dev = true;
      else if (name === 'hybrid') args.hybrid = true;
      else if (name === 'verbose') args.verbose = true;
      else args.help = true;
      continue;
    }
    if (name === 'kms') throw new UsageError(KMS_ONLY_ELSEWHERE);
    if (!VALUE_FLAGS.has(name)) throw new UsageError(`unknown flag: --${name}`);
    let value: string;
    if (eq >= 0) {
      value = arg.slice(eq + 1);
    } else {
      if (i + 1 >= argv.length) throw new UsageError(`--${name} needs a value`);
      value = argv[++i];
    }
    switch (name) {
      case 'did':
        args.did = value;
        break;
      case 'host':
        args.host = value;
        break;
      case 'port': {
        if (!/^\d+$/.test(value) || Number(value) > 65535) {
          throw new UsageError(`invalid --port value: ${value}`);
        }
        args.port = Number(value);
        break;
      }
      case 'key':
        args.key = value;
        break;
      case 'allowlist':
        args.allowlist = value;
        break;
      case 'default-validity':
        args.defaultValidity = value;
        break;
      default:
        args.maxValidity = value;
    }
  }
  return args;
}

/** The Python sidecar's own key source, refused here. */
export const PRIVATE_KEY_ENV = 'VOUCH_PRIVATE_KEY';
/** Names the saved identity when --did is not given, as in the Python sidecar. */
export const DID_ENV = 'VOUCH_DID';
export const KMS_ENV = 'VOUCH_SIDECAR_KMS';
export const PYTHON_ONLY_KEY_SETTINGS =
  `${PRIVATE_KEY_ENV} is read by the Python sidecar only; ` +
  `use --key, or ${SEED_ENV} with --did, here`;
export const KMS_ONLY_ELSEWHERE = `--kms and ${KMS_ENV} are available in the Python and Go sidecars only`;

/** What `buildSidecar` needs from the outside world, so tests can supply it. */
export interface BuildOptions {
  /** The environment. Secrets are read once and then deleted from it. */
  env?: NodeJS.ProcessEnv;
  /** Where `vouch init` saves identities. Default ~/.vouch/keys. */
  keystoreDir?: string;
  /** Asks for a locked identity's passphrase. Default: a no-echo prompt on a terminal. */
  askPassphrase?: (did: string) => Promise<string>;
  /** Receives the JSON log lines. Default: none. */
  log?: (line: string) => void;
}

/**
 * Turn parsed flags and the environment into a ready sidecar.
 *
 * @throws SidecarError the settings are unusable or no key was found.
 */
export async function buildSidecar(args: SidecarArgs, opts: BuildOptions = {}): Promise<Sidecar> {
  const env = opts.env ?? process.env;
  // Read the secrets once, then drop them from the environment so nothing
  // started later by this process inherits them.
  const seedHex = env[SEED_ENV] ?? '';
  const token = env[TOKEN_ENV] ?? '';
  // VOUCH_KEY_PASSWORD means the same as VOUCH_KEY_PASSPHRASE, which wins.
  const passphrase = env[PASSPHRASE_ENV] || env[PASSWORD_ENV] || '';
  const pythonOnly = Boolean(env[PRIVATE_KEY_ENV]);
  const envDid = env[DID_ENV] ?? '';
  for (const name of [SEED_ENV, TOKEN_ENV, PASSPHRASE_ENV, PASSWORD_ENV, PRIVATE_KEY_ENV]) {
    delete env[name];
  }

  // Settings other sidecars read are refused rather than quietly ignored.
  if (pythonOnly) throw new SidecarError(PYTHON_ONLY_KEY_SETTINGS);
  if (env[KMS_ENV]) throw new SidecarError(KMS_ONLY_ELSEWHERE);

  checkExposure(args.host, token);
  const [defaultSeconds, maxSeconds] = validityWindow(args.defaultValidity, args.maxValidity);
  const identity = await resolveIdentity({
    did: args.did,
    envDid,
    keyPath: args.key,
    seedHex,
    dev: args.dev,
    keystoreDir: opts.keystoreDir ?? path.join(os.homedir(), '.vouch', 'keys'),
    passphrase,
    askPassphrase: opts.askPassphrase ?? askPassphraseOnTerminal,
  });

  let postQuantum: PostQuantumSource = 'none';
  if (identity.mldsa44) postQuantum = 'saved';
  else if (identity.source === KEY_EPHEMERAL) postQuantum = 'per-run';
  if (args.hybrid && postQuantum === 'none') {
    throw new SidecarError(
      noPostQuantumKeyMessage(identity.source, identity.did, identity.fileNamesIdentity)
    );
  }
  if (args.hybrid && !postQuantumAvailable()) throw new SidecarError(POST_QUANTUM_PACKAGE_MISSING);

  const allowed = args.allowlist ? loadAllowlist(args.allowlist, identity.did) : null;
  return new Sidecar({
    did: identity.did,
    seed: identity.seed,
    keySource: identity.source,
    token,
    allowedActions: allowed,
    defaultValidSeconds: defaultSeconds,
    maxValidSeconds: maxSeconds,
    hybrid: args.hybrid,
    mldsa44: identity.mldsa44,
    postQuantum,
    loopbackOnly: isLoopbackHost(args.host),
    verbose: args.verbose,
    log: opts.log,
  });
}

/**
 * Ask for a passphrase on the terminal without showing what is typed.
 * Resolves to "" when standard input is not a terminal, and rejects with
 * "no passphrase was entered" when the prompt is given up with Ctrl-C.
 */
export function askPassphraseOnTerminal(
  did: string,
  stdin: NodeJS.ReadStream = process.stdin,
  prompt: (text: string) => void = (text) => process.stderr.write(text)
): Promise<string> {
  if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') return Promise.resolve('');
  prompt(`Passphrase for ${did}: `);
  return new Promise((resolve, reject) => {
    let typed = '';
    const wasRaw = stdin.isRaw;
    const finish = (value: string | null): void => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(wasRaw);
      stdin.pause();
      prompt('\n');
      if (value === null) reject(new SidecarError('no passphrase was entered'));
      else resolve(value);
    };
    const onData = (chunk: Buffer | string): void => {
      for (const ch of chunk.toString('utf8')) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          finish(typed);
          return;
        }
        if (ch === '\u0003') {
          // Ctrl-C: give up the prompt.
          finish(null);
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          typed = Array.from(typed).slice(0, -1).join('');
          continue;
        }
        typed += ch;
      }
    };
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

/** `host:port`, with brackets around an IPv6 host. */
function joinHostPort(host: string, port: number): string {
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}

/** Listen, and resolve to the bound server or reject with the listen error. */
async function listen(server: Server, host: string, port: number): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => reject(error);
    server.once('error', onError);
    server.listen(port, host, () => {
      server.removeListener('error', onError);
      resolve();
    });
  });
  return (server.address() as AddressInfo).port;
}

/** Stop cleanly: finish requests in flight, then close every connection. */
export async function shutdown(server: Server, graceMs = 10_000): Promise<void> {
  const closed = new Promise<void>((resolve) => server.close(() => resolve()));
  server.closeIdleConnections();
  const timer = setTimeout(() => server.closeAllConnections(), graceMs);
  timer.unref();
  await closed;
  clearTimeout(timer);
}

export interface RunOptions extends BuildOptions {
  /** Where startup errors are written. Default standard error. */
  stderr?: (text: string) => void;
  /** Resolves when the sidecar should stop. Default: SIGINT or SIGTERM. */
  stopSignal?: Promise<unknown>;
  /** Called with the server once it listens. */
  onListening?: (server: Server, port: number) => void;
}

/**
 * Start the sidecar and serve until stopped. Resolves to the exit code: 0
 * after a clean stop, 1 when it cannot start, 2 for a command line it cannot
 * understand.
 */
export async function main(argv: string[] = process.argv.slice(2), opts: RunOptions = {}): Promise<number> {
  const stderr = opts.stderr ?? ((text: string) => process.stderr.write(text));
  const log = opts.log ?? ((line: string) => process.stdout.write(line + '\n'));
  let args: SidecarArgs;
  try {
    args = parseArgs(argv, opts.env ?? process.env);
  } catch (e) {
    if (!(e instanceof UsageError)) throw e;
    stderr(`${PROGRAM}: ${e.message}\n${USAGE}`);
    return 2;
  }
  if (args.help) {
    process.stdout.write(USAGE);
    return 0;
  }

  let sidecar: Sidecar;
  try {
    sidecar = await buildSidecar(args, { ...opts, log });
  } catch (e) {
    if (!(e instanceof SidecarError)) throw e;
    stderr(`${PROGRAM}: ${e.message}\n`);
    return 1;
  }

  const server = createSidecarServer(sidecar);
  let port: number;
  try {
    port = await listen(server, args.host, args.port);
  } catch (e) {
    stderr(`${PROGRAM}: cannot listen on ${joinHostPort(args.host, args.port)}: ${(e as Error).message}\n`);
    return 1;
  }
  sidecar.logStartup(joinHostPort(args.host, port));
  opts.onListening?.(server, port);

  const stop =
    opts.stopSignal ?? Promise.race([once(process, 'SIGINT'), once(process, 'SIGTERM')]);
  await stop;
  await shutdown(server);
  return 0;
}
