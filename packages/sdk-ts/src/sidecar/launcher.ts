/**
 * Finding and running the Go sidecar binary (`vouch-sidecar`).
 *
 * Where it looks, in order: VOUCH_SIDECAR_BIN (the path to the binary),
 * `vouch-sidecar` on the PATH, then where `go install` puts it ($GOBIN,
 * $GOPATH/bin, ~/go/bin). There is no download: when none is found the
 * command says how to get one and exits with status 127.
 */

import { spawn } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export const BINARY_ENV = 'VOUCH_SIDECAR_BIN';
export const NOT_FOUND_STATUS = 127;

export const INSTALL_HELP =
  'vouch-sidecar-ts runs the Go sidecar binary (vouch-sidecar), and none was found.\n' +
  'Get it one of these ways:\n' +
  '  go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest\n' +
  '  docker run ghcr.io/vouch-protocol/sidecar:latest   (the container image)\n' +
  `Or set ${BINARY_ENV} to the path of a vouch-sidecar binary you already have.`;

export class BinaryNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BinaryNotFoundError';
  }
}

function executable(file: string): boolean {
  try {
    if (!fs.statSync(file).isFile()) return false;
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** The path of the Go sidecar binary; throws BinaryNotFoundError when there is none. */
export function findSidecarBinary(env: NodeJS.ProcessEnv = process.env): string {
  const named = env[BINARY_ENV];
  if (named) {
    if (!executable(named)) {
      throw new BinaryNotFoundError(`${BINARY_ENV} is ${JSON.stringify(named)}, which is not an executable file`);
    }
    return named;
  }
  const exe = process.platform === 'win32' ? 'vouch-sidecar.exe' : 'vouch-sidecar';
  const folders = (env.PATH ?? '').split(path.delimiter).filter(Boolean);
  if (env.GOBIN) folders.push(env.GOBIN);
  for (const gopath of (env.GOPATH ?? '').split(path.delimiter).filter(Boolean)) {
    folders.push(path.join(gopath, 'bin'));
  }
  folders.push(path.join(env.HOME ?? os.homedir(), 'go', 'bin'));
  for (const folder of folders) {
    const candidate = path.join(folder, exe);
    if (executable(candidate)) return candidate;
  }
  throw new BinaryNotFoundError(INSTALL_HELP);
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
