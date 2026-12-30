#!/usr/bin/env node
/**
 * `vouch-sidecar-ts`: find the Go sidecar binary and run it.
 *
 * The signing sidecar is one program, the Go `vouch-sidecar` binary. This
 * command runs it with exactly the flags it was given; `vouch-sidecar-ts
 * --help` lists them. When no binary is found it downloads the ready-made one
 * for this platform and checks its SHA-256 before running it (see launcher.ts).
 * `--help` never downloads. Use `SidecarClient` to talk to it.
 */

import { helpForGroup, helpForMessage } from '../help';
import {
  BinaryNotFoundError,
  findOrDownloadSidecarBinary,
  findSidecarBinary,
  launcherHelp,
  NOT_FOUND_STATUS,
  runSidecar,
  wantsHelp,
} from './launcher';

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** The error line, then one line on what to do next (fixed text from the help table). */
function report(error: unknown): void {
  const line = `vouch-sidecar-ts: ${message(error)}`;
  const help =
    error instanceof BinaryNotFoundError ? helpForGroup('sidecar-binary') : helpForMessage(line);
  process.stderr.write(`${line}\n${help === undefined ? '' : `What to do: ${help}\n`}`);
}

/** The installed binary, or undefined when there is none. Never downloads. */
function installedBinary(): string | undefined {
  try {
    return findSidecarBinary();
  } catch (error) {
    if (error instanceof BinaryNotFoundError) return undefined;
    throw error;
  }
}

async function main(args: string[]): Promise<number> {
  let binary: string;
  try {
    if (wantsHelp(args)) {
      // A help request never downloads: an installed binary prints its own
      // flags, and with none this prints what the command does.
      const installed = installedBinary();
      if (installed === undefined) {
        await new Promise<void>((resolve) => process.stdout.write(launcherHelp(), () => resolve()));
        return 0;
      }
      binary = installed;
    } else {
      binary = await findOrDownloadSidecarBinary();
    }
  } catch (error) {
    report(error);
    return error instanceof BinaryNotFoundError ? NOT_FOUND_STATUS : 1;
  }
  try {
    return await runSidecar(binary, args);
  } catch (error) {
    report(error);
    return 1;
  }
}

void main(process.argv.slice(2)).then((code) => process.exit(code));
