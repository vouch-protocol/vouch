#!/usr/bin/env node
/**
 * `vouch-sidecar-ts`: find the Go sidecar binary and run it.
 *
 * The signing sidecar is one program, the Go `vouch-sidecar` binary. This
 * command runs it with exactly the flags it was given; `vouch-sidecar-ts
 * --help` lists them. When no binary is found it downloads the ready-made one
 * for this platform and checks its SHA-256 before running it (see launcher.ts).
 * Use `SidecarClient` to talk to it.
 */

import { BinaryNotFoundError, findOrDownloadSidecarBinary, NOT_FOUND_STATUS, runSidecar } from './launcher';

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

findOrDownloadSidecarBinary().then(
  (binary) =>
    runSidecar(binary, process.argv.slice(2)).then(
      (code) => process.exit(code),
      (error: unknown) => {
        process.stderr.write(`vouch-sidecar-ts: ${message(error)}\n`);
        process.exit(1);
      }
    ),
  (error: unknown) => {
    process.stderr.write(`vouch-sidecar-ts: ${message(error)}\n`);
    process.exit(error instanceof BinaryNotFoundError ? NOT_FOUND_STATUS : 1);
  }
);
