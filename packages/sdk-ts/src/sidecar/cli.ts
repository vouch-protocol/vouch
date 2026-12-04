#!/usr/bin/env node
/**
 * `vouch-sidecar-ts`: find the Go sidecar binary and run it.
 *
 * The signing sidecar is one program, the Go `vouch-sidecar` binary. This
 * command runs it with exactly the flags it was given; `vouch-sidecar-ts
 * --help` lists them. Use `SidecarClient` to talk to it.
 */

import { BinaryNotFoundError, findSidecarBinary, NOT_FOUND_STATUS, runSidecar } from './launcher';

try {
  const binary = findSidecarBinary();
  runSidecar(binary, process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error: unknown) => {
      process.stderr.write(`vouch-sidecar-ts: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exit(1);
    }
  );
} catch (error) {
  process.stderr.write(`vouch-sidecar-ts: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(error instanceof BinaryNotFoundError ? NOT_FOUND_STATUS : 1);
}
