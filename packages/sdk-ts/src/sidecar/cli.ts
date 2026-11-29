#!/usr/bin/env node
/**
 * Entry point of the TypeScript Vouch Protocol sidecar (`vouch-sidecar-ts`).
 * See `./run.ts` for the flags and `./server.ts` for the HTTP contract.
 */

import { main } from './run';

main().then(
  (code) => process.exit(code),
  (error: unknown) => {
    process.stderr.write(`vouch-sidecar-ts: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
);
