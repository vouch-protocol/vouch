/**
 * Test-only: start each run with no audit trail in this folder.
 *
 * A guard whose rules are written in code records its decisions in the
 * current folder, so every test run adds to ./vouch-audit.jsonl. Taking the
 * old one away keeps a run from paying for the runs before it.
 */
import { rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export default function setup(): void {
  for (const name of ['vouch-audit.jsonl', 'vouch-audit.jsonl.lock']) {
    rmSync(fileURLToPath(new URL(name, import.meta.url)), { force: true });
  }
}
