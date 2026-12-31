/**
 * The TypeScript leg of tests/test_limit_file_shared.py: runs each step on a
 * limit file with the TypeScript FileLimitStore and writes what it answered.
 *
 *   vite-node tests/xlang/limit_file_runner.ts <steps.json> <answers.json>
 *
 * A step is {"op": "read", "path", "key"} or {"op": "swap", "path", "key",
 * "old", "new"}. An answer is {"stored"}, {"swapped"} or {"error"}.
 */

import * as fs from 'fs';

import { FileLimitStore } from '../../packages/sdk-ts/src/limits/store';

type Step = { op: 'read' | 'swap'; path: string; key: string; old?: string | null; new?: string };

const [inPath, outPath] = process.argv.slice(2).filter((a) => a !== '--');
const steps = JSON.parse(fs.readFileSync(inPath, 'utf8')) as Step[];
const answers = steps.map((step) => {
  try {
    const store = new FileLimitStore(step.path);
    if (step.op === 'read') return { stored: store.read(step.key) };
    return { swapped: store.swap(step.key, step.old ?? null, step.new as string, null) };
  } catch (error) {
    return { error: String((error as Error).message) };
  }
});
fs.writeFileSync(outPath, JSON.stringify(answers));
