// Writes src/version.ts from package.json, so the SDK's VERSION is always the
// package's own version. It runs first in `npm run build`, and on its own in
// `npm version`. After changing the version in package.json by hand, run it
// yourself: node scripts/write-version.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

// Only a plain version is written into the source: numbers and dots, with an
// optional tag such as -rc.1.
if (typeof version !== 'string' || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/.test(version)) {
  throw new Error(`package.json has no usable version: ${JSON.stringify(version)}`);
}

const text = `// Written by scripts/write-version.mjs from package.json. Do not edit by hand.

/** The version of this SDK package, the same as in its package.json. */
export const VERSION: string = '${version}';
`;

const file = join(root, 'src', 'version.ts');
let current = null;
try {
  current = readFileSync(file, 'utf8');
} catch {
  // Not written yet.
}
if (current !== text) writeFileSync(file, text);
