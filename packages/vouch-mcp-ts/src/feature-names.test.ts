/** Every "mcp-guard:" name in sdks/features.json is there when you import this package. */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';

import * as guard from './index.js';

const list = JSON.parse(readFileSync(resolve(__dirname, '../../../sdks/features.json'), 'utf8')) as {
  features: { names: { typescript: unknown } }[];
};
const names = list.features
  .map((row) => String(row.names.typescript))
  .filter((name) => name.startsWith('mcp-guard:'))
  .map((name) => name.slice('mcp-guard:'.length));

it('has names to check', () => expect(names.length).toBeGreaterThan(0));

it.each(names)('%s', (name) => {
  expect((guard as Record<string, unknown>)[name]).toBeDefined();
});
