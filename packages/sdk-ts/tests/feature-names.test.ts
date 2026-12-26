/** Every TypeScript name in sdks/features.json is there when you import the SDK. */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import * as sdk from '../src/index';

type Cell = string | { today?: string };

const list = JSON.parse(
  readFileSync(fileURLToPath(new URL('../../../sdks/features.json', import.meta.url)), 'utf8'),
) as { features: { id: string; names: { typescript: Cell } }[] };

/** `Guard.check` is the method of that name, on the class or on what it makes. */
function lookUp(name: string): unknown {
  const [first, method] = name.split('.');
  const found = (sdk as Record<string, any>)[first];
  return method === undefined ? found : (found?.[method] ?? found?.prototype?.[method]);
}

describe('the feature list', () => {
  for (const { id, names } of list.features) {
    const name = typeof names.typescript === 'string' ? names.typescript : names.typescript.today;
    // "mcp-guard:..." names are in the other package, which checks them itself.
    if (name === undefined || name.startsWith('mcp-guard:')) continue;
    it(`${id}: ${name}`, () => expect(lookUp(name)).toBeDefined());
  }

  it('notices a name that is not there', () => {
    expect(lookUp('guardTwice')).toBeUndefined();
    expect(lookUp('Guard.checkTwice')).toBeUndefined();
  });
});
