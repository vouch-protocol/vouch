/**
 * Which rules files load and which are refused, against the shared cases at
 * test-vectors/policy-rules/rules-load.json. The calls themselves are checked in
 * src/policy/rules.test.ts. A YAML file is read by a parser of the caller's, so
 * those cases are Python's.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { parseRules } from '../src';

const file = path.join(__dirname, '..', '..', '..', 'test-vectors', 'policy-rules', 'rules-load.json');
const { cases } = JSON.parse(fs.readFileSync(file, 'utf8'));

describe('policy rules files', () => {
  for (const c of cases.filter((one: { ext: string }) => one.ext === 'json')) {
    it(c.name, () => {
      const text = c.text ?? c.text_parts.map(([unit, count]: [string, number]) => unit.repeat(count)).join('');
      expect(parseRules(text, 'rules.json').ok ? 'ok' : 'deny_all').toBe(c.expect);
    });
  }
});
