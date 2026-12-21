/**
 * The policy rules against the shared cases at test-vectors/policy-rules: the
 * same rules, the same calls, the same answers and reasons as in Python and Go.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { loadRules, parseRules } from '../src';

const folder = path.join(__dirname, '..', '..', '..', 'test-vectors', 'policy-rules');
const read = (name: string) => JSON.parse(fs.readFileSync(path.join(folder, name), 'utf8'));
const shared = read('cases.json');

describe('policy rules: calls', () => {
  const ordinary = loadRules(read(shared.default_rules));
  for (const c of shared.cases) {
    it(c.name, () => {
      const rules = c.rules === undefined ? ordinary : loadRules(c.rules);
      const { allow, reason, ruleId } = rules.check(c.did ?? shared.did, c.action, c.target, c.resource);
      expect({ allow, reason }).toEqual({ allow: c.expect.allow, reason: c.expect.reason });
      if (c.expect.rule_id !== undefined) expect(ruleId).toBe(c.expect.rule_id);
    });
  }
});

describe('policy rules: files', () => {
  // A YAML file needs a parser of the caller's, so those are Python's to check.
  for (const c of read('rules-load.json').cases.filter((one: { ext: string }) => one.ext === 'json')) {
    it(c.name, () => {
      const text = c.text ?? c.text_parts.map(([unit, count]: [string, number]) => unit.repeat(count)).join('');
      expect(parseRules(text, 'rules.json').ok ? 'ok' : 'deny_all').toBe(c.expect);
    });
  }
});
