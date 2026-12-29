/**
 * The TypeScript delegation validator MUST produce the same verdicts as the
 * Rust core on the shared interop vectors.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, it, expect } from 'vitest';

import { validateChainJson } from '../src/attenuation';

const vectorPath = path.join(process.cwd(), '..', '..', 'test-vectors', 'delegation-attenuation', 'vector.json');
const vectors = JSON.parse(fs.readFileSync(vectorPath, 'utf8'));

/**
 * The request text a case sends: `requestJson` as is, otherwise `request`
 * serialised, with the value at `inflate.path` first set to `inflate.char`
 * repeated `inflate.count` times when the case has `inflate`.
 */
function requestText(c: {
  requestJson?: string;
  request?: unknown;
  inflate?: { path: Array<string | number>; char: string; count: number };
}): string {
  if (typeof c.requestJson === 'string') return c.requestJson;
  const req = JSON.parse(JSON.stringify(c.request ?? null));
  if (c.inflate) {
    let at = req;
    const p = c.inflate.path;
    for (const k of p.slice(0, -1)) at = at[k];
    at[p[p.length - 1]] = c.inflate.char.repeat(c.inflate.count);
  }
  return JSON.stringify(req);
}

describe('delegation attenuation interop vectors', () => {
  for (const c of vectors.cases) {
    it(c.name, () => {
      const verdict = JSON.parse(validateChainJson(requestText(c)));
      expect(verdict.valid).toBe(c.expect.valid);
      if (!c.expect.valid) {
        expect(verdict.code).toBe(c.expect.code);
        for (const field of ['dimension', 'limit', 'linkIndex', 'reason']) {
          if (field in c.expect) expect(verdict[field]).toBe(c.expect[field]);
        }
      }
    });
  }
});
