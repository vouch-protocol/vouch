/**
 * Root shorthand and matching against the shared vector at
 * test-vectors/trusted-roots: each spelling names one DID (or is refused), and
 * a chain starts at a trusted root only when its first issuer equals the
 * normalized root character for character.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { normalizeRoot, TrustedRootError } from '../src/trusted-roots';

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'trusted-roots', 'vector.json'), 'utf8')
);

describe('trusted-roots vector: spellings', () => {
  for (const r of v.roots) {
    it(JSON.stringify(r.input), () => {
      if (r.normalized === null) expect(() => normalizeRoot(r.input)).toThrow(TrustedRootError);
      else expect(normalizeRoot(r.input)).toBe(r.normalized);
    });
  }
});

describe('trusted-roots vector: which issuer each root trusts', () => {
  const want = new Set((v.trusted as Array<[number, number]>).map(([i, j]) => `${i}:${j}`));
  it('matches exactly the listed pairs', () => {
    for (let i = 0; i < v.roots.length; i++) {
      const root = v.roots[i].normalized;
      for (let j = 0; j < v.issuers.length; j++) {
        const trusted = root !== null && v.issuers[j] === root;
        expect(trusted, `${v.roots[i].input} -> ${v.issuers[j]}`).toBe(want.has(`${i}:${j}`));
      }
    }
  });
});
