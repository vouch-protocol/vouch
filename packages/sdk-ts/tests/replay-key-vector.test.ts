/**
 * The replay store key against the shared vector at test-vectors/replay-key:
 * hex(SHA-256(issuer || 0x00 || SHA-256(proofValue))), the same in every
 * language, so stores can be shared between them.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { replayKey } from '../src/replay';

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'replay-key', 'vector.json'), 'utf8')
);

describe('replay-key vector', () => {
  for (const c of v.cases) {
    it(c.name, () => expect(replayKey(c.issuer, c.proofValue)).toBe(c.key));
  }
});
