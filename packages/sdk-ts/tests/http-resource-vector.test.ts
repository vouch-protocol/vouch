/**
 * The default HTTP resource against the shared vector at
 * test-vectors/http-resource: `METHOD <url>`, plus `#sha256:<hex>` of the body
 * for POST, PUT, PATCH and DELETE with a body, the same as Python's
 * vouch.guard.http_resource.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { httpResource } from '../src/guard';

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'http-resource', 'vector.json'), 'utf8')
);

describe('http-resource vector', () => {
  for (const c of v.cases) {
    it(c.name, () => {
      const body = c.bodyHex === null ? undefined : new Uint8Array(Buffer.from(c.bodyHex, 'hex'));
      expect(httpResource(c.method, c.url, body)).toBe(c.resource);
    });
  }
});
