/**
 * The handshake trust-policy vector: a did:web or did:webvh peer is trusted
 * when its domain plus path is a trusted name, the same verdict as the Python
 * reference. A bare-domain entry never covers a path under it.
 */

import * as fs from 'fs';
import * as path from 'path';

import { TrustPolicy } from '../src';

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/trust_policy_vector.json'), 'utf8')
) as { cases: { name: string; did: string; trustedDomains: string[]; trusted: boolean }[] };

test('the vector has the path cases', () => {
  expect(VECTOR.cases.length).toBeGreaterThanOrEqual(15);
});

test.each(VECTOR.cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
  const policy = new TrustPolicy({ trustedDomains: c.trustedDomains });
  expect(policy.isTrusted(c.did)).toBe(c.trusted);
});
