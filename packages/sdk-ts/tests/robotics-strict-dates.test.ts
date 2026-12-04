/**
 * Embodiment, custody and DTN read times with the shared strict protocol-time
 * parser: no calendar rollover, no 24:00, no :60. An end date that does not
 * parse makes the credential unusable; it is never read as open-ended.
 */

import { CONSEQUENCE_CRITICAL, checkNoFork } from '../src';
import { evaluateFreshness } from '../src/robotics/dtn';

const BAD = [
  '2026-02-30T00:00:00Z', // rolls over to March in Date.UTC
  '2026-01-01T24:00:00Z',
  '2026-01-01T23:59:60Z',
  '2026-13-01T00:00:00Z',
  'not a time',
  '',
];

function embodiment(body: string, validFrom: string, validUntil?: string): Record<string, unknown> {
  const e: Record<string, unknown> = { validFrom, credentialSubject: { id: 'did:web:mind.example', body } };
  if (validUntil !== undefined) e.validUntil = validUntil;
  return e;
}

describe.each(BAD)('time %j', (bad) => {
  test('an embodiment end that does not parse is refused, never open-ended', () => {
    expect(checkNoFork([embodiment('body-a', '2026-01-01T00:00:00Z', bad)]).ok).toBe(false);
  });

  test('an embodiment start that does not parse is refused', () => {
    expect(checkNoFork([embodiment('body-a', bad)]).ok).toBe(false);
  });

  test('a revocation snapshot with that end fails closed', () => {
    const verdict = evaluateFreshness(
      CONSEQUENCE_CRITICAL,
      { validFrom: '2026-01-01T00:00:00Z', validUntil: bad },
      new Date('2026-01-01T00:01:00Z')
    );
    expect(verdict.allow).toBe(false);
  });
});

test('a clean handover still passes', () => {
  const r = checkNoFork([
    embodiment('body-a', '2026-01-01T00:00:00Z', '2026-01-01T01:00:00Z'),
    embodiment('body-b', '2026-01-01T01:00:00Z'),
  ]);
  expect(r.ok).toBe(true);
});
