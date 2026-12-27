/**
 * Where there is no file system (a browser, an edge runtime), revoke and
 * unrevoke say they need Node, and change nothing.
 */

import { describe, expect, test, vi } from 'vitest';

vi.mock('../src/node-builtin', async (original) => ({
  ...(await original<typeof import('../src/node-builtin')>()),
  nodeBuiltin: () => undefined,
}));

import { PolicyError, revoke, revoked, unrevoke } from '../src/index';

describe('without Node', () => {
  test('revoke needs Node', () => {
    expect(() => revoke('did:web:agent.example', { policy: 'vouch-policy.json' })).toThrow(
      new PolicyError('revoke needs Node: it changes a file'),
    );
    expect(() => unrevoke('did:web:agent.example', { policy: 'vouch-policy.json' })).toThrow(
      new PolicyError('unrevoke needs Node: it changes a file'),
    );
    expect(() => revoked({ policy: 'vouch-policy.json' })).toThrow(/^revoked needs Node/);
  });
});
