/**
 * The shared replica-grant vector (TypeScript side,
 * test-vectors/delegation-chain/replica.json): a chain that goes on past a
 * replica grant is `replica_chain_too_long`, and a replica grant never signs
 * another grant. Python, Rust and Go read the same vector.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { REPLICA_OF, chainBindingProblem, checkGrantChain, isReplicaGrant } from '../src/grant-chain';

const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/delegation-chain/replica.json'), 'utf8')
);

describe('replica grants (shared vector)', () => {
  it('has the shared cases', () => {
    expect(vector.replica_of).toBe(REPLICA_OF);
    expect(vector.chain_binding_cases).toHaveLength(4);
    expect(vector.check_cases).toHaveLength(4);
    expect(isReplicaGrant(vector.check_cases[0].grants[0])).toBe(true);
  });
  for (const c of vector.chain_binding_cases) {
    it(`chainBindingProblem: ${c.name}`, () => {
      expect(chainBindingProblem(c.chain)).toBe(c.expected_reason);
    });
  }
  for (const c of vector.check_cases) {
    it(`checkGrantChain: ${c.name}`, () => {
      if (c.expected_error) expect(() => checkGrantChain(c.grants, c.intent)).toThrow(c.expected_message);
      else expect(() => checkGrantChain(c.grants, c.intent)).not.toThrow();
    });
  }
});
