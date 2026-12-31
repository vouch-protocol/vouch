/**
 * The identity-chain pinned-keys vector (test-vectors/identity-chain-pins).
 *
 * A pinned key finds a DID's key. It never makes that DID a starting point
 * for the action's chain of grants: the chain must start at `trustedRoot`.
 * Every SDK runs these same cases and must give the same answer.
 */

import * as fs from 'fs';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';

import { verifyIdentityChain } from '../src/root-of-trust';

type Obj = Record<string, unknown>;
interface PinsCase {
  name: string;
  trustedRoot: string;
  recognized: Obj;
  identity: Obj;
  action: Obj;
  expected: { ok: boolean; reason: string | null };
}

const vector = JSON.parse(
  fs.readFileSync(
    fileURLToPath(new URL('../../../test-vectors/identity-chain-pins/vector.json', import.meta.url)),
    'utf8'
  )
) as { trustedRoot: string; pinnedKeys: Record<string, string>; recognized: Obj; cases: PinsCase[] };

function check(identity: Obj, action: Obj, overrides: Obj = {}, recognized: Obj = vector.recognized) {
  return verifyIdentityChain(identity, recognized, {
    trustedRoot: vector.trustedRoot,
    actionCredential: action,
    pinnedKeys: vector.pinnedKeys,
    requirePostQuantum: false,
    replayStore: false,
    ...overrides,
  });
}

function byName(name: string): PinsCase {
  const found = vector.cases.find((c) => c.name === name);
  if (!found) throw new Error(`case ${name} is missing`);
  return found;
}

describe('identity-chain pinned-keys vector', () => {
  it('has the five cases', () => {
    expect(vector.cases.map((c) => c.name).sort()).toEqual(
      [
        'did_web_agent_pinned_key_no_chain_passes',
        'forged_chain_refused',
        'grant_from_pinned_only_did_refused',
        'grant_from_trusted_root_passes',
        'pinned_did_web_root_named_as_trusted_root_passes',
      ].sort()
    );
  });

  for (const c of vector.cases) {
    it(c.name, async () => {
      const result = await check(c.identity, c.action, { trustedRoot: c.trustedRoot }, c.recognized);
      expect(result.ok, String(result.reason)).toBe(c.expected.ok);
      expect(result.reason ?? null).toBe(c.expected.reason);
    });
  }

  it('a grant from a DID that is only pinned is refused, and the same grant from the root passes', async () => {
    const pinned = byName('grant_from_pinned_only_did_refused');
    expect((await check(pinned.identity, pinned.action)).ok).toBe(false);
    const root = byName('grant_from_trusted_root_passes');
    expect((await check(root.identity, root.action)).ok).toBe(true);
  });

  it('each refusal has its own reason', () => {
    expect(byName('grant_from_pinned_only_did_refused').expected.reason).toBe('action_chain_untrusted_root');
    expect(byName('forged_chain_refused').expected.reason).toBe('action_proof_invalid');
  });

  it('a did:web root is found only through its pin', async () => {
    const c = byName('pinned_did_web_root_named_as_trusted_root_passes');
    const pins = { ...vector.pinnedKeys };
    delete pins['did:web:root.example'];
    const result = await check(c.identity, c.action, { trustedRoot: c.trustedRoot, pinnedKeys: pins }, c.recognized);
    expect(result.ok).toBe(false);
  });

  it('a grant from the root passes with no pinned keys at all', async () => {
    const c = byName('grant_from_trusted_root_passes');
    const result = await check(c.identity, c.action, { pinnedKeys: undefined });
    expect(result.ok, String(result.reason)).toBe(true);
  });

  it('a did:web agent without its pinned key is refused', async () => {
    const c = byName('did_web_agent_pinned_key_no_chain_passes');
    const pins = { ...vector.pinnedKeys };
    delete pins['did:web:agent.example'];
    expect((await check(c.identity, c.action, { pinnedKeys: pins })).ok).toBe(false);
  });

  it('a did:web agent with the wrong pinned key is refused', async () => {
    const c = byName('did_web_agent_pinned_key_no_chain_passes');
    const pins = { ...vector.pinnedKeys, 'did:web:agent.example': vector.pinnedKeys['did:web:pinned.example'] };
    expect((await check(c.identity, c.action, { pinnedKeys: pins })).ok).toBe(false);
  });

  it('a tampered action under the root grant is refused', async () => {
    const c = byName('grant_from_trusted_root_passes');
    const action = JSON.parse(JSON.stringify(c.action)) as Obj;
    ((action.credentialSubject as Obj).intent as Obj).resource = 'https://store.example/orders/2';
    expect((await check(c.identity, action)).ok).toBe(false);
  });
});
