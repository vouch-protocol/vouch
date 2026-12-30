/**
 * delegate refuses a * in a grant's resource, with the words of the shared
 * vector (test-vectors/grant-star). In a grant * and ** are ordinary
 * characters: wildcards belong in policy rules.
 */

import * as fs from 'fs';
import * as path from 'path';

import { AgentIdentity } from '../src';

type Case = { resource: string; expect: { error?: string; granted?: boolean } };

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'grant-star', 'vector.json'), 'utf-8'),
) as { cases: Case[] };

describe('delegate with a * in the resource (test-vectors/grant-star)', () => {
  it('has cases that refuse and cases that grant', () => {
    expect(VECTOR.cases.some((c) => c.expect.error)).toBe(true);
    expect(VECTOR.cases.some((c) => c.expect.granted)).toBe(true);
  });

  it('delegate refuses a star in a grant and grants a plain name', async () => {
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const helper = await AgentIdentity.create(undefined, { persist: false });
    for (const c of VECTOR.cases) {
      const made = boss.delegate({ action: 'read', target: 'files', resource: c.resource, to: helper.did });
      if (c.expect.error !== undefined) {
        await expect(made, c.resource).rejects.toThrow(new Error(c.expect.error));
      } else {
        const grant = (await made) as { credentialSubject: { intent: { resource: string } } };
        expect(grant.credentialSubject.intent.resource, c.resource).toBe(c.resource);
      }
    }
  });
});
