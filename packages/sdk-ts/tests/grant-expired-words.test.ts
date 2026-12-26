import { describe, expect, it } from 'vitest';
import { Agent, codeFor } from '../src';

const FIRST = 'Delegation refused: the parent grant has expired';
const ADVICE =
  'Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for).';

describe('an expired grant', () => {
  it('says when it ended and what to do', async () => {
    const owner = await Agent.create(undefined, { persist: false });
    const helper = await Agent.create(undefined, { persist: false });
    const other = await Agent.create(undefined, { persist: false });
    const scope = { action: 'read', target: 'files', resource: 'reports' };
    const grant = await owner.delegate({ ...scope, to: helper.did, validSeconds: 1 });
    const [one] = [grant].flat();
    await new Promise((done) => setTimeout(done, 1100));

    const said = await helper
      .delegate({ ...scope, to: other.did, parentCredential: grant })
      .then(() => '', (error: Error) => error.message);

    const ended = (one.validUntil as string).slice(0, 16).replace('T', ' ');
    expect(said).toContain(`${FIRST}. This permission ended at ${ended} UTC. ${ADVICE}`);
    expect(codeFor(said)).toBe('outside_validity_window');
  });
});
