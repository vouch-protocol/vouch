import { describe, expect, it, vi } from 'vitest';
import { AgentIdentity, codeFor } from '../src';

const FIRST = 'Delegation refused: the parent grant has expired';
const ADVICE =
  'Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for).';

describe('an expired grant', () => {
  it('says when it ended and what to do', async () => {
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const helper = await AgentIdentity.create(undefined, { persist: false });
    const other = await AgentIdentity.create(undefined, { persist: false });
    const scope = { action: 'read', target: 'files', resource: 'reports' };
    // The grant is made at a fixed time long past, so it has ended.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-05-01T10:00:00Z'));
    const grant = await owner.delegate({ ...scope, to: helper.did, validSeconds: 300 });
    vi.useRealTimers();

    const said = await helper
      .delegate({ ...scope, to: other.did, parentCredential: grant })
      .then(() => '', (error: Error) => error.message);

    expect(said).toContain(`${FIRST}. This permission ended at 2026-05-01 10:05 UTC. ${ADVICE}`);
    expect(codeFor(said)).toBe('outside_validity_window');
  });
});
