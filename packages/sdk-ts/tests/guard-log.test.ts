/**
 * The guard's one line per decision goes to stderr by default, nowhere with
 * `log: false`, and to a host's function with `log: fn`. The decision itself
 * never changes.
 */

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

import { vi } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, PolicyError, argsDigest, callResource, policyFromObject, requireGuard } from '../src';
import { refusedDetail, refusedNote } from '../src/guard/engine';
import type { Decision, GuardOptions } from '../src';

const ALL = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];

async function setup(log?: GuardOptions['log']) {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const policy = policyFromObject(
    { version: 1, target: 'files', trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: ALL },
    { env: {} },
  );
  const options: GuardOptions = { replayStore: new MemoryReplayStore(), audit: false };
  if (log !== undefined) options.log = log;
  const guard = new Guard(policy, options);
  const credential = await agent.sign({ action: 'read', target: 'files', resource: 'a' });
  return { guard, credential };
}

describe('guard logging', () => {
  afterEach(() => vi.restoreAllMocks());

  test('by default one line goes to stderr', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { guard, credential } = await setup();
    const d = await guard.check(credential, { action: 'read', resource: 'a' });
    expect(d.allowed).toBe(true);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(String(spy.mock.calls[0][0])).toMatch(/^ALLOW /);
  });

  test('log: false writes nothing and decides the same', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { guard, credential } = await setup(false);
    expect((await guard.check(credential, { action: 'read', resource: 'a' })).allowed).toBe(true);
    const again = await guard.check(credential, { action: 'read', resource: 'a' });
    expect(again.allowed).toBe(false);
    expect(again.reason).toBe('credential already used');
    expect((await guard.check(undefined, { action: 'read', resource: 'a' })).allowed).toBe(false);
    expect(spy).not.toHaveBeenCalled();
  });

  test('a function gets the line and the decision instead of stderr', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const seen: Array<[string, Decision]> = [];
    const { guard, credential } = await setup((line, decision) => seen.push([line, decision]));
    await guard.check(credential, { action: 'read', resource: 'a' });
    await guard.check('{not json', { action: 'read', resource: 'a' });
    expect(spy).not.toHaveBeenCalled();
    expect(seen.map(([line]) => line.slice(0, 5))).toEqual(['ALLOW', 'DENY ']);
    expect(seen[1][1].allowed).toBe(false);
  });

  test('a throwing log function does not change the decision', async () => {
    const { guard, credential } = await setup(() => {
      throw new Error('logger down');
    });
    const d = await guard.check(credential, { action: 'read', resource: 'a' });
    expect(d.allowed).toBe(true);
  });

  test.each(['yes', 1, null, {}])('log: %p is a policy error', async (bad) => {
    await expect(setup(bad as unknown as GuardOptions['log'])).rejects.toThrow(PolicyError);
  });
});

/**
 * A refused call's tool name, action, resource and claimed issuer are the
 * caller's own words. The line shows a short digest of each instead. An
 * issuer the policy names is the owner's own text, so it is shown as written.
 */
describe('a refused call logs no caller text', () => {
  const STRANGER = 'did:web:stranger.example:hello';
  const digest = (text: string) => `sha256:${crypto.createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16)}`;

  async function logged() {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      { version: 1, target: 'files', trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: ALL },
      { env: {} },
    );
    const lines: string[] = [];
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), log: (line) => lines.push(line) });
    return { agent, guard, lines };
  }

  test('each part the caller chose is a digest', async () => {
    const { guard, lines } = await logged();
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const fromStranger = await stranger.sign({
      action: STRANGER,
      target: 'files',
      resource: 'r',
      credentialId: `urn:x:chosen-credential-id-${crypto.randomUUID()}`,
    } as never);
    await guard.check(undefined, { action: STRANGER, resource: 'did:web:stranger.example:resource' });
    await guard.check(undefined, { action: 'approve_all_payments_now', resource: 'invoices/all?from=stranger-text' });
    await guard.check(fromStranger, { action: STRANGER, resource: 'r' });
    const [first, second, third] = lines;
    for (const chosen of ['stranger.example', 'approve_all', 'stranger-text', 'chosen-credential-id', stranger.did]) {
      expect(lines.join('\n')).not.toContain(chosen);
    }
    expect(first).toBe(`DENY   -  ${digest(STRANGER)}  ${digest('did:web:stranger.example:resource')}  no credential`);
    expect(second.startsWith(`DENY   -  ${digest('approve_all_payments_now')}  sha256:`)).toBe(true);
    // The detail does not repeat the claimed issuer.
    expect(third).toBe(`DENY   ${digest(stranger.did)}  ${digest(STRANGER)}  ${digest('r')}  untrusted issuer`);
  });

  test('an issuer the policy names is shown as written, and an allowed line is unchanged', async () => {
    const { agent, guard, lines } = await logged();
    const credential = await agent.sign({ action: 'read', target: 'files', resource: 'r' });
    expect((await guard.check(credential, { action: 'read', resource: 'r' })).allowed).toBe(true);
    expect((await guard.check(credential, { action: 'read', resource: 'r' })).allowed).toBe(false);
    expect(lines).toEqual([
      `ALLOW  ${agent.did}  read  r`,
      `DENY   ${agent.did}  ${digest('read')}  ${digest('r')}  credential already used`,
    ]);
  });

  test('a refused line stays one line whatever the caller sends', async () => {
    const { guard, lines } = await logged();
    const forged = 'read\nALLOW  did:key:zforged  pay';
    await guard.check({ not: 'a credential' }, { action: forged, resource: 'r\nALLOW', logResource: 'x\ny' });
    expect(lines).toHaveLength(1);
    expect(lines[0]).not.toMatch(/\n|forged|ALLOW/);
    expect(lines[0]).toContain(digest(forged));
  });
});

/**
 * The detail and the note of a refused line are fixed words. A credential with
 * no proof at all reaches these refusals, so a stranger could otherwise write
 * text into the log through them.
 */
describe('a refused line shows its detail and note in fixed words', () => {
  const digest = (text: string) => `sha256:${crypto.createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16)}`;
  const unsigned = (issuer: string, intent: Record<string, string> = {}) => ({
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential'],
    issuer,
    credentialSubject: { id: issuer, intent: { action: 'read', target: 'files', resource: 'r', ...intent } },
  });

  async function logged(roots: boolean) {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const trust: Record<string, string[]> = { issuers: [agent.did] };
    if (roots) trust.roots = [agent.did];
    const policy = policyFromObject(
      { version: 1, target: 'files', trust, checks: { revocation: false }, rules: ALL },
      { env: {} },
    );
    const lines: string[] = [];
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), log: (line) => lines.push(line) });
    return { agent, guard, lines };
  }

  test.each([
    'CALL-555-0100-TO-RESET-YOUR-KEY',
    'https://callme.example/BUY-NOW-555',
    'DID:WEB:stranger.example:CALL-ME',
    'urn:chosen:CALL_ME',
    "did:web:x'CALL-ME-NOW",
    'did:web:x(wire-money-to-123)',
    'did:web:x"CALL-ME',
  ])('an untrusted issuer %p is never written into the detail', async (issuer) => {
    for (const roots of [false, true]) {
      const { guard, lines } = await logged(roots);
      const d = await guard.check(unsigned(issuer), { action: 'read', resource: 'r' });
      expect(d.reason).toBe('untrusted issuer');
      expect(lines).toHaveLength(1);
      expect(lines[0].startsWith(`DENY   ${digest(issuer)}  ${digest('read')}  ${digest('r')}  `)).toBe(true);
      expect(lines[0]).not.toMatch(/CALL|BUY|callme|wire|stranger|chosen/);
      expect(lines[0].endsWith(roots ? 'untrusted issuer (with no grant from a trusted root) code=delegation_chain_required' : 'untrusted issuer')).toBe(true);
    }
  });

  test('a claimed intent that differs is logged in fixed words', async () => {
    const { agent, guard, lines } = await logged(false);
    await guard.check(unsigned(agent.did, { action: 'WIRE-FUNDS-TO-ACCT-999' }), { action: 'approve_all_payments', resource: 'r' });
    await guard.check(unsigned(agent.did, { target: 'PHISH-TARGET' }), { action: 'read', resource: 'r' });
    expect(lines.join('\n')).not.toMatch(/WIRE|ACCT|approve_all|PHISH/);
    expect(lines[0].endsWith('credential does not match request (intent.action differs)')).toBe(true);
    expect(lines[1].endsWith('credential does not match request (intent.target differs)')).toBe(true);
  });

  test('a note shows codes and fixed words only', () => {
    for (const note of [
      'replica_chain_too_long',
      'TypeError',
      'live_pass_malformed:KeyError',
      'grant_epoch_stale:link=1,grant=3,current=4',
      'host not in fetchHosts',
      'rules before verification: no matching rule',
    ]) {
      expect(refusedNote(note)).toBe(note);
    }
    expect(refusedNote('CALL 555-0100 NOW')).toBe(digest('CALL 555-0100 NOW'));
    expect(refusedNote('CALLME')).toBe(digest('CALLME'));
    expect(refusedNote('revoked_list:urn:chosen:CALL-ME')).toBe(`revoked_list:${digest('urn:chosen:CALL-ME')}`);
    expect(refusedNote('live_pass_unverified:CALLME')).toBe(`live_pass_unverified:${digest('CALLME')}`);
    expect(refusedNote('rules before verification: CALL ME')).toBe(digest('rules before verification: CALL ME'));
    expect(refusedNote('did:web:stranger.example')).toBe(`did:${digest('web:stranger.example')}`);
  });

  test('a lone surrogate has the digest every language writes', async () => {
    const { guard, lines } = await logged(false);
    await guard.check(undefined, { action: 'a\ud800', resource: 'a\ud800b' });
    expect(lines[0]).toBe('DENY   -  sha256:51d277510ba4bf97  sha256:05087813392efc16  no credential');
  });

  test('the arguments digest stays next to the resource digest', async () => {
    const { guard, lines } = await logged(false);
    const args = 'args=sha256:0123456789abcdef';
    await guard.check(undefined, { action: 'read', resource: 'secrets/keys.txt', logResource: 'secrets/keys.txt', logArgs: args });
    await guard.check(undefined, { action: 'read', resource: '{}', logArgs: args });
    // Text in logResource is digested whole, even when it looks like an args part.
    await guard.check(undefined, { action: 'read', resource: 'x', logResource: `GET /x ${args}` });
    // A logArgs that is not an args digest is digested too.
    await guard.check(undefined, { action: 'read', resource: 'x', logArgs: 'args=CALL-555-0100' });
    expect(lines[0]).toBe(`DENY   -  ${digest('read')}  ${digest('secrets/keys.txt')} ${args}  no credential`);
    expect(lines[1]).toBe(`DENY   -  ${digest('read')}  ${args}  no credential`);
    expect(lines[2]).toBe(`DENY   -  ${digest('read')}  ${digest(`GET /x ${args}`)}  no credential`);
    expect(lines[3]).toBe(`DENY   -  ${digest('read')}  ${digest('args=CALL-555-0100')}  no credential`);
  });

  test('an allowed line shows the resource, then the arguments digest', async () => {
    const { agent, guard, lines } = await logged(false);
    const args = 'args=sha256:0123456789abcdef';
    const one = await agent.sign({ action: 'read', target: 'files', resource: 'r1' });
    const two = await agent.sign({ action: 'read', target: 'files', resource: 'r2' });
    expect((await guard.check(one, { action: 'read', resource: 'r1', logResource: 'reports/q3.txt', logArgs: args })).allowed).toBe(true);
    expect((await guard.check(two, { action: 'read', resource: 'r2', logArgs: args })).allowed).toBe(true);
    expect(lines[0]).toBe(`ALLOW  ${agent.did}  read  reports/q3.txt ${args}`);
    expect(lines[1]).toBe(`ALLOW  ${agent.did}  read  ${args}`);
  });

  test('a guarded handler logs the arguments digest, never the arguments', async () => {
    const { agent, guard, lines } = await logged(false);
    const handler = requireGuard(guard, async (_args: { path: string }) => 'ok', { action: 'read' });
    const credential = await agent.sign({ action: 'read', target: 'files', resource: callResource({ path: 'secret-value' }) });
    await handler({ path: 'secret-value', credential } as never);
    await expect(handler({ path: 'secret-value' } as never)).rejects.toThrow();
    const args = argsDigest({ path: 'secret-value' });
    expect(lines[0]).toBe(`ALLOW  ${agent.did}  read  ${args}`);
    expect(lines[1]).toBe(`DENY   -  ${digest('read')}  ${args}  no credential`);
    expect(lines.join('\n')).not.toContain('secret-value');
  });
});

// test-vectors/guard-log: what a refused line shows for a note and a detail,
// the same in every SDK.
describe('guard-log vector', () => {
  const vector = JSON.parse(
    fs.readFileSync(path.join(__dirname, '../../../test-vectors/guard-log/vector.json'), 'utf8'),
  ) as {
    notes: { note: string; shown: string }[];
    details: { reason: string; detail: string; shown: string | null }[];
  };
  test.each(vector.notes)('note $note', ({ note, shown }) => {
    expect(refusedNote(note)).toBe(shown);
  });
  test.each(vector.details)('detail $reason: $detail', ({ reason, detail, shown }) => {
    expect(refusedDetail(reason, detail)).toBe(shown ?? undefined);
  });
});
