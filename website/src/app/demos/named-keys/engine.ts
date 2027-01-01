import { ask, iso, issue, newIdentity, signOne, trustKeys, type Core, type Identity, type Json } from '../_shared/wasm';

/** A company, its agent and a helper, and a guard that was told the company's two keys and no others. */
export type World = { owner: Identity; lead: Identity; helper: Identity; leadGrant: Json; policy: string };

const READ = { action: 'read_file', target: 'files' };
const PAGE = 'reports/q3.txt';

/** What an agent hands to whoever gives it permission: its name and its second key, as one line of public text. */
export function agentLine(core: Core, agent: Identity): string {
  const said = JSON.parse(
    core.grantChainRules(JSON.stringify({ fn: 'writeAgentLine', did: agent.did_key, mldsa: agent.mldsa.multikey, slhdsa128: null })),
  );
  if (said.error) throw new Error(said.error);
  return said.ok;
}

/** How a grant names that agent: read from its line, so the granter types no key by hand. */
function namedIn(core: Core, line: string): Record<string, unknown> {
  const said = JSON.parse(core.grantChainRules(JSON.stringify({ fn: 'readAgentLine', text: line })));
  if (said.error) throw new Error(said.error);
  return { delegatee: said.ok.did, delegateeKeys: said.ok.delegateeKeys };
}

export function begin(core: Core): World {
  const [owner, lead, helper] = [newIdentity(core), newIdentity(core), newIdentity(core)];
  const leadGrant = issue(core, owner, { ...READ, resource: 'reports', ...namedIn(core, agentLine(core, lead)) }, { seconds: 3600 });
  const policy = JSON.stringify({
    version: 1,
    trust: { roots: [owner.did_key], keys: trustKeys(owner) },
    rules: [{ did: '*', allow: [{ action: 'read_file', resource: 'reports/**', target: 'files' }] }],
  });
  return { owner, lead, helper, leadGrant, policy };
}

/** The agent's grant for its helper: the same work, with the helper's second key in it, or without. */
export function handOver(core: Core, world: World, namesKeys = true): Json {
  const { lead, helper, leadGrant } = world;
  const to = namesKeys ? namedIn(core, agentLine(core, helper)) : { delegatee: helper.did_key };
  return issue(core, lead, { ...READ, resource: 'reports', ...to }, { seconds: 1800, parent: leadGrant });
}

export type Caller = 'helper' | 'one signature' | 'forger';

/** A call by the helper, or one that only claims to be the helper's. */
export function signCall(core: Core, world: World, helperGrant: Json, caller: Caller): Json {
  const { helper, leadGrant } = world;
  const intent = { ...READ, resource: PAGE };
  const parent = [leadGrant, helperGrant];
  if (caller === 'helper') return issue(core, helper, intent, { parent });
  if (caller === 'forger') {
    // The forger has the helper's Ed25519 key, and an ML-DSA key of its own.
    return issue(core, { ...helper, mldsa: newIdentity(core).mldsa }, intent, { parent });
  }
  const { proof: _both, ...unsigned } = issue(core, helper, intent, { parent });
  return JSON.parse(signOne(core, unsigned, helper, iso(new Date())));
}

/** `words` is what the caller hears; `log` is the first sentence of what the server's own log adds. */
export type Answer = { ok: boolean; words: string; log: string; namedBy: string };

/** What the guard says to a call. */
export function check(core: Core, world: World, credential: Json): Answer {
  const step = ask(core, 'guardRules', {
    fn: 'step',
    policy: world.policy,
    credential: JSON.stringify(credential),
    call: { ...READ, resource: PAGE },
    now: iso(new Date()),
    revokedList: null,
    can: [],
    answers: {},
  });
  const d = step.next === 'mark' ? step.ifFirst : step.decision;
  return {
    ok: d.allowed,
    words: d.allowed ? '' : [d.reason, d.detail].filter(Boolean).join(': '),
    log: (d.note ?? '').split('. ')[0],
    namedBy: d.passport?.keyNamedBy ?? '',
  };
}

export const suitesOf = (credential: Json): string[] => [credential.proof].flat().map((p: Json) => p.cryptosuite);
