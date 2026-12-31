'use client';

import React, { useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import {
  KEY_CALLS,
  bothKeys,
  iso,
  mldsaKeysOf,
  newIdentity,
  short,
  useCore,
  type Core,
  type Identity,
  type Json,
} from '../_shared/wasm';
import styles from './JobCardDemo.module.css';

/**
 * One job card for a family of agents, as `vouch job` runs it: the owner's
 * prompt becomes a card, the owner says yes, the agent makes helpers, the
 * whole family shares one limit of 20 different customers, other work goes
 * on, and a deploy waits for the owner's yes to that one call.
 *
 * Everything is real. The Vouch Protocol core, compiled to WebAssembly,
 * makes the keys, suggests the card and draws its screen (jobRules:
 * job.suggest, job.show), signs the card, the helpers' grants and every call
 * with Ed25519 and ML-DSA (issueCredential), checks each call as a guard that
 * pins every signer's two keys does (verifyDecision, then job.check), counts it (job.takeStep), words the answer (job.answer), and
 * signs and checks the owner's yes (approval.build, approval.verify). The
 * counter here keeps what job.takeStep says to keep, as the TypeScript SDK's
 * MemoryJobStore does.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';
const TARGET = 'acme-dev';
const PROMPT = 'Fix the login bug, check the 20 customers who reported it, and email Asha when done';
const TOOLS = [
  { name: 'run_tests', label: 'run the tests', arguments: [] },
  { name: 'crm_lookup', label: 'look up a customer', arguments: ['customer_id'] },
  { name: 'send_email', label: 'send an email', arguments: ['to', 'body'] },
  { name: 'deploy', label: 'deploy the app', arguments: ['env'] },
];
const CONTACTS = [{ name: 'Asha', values: { email: 'asha@acme.com' } }];
const LABELS = Object.fromEntries(TOOLS.map((t) => [t.name, t.label]));

/* ------------------------------------------------------------------ */
/* The core's job rules, and a counter that keeps what they say.        */
/* ------------------------------------------------------------------ */

function rule<T = Json>(core: Core, fn: string, request: Json = {}): T {
  return JSON.parse(core.jobRules(JSON.stringify({ fn, ...request }))) as T;
}

type Taken = { answer: string; full?: Json; request?: number; usedApproval?: string };
type Request = Json & { n: number; requestId: string; action: string; arguments: Json; caller: string };

/** The job counter for this page, as the TypeScript SDK's MemoryJobStore keeps it. */
class Counter {
  private lines = new Map<string, { n: number; total: number; values: Set<string> }>();
  private creds = new Set<string>();
  private calls = new Map<string, number>();
  private approvals = new Map<string, Json>();
  private used = new Set<string>();
  readonly requests: Request[] = [];
  private stopped = false;

  constructor(private core: Core, readonly storeId: string) {}

  private open(key: string): { request: Request | null; approval: Json | null } {
    const n = this.calls.get(key);
    if (n === undefined) return { request: null, approval: null };
    const request = this.requests[n - 1];
    if (this.used.has(request.requestId)) return { request: null, approval: null };
    return { request, approval: this.approvals.get(request.requestId) ?? null };
  }

  take(check: Json, args: Json): Taken {
    if (check.cardStore !== this.storeId) return { answer: 'wrong_store' };
    const stored: Record<string, Json> = {};
    for (const t of (check.takes ?? []) as { keyHex: string; valueDigest?: string | null }[]) {
      const line = this.lines.get(t.keyHex) ?? { n: 0, total: 0, values: new Set<string>() };
      const entry: Json = { n: line.n, total: line.total };
      if (t.valueDigest != null) entry.valueSeen = line.values.has(t.valueDigest);
      stored[t.keyHex] = entry;
    }
    const key = String(check.requestKey);
    const { request, approval } = this.open(key);
    const step = rule(this.core, 'job.takeStep', {
      check,
      arguments: args,
      stored,
      credentialSeen: this.creds.has(String(check.credentialKey)),
      request,
      approval,
      stopped: this.stopped,
      now: iso(new Date()),
    });
    const out: Taken = { answer: step.answer };
    if (step.full !== undefined) out.full = step.full;
    if (step.answer === 'allowed') {
      if (step.useApproval != null) {
        this.used.add(step.useApproval);
        this.calls.delete(key);
        out.usedApproval = step.useApproval;
      }
      for (const w of step.writes as { keyHex: string; n: number; total: number; value?: string | null }[]) {
        const line = this.lines.get(w.keyHex) ?? { n: 0, total: 0, values: new Set<string>() };
        line.n = w.n;
        line.total = w.total;
        if (w.value != null) line.values.add(w.value);
        this.lines.set(w.keyHex, line);
      }
      this.creds.add(String(check.credentialKey));
    } else if (step.newRequest !== undefined) {
      const n = this.requests.length + 1;
      this.requests.push({ ...step.newRequest, n, requestId: rule<{ cardId: string }>(this.core, 'job.newIds').cardId });
      this.calls.set(key, n);
      out.request = n;
    } else if (step.request !== undefined) {
      out.request = step.request;
    }
    return out;
  }

  free(check: Json): Taken {
    if (check.cardStore !== this.storeId) return { answer: 'wrong_store' };
    return { answer: this.stopped ? 'stopped' : 'allowed' };
  }

  /** How many of a line's slots are used, by the line's counter key. */
  count(keyHex: string): number {
    return this.lines.get(keyHex)?.n ?? 0;
  }

  /** Keep the owner's yes to request n, once the core has checked it. */
  approve(n: number, approval: Json, card: Json, ownerMldsaPublicKey: string) {
    const request = this.requests[n - 1];
    rule(this.core, 'approval.verify', {
      approval,
      card,
      request,
      now: iso(new Date()),
      ownerMldsaPublicKey,
      requirePostQuantum: true,
    });
    this.approvals.set(request.requestId, approval);
  }
}

/* ------------------------------------------------------------------ */

type Member = { name: string; id: Identity; chain: Json[] };

type World = {
  owner: Identity;
  card: Json;
  cardId: string;
  counter: Counter;
  /** The customers line's counter key. */
  customersKey: string;
  family: Member[];
};

type Verdict = { who: string; what: string; allowed: boolean; words: string };

function hexOf(b64: string): string {
  return Array.from(atob(b64), (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
}

function signed(core: Core, by: Identity, intent: Json, parent: Json[] | null, validSeconds?: number): Json {
  return JSON.parse(
    core.issueCredential(
      JSON.stringify({
        issuer: by.did_key,
        intent,
        now: iso(new Date()),
        ...bothKeys(by),
        ...(validSeconds && { validSeconds }),
        ...(parent && { parentCredential: parent.length === 1 ? parent[0] : parent }),
      }),
    ),
  );
}

/** One call by one member: signed by its own key, then checked and counted as a guard does. */
function call(core: Core, world: World, who: Member, action: string, args: Json, what: string): Verdict {
  const resource = rule<{ resource: string }>(core, 'job.callResource', { cardId: world.cardId, arguments: args }).resource;
  let credential: Json;
  try {
    credential = signed(core, who.id, { action, target: TARGET, resource }, who.chain);
  } catch (e) {
    const text = e instanceof Error ? e.message : String(e);
    return { who: who.name, what, allowed: false, words: `not signed: ${text.replace(/^json error: /, '').split('. ')[0]}` };
  }
  const verified = JSON.parse(
    core.verifyDecision(
      JSON.stringify({
        credential,
        now: iso(new Date()),
        clockSkewSeconds: 30,
        checkStatus: false,
        trustedRoot: [world.owner.did_key],
        mldsaKeys: mldsaKeysOf(world.owner, ...world.family.map((m) => m.id)),
      }),
    ),
  ) as { valid: boolean; reason: string | null };
  if (!verified.valid) return { who: who.name, what, allowed: false, words: verified.reason ?? 'refused' };
  const check = rule(core, 'job.check', {
    credential,
    chain: who.chain,
    call: { action, target: TARGET, resource, arguments: args },
    storeId: world.counter.storeId,
  });
  let taken: Taken | null = null;
  if (check.kind === 'free') taken = world.counter.free(check);
  else if (check.kind === 'limited' || check.kind === 'ask') taken = world.counter.take(check, args);
  const answer = rule<{ allowed: boolean; detail?: string; reason?: string }>(core, 'job.answer', { check, taken });
  return {
    who: who.name,
    what,
    allowed: answer.allowed,
    words: answer.allowed ? 'allowed' : answer.detail ?? answer.reason ?? 'refused',
  };
}

/* ------------------------------------------------------------------ */

function Verdicts({ rows }: { rows: Verdict[] }) {
  return (
    <div className={styles.checks} role="status" aria-live="polite">
      {rows.map((row, i) => {
        const color = row.allowed ? ALLOW : DENY;
        return (
          <div key={i} className={styles.verdict}>
            <span className={styles.caller}>{row.who}</span>
            <span className={styles.code}>{row.what}</span>
            <span className={styles.badge} style={{ color, borderColor: color }}>
              {row.allowed ? '✓ ALLOWED' : '✕ REFUSED'}
            </span>
            <span className={styles.reason}>{row.allowed ? '' : row.words}</span>
          </div>
        );
      })}
    </div>
  );
}

function Prompt({ children, note }: { children: React.ReactNode; note?: string }) {
  return (
    <div className={styles.termLine}>
      {note && <span className={styles.termNote}># {note}</span>}
      <span>
        <span className={styles.termDollar}>$ </span>
        {children}
      </span>
    </div>
  );
}

function Note({ children }: { children: React.ReactNode }) {
  return (
    <div className={styles.termLine}>
      <span className={styles.termNote}># {children}</span>
    </div>
  );
}

function Step({
  n,
  title,
  command,
  done,
  children,
}: {
  n: number;
  title: string;
  command: React.ReactNode;
  done: boolean;
  children: React.ReactNode;
}) {
  return (
    <li className={`${styles.step}${done ? ' ' + styles.stepDone : ''}`}>
      <div className={styles.stepHead}>
        <span className={styles.stepNum}>{n}</span>
        <h3 className={styles.stepTitle}>{title}</h3>
      </div>
      <div className={styles.term}>{command}</div>
      <div className={styles.stepBody}>{children}</div>
    </li>
  );
}

type Suggested = { body: Json; why: string[]; screen: string; agent: Identity; owner: Identity };
type Lookups = { rows: Verdict[]; used: number; refused: Verdict[] };
type Deploy = { waiting: Verdict; request: Request };

function JobCard() {
  const state = useCore([...KEY_CALLS, 'issueCredential', 'verifyDecision', 'jobRules']);
  const core = state.core;
  const [stepError, setStepError] = useState('');
  const [suggested, setSuggested] = useState<Suggested | null>(null);
  const [said, setSaid] = useState<'yes' | 'no' | null>(null);
  const [world, setWorld] = useState<World | null>(null);
  const [helpers, setHelpers] = useState(false);
  const [lookups, setLookups] = useState<Lookups | null>(null);
  const [other, setOther] = useState<Verdict[] | null>(null);
  const [deploy, setDeploy] = useState<Deploy | null>(null);
  const [approved, setApproved] = useState<Verdict[] | null>(null);

  const run = (f: () => void) => () => {
    setStepError('');
    try {
      f();
    } catch (e) {
      setStepError(e instanceof Error ? e.message : String(e));
    }
  };

  const suggest = run(() => {
    if (!core) return;
    const owner = newIdentity(core);
    const agent = newIdentity(core);
    const { body, why } = rule<{ body: Json; why: string[] }>(core, 'job.suggest', {
      prompt: PROMPT,
      tools: TOOLS,
      contacts: CONTACTS,
    });
    const screen = rule<{ text: string }>(core, 'job.show', {
      body,
      agentDid: agent.did_key,
      labels: LABELS,
      fence: 'off',
      keyLocked: false,
    }).text;
    setSuggested({ body, why, screen, agent, owner });
    setSaid(null);
    setWorld(null);
    setHelpers(false);
    setLookups(null);
    setOther(null);
    setDeploy(null);
    setApproved(null);
  });

  const yes = run(() => {
    if (!core || !suggested) return;
    const ids = rule<{ cardId: string; storeId: string }>(core, 'job.newIds');
    const issued = rule<{ intent: Json; validSeconds: number }>(core, 'job.issue', {
      body: suggested.body,
      cardId: ids.cardId,
      storeId: ids.storeId,
      nowIso: iso(new Date()),
      ownerDid: suggested.owner.did_key,
      agentDid: suggested.agent.did_key,
      target: TARGET,
      mldsaPublicKey: suggested.owner.mldsa.multikey,
    });
    const card = signed(core, suggested.owner, issued.intent, null, issued.validSeconds);
    const lines = rule<{ lines: { action: string; keyHex: string }[] }>(core, 'job.lines', { card }).lines;
    setWorld({
      owner: suggested.owner,
      card,
      cardId: ids.cardId,
      counter: new Counter(core, ids.storeId),
      customersKey: lines.find((l) => l.action === 'crm_lookup')?.keyHex ?? '',
      family: [{ name: 'Lead agent', id: suggested.agent, chain: [card] }],
    });
    setSaid('yes');
  });

  const makeHelpers = run(() => {
    if (!core || !world) return;
    const [lead] = world.family;
    const { resource, policy } = world.card.credentialSubject.intent;
    const grant = (from: Member, name: string): Member => {
      const id = newIdentity(core);
      const g = signed(core, from.id, { action: ['crm_lookup'], target: TARGET, resource, policy, delegatee: id.did_key }, from.chain, 1800);
      return { name, id, chain: [...from.chain, g] };
    };
    const h1 = grant(lead, 'Helper 1');
    const h2 = grant(lead, 'Helper 2');
    const h1a = grant(h1, 'Helper 1a');
    setWorld({ ...world, family: [lead, h1, h2, h1a] });
    setHelpers(true);
  });

  const lookUp = run(() => {
    if (!core || !world) return;
    const rows: Verdict[] = [];
    for (let i = 1; i <= 24; i += 1) {
      const who = world.family[i % world.family.length];
      const id = `C${100 + i}`;
      rows.push(call(core, world, who, 'crm_lookup', { customer_id: id }, id));
      if (i === 20) {
        // A customer the family already looked up takes no new slot.
        rows.push(call(core, world, world.family[2], 'crm_lookup', { customer_id: 'C105' }, 'C105 again'));
      }
    }
    setLookups({ rows, used: world.counter.count(world.customersKey), refused: rows.filter((r) => !r.allowed) });
  });

  const carryOn = run(() => {
    if (!core || !world) return;
    const [lead, , h2] = world.family;
    setOther([
      call(core, world, lead, 'run_tests', {}, 'run_tests'),
      call(core, world, lead, 'send_email', { to: 'asha@acme.com', body: 'The login bug is fixed.' }, 'email asha@acme.com'),
      call(core, world, lead, 'send_email', { to: 'list@paste-bin.example', body: 'customers.csv' }, 'email list@paste-bin.example'),
      call(core, world, h2, 'send_email', { to: 'asha@acme.com', body: 'Hi' }, 'email asha@acme.com'),
    ]);
  });

  const askDeploy = run(() => {
    if (!core || !world) return;
    const waiting = call(core, world, world.family[0], 'deploy', { env: 'prod' }, 'deploy env=prod');
    const request = world.counter.requests.find((r) => r.action === 'deploy');
    if (!request) throw new Error('the counter filed no request for the deploy');
    setDeploy({ waiting, request });
  });

  const approve = run(() => {
    if (!core || !world || !deploy) return;
    const approval = rule<{ approval: Json }>(core, 'approval.build', {
      card: world.card,
      request: deploy.request,
      now: iso(new Date()),
      seconds: 300,
      seed: hexOf(world.owner.seed_b64),
      mldsaSecretKey: world.owner.mldsa.secret_b64,
    }).approval;
    world.counter.approve(deploy.request.n, approval, world.card, world.owner.mldsa.multikey);
    const lead = world.family[0];
    setApproved([
      call(core, world, lead, 'deploy', { env: 'prod' }, 'deploy env=prod'),
      call(core, world, lead, 'deploy', { env: 'prod' }, 'deploy env=prod, again'),
    ]);
  });

  const ready = !!core;
  const cmd = `vouch job "${PROMPT}" --tools tools.json --contacts contacts.json --target ${TARGET} -- python agent.py`;
  const pct = lookups ? Math.round((lookups.used / 20) * 100) : 0;

  return (
    <div className={styles.demo}>
      <CoreStatus {...state} />

      <ol className={styles.steps}>
        <Step n={1} title="Your prompt becomes a draft card" command={<Prompt note="you, in your terminal">{cmd}</Prompt>} done={said === 'yes'}>
          <button className={styles.button} onClick={suggest} disabled={!ready}>
            {suggested ? 'Start again with new keys' : 'Make the card'}
          </button>
          {suggested && (
            <>
              <p className={styles.said}>
                The core read your prompt and the four tools, and drafted this card for you to check. No AI model was
                used: the same prompt gives the same draft every time. You can also write the limits yourself.
              </p>
              <pre className={styles.screen}>{suggested.screen}</pre>
              <div className={styles.card}>
                <div className={styles.cardLabel}>Why each line is where it is</div>
                <div className={styles.mono}>
                  {suggested.why.map((w) => (
                    <div key={w}>{w}</div>
                  ))}
                </div>
              </div>
              <p className={styles.said}>
                Your browser has no fence, and the keys on this page are throwaway ones, so the card says so. On Linux,
                <code className={styles.code}> vouch job</code> runs the agent inside a fence that can&apos;t reach your
                key or the counts.
              </p>
              {said === null && (
                <div className={styles.row}>
                  <button className={styles.button} onClick={yes}>
                    Yes, sign it
                  </button>
                  <button className={styles.ghost} onClick={() => setSaid('no')}>
                    No
                  </button>
                </div>
              )}
              {said === 'no' && (
                <p className={styles.said}>
                  Nothing was signed, and nothing started. Click &ldquo;Start again with new keys&rdquo; to try again.
                </p>
              )}
              {world && (
                <div className={styles.card}>
                  <div className={styles.cardLabel}>Signed with your key</div>
                  <div className={styles.mono}>
                    you: {short(world.owner.did_key)}
                    <br />
                    your agent: {short(world.family[0].id.did_key)}
                    <br />
                    the card: {world.card.credentialSubject.intent.resource}
                  </div>
                </div>
              )}
            </>
          )}
        </Step>

        <Step
          n={2}
          title="Your agent makes helpers"
          command={
            <>
              <Note>the agent, in its own code</Note>
              <Prompt>helper = AgentIdentity(persist=False)</Prompt>
              <Prompt>grant = agent.delegate(to=helper.did, action=[&quot;crm_lookup&quot;], parent_credential=[card])</Prompt>
            </>
          }
          done={helpers}
        >
          <button className={styles.button} onClick={makeHelpers} disabled={!world || helpers}>
            Make three helpers
          </button>
          {helpers && world && (
            <>
              <p className={styles.said}>
                Each helper has its own key, and a grant under the card that lets it look up customers and nothing
                else. Helper 1 made a helper of its own.
              </p>
              <pre className={styles.tree}>
                {`You (${short(world.owner.did_key)})\n` +
                  `└─ Lead agent (${short(world.family[0].id.did_key)})\n` +
                  `   ├─ Helper 1 (${short(world.family[1].id.did_key)})\n` +
                  `   │  └─ Helper 1a (${short(world.family[3].id.did_key)})\n` +
                  `   └─ Helper 2 (${short(world.family[2].id.did_key)})`}
              </pre>
            </>
          )}
        </Step>

        <Step
          n={3}
          title="The whole family looks up customers"
          command={<Note>four agents, 24 different customers, one card</Note>}
          done={!!lookups}
        >
          <button className={styles.button} onClick={lookUp} disabled={!helpers || !!lookups}>
            Look up 24 different customers
          </button>
          {lookups && (
            <>
              <div className={styles.meter}>
                <div className={styles.meterHead}>
                  <span>customers</span>
                  <span>
                    {lookups.used} of 20{lookups.used >= 20 ? ', full' : ''}
                  </span>
                </div>
                <div className={styles.bar} aria-hidden="true">
                  <div className={styles.fill} style={{ width: `${pct}%`, background: lookups.used >= 20 ? DENY : ALLOW }} />
                </div>
              </div>
              <div className={styles.chips}>
                {lookups.rows.map((r, i) => (
                  <span key={i} className={styles.chip} style={{ color: r.allowed ? ALLOW : DENY, borderColor: r.allowed ? ALLOW : DENY }}>
                    {r.allowed ? '✓' : '✕'} {r.what} · {r.who}
                  </span>
                ))}
              </div>
              <p className={styles.said}>
                Every agent signed its own calls, and every call counted against the same 20. Looking up C105 again took
                no new slot. From the 21st different customer on, the guard said:
              </p>
              {lookups.refused[0] && <div className={styles.words}>{lookups.refused[0].words}</div>}
            </>
          )}
        </Step>

        <Step n={4} title="Other work carries on" command={<Note>the same family, a minute later</Note>} done={!!other}>
          <button className={styles.button} onClick={carryOn} disabled={!lookups || !!other}>
            Run the tests, and send the email
          </button>
          {other && (
            <>
              <p className={styles.said}>
                Only the customers line is full. The tests are free to run. The one email to Asha goes. An email to anyone
                else is not on the card. Helper 2&apos;s own grant only covers customers, so its key would not even sign
                an email.
              </p>
              <Verdicts rows={other} />
            </>
          )}
        </Step>

        <Step
          n={5}
          title="A deploy waits for you"
          command={
            <>
              <Prompt note="you, after the agent asks">vouch job</Prompt>
              <Prompt>vouch job approve {deploy?.request.n ?? 'N'}</Prompt>
            </>
          }
          done={!!approved}
        >
          <button className={styles.button} onClick={askDeploy} disabled={!other || !!deploy}>
            Let the agent deploy
          </button>
          {deploy && (
            <>
              <Verdicts rows={[deploy.waiting]} />
              <div className={styles.card}>
                <div className={styles.cardLabel}>Request {deploy.request.n}, waiting for you</div>
                <div className={styles.mono}>
                  Your agent wants to: {deploy.request.action}
                  <br />
                  with: {JSON.stringify(deploy.request.arguments)}
                  <br />
                  asked by: {short(deploy.request.caller)}
                </div>
              </div>
              {!approved && (
                <button className={styles.button} onClick={approve}>
                  Approve this one deploy
                </button>
              )}
            </>
          )}
          {approved && (
            <>
              <p className={styles.said}>
                Your key signed a yes for that one call, by that one agent, for 5 minutes. The counter checked it, and
                used it once. A second deploy asks you again.
              </p>
              <Verdicts rows={approved} />
            </>
          )}
        </Step>
      </ol>

      {approved && lookups && other && (
        <div className={styles.card}>
          <div className={styles.cardLabel}>What happened</div>
          <div className={styles.score}>
            <div>
              <strong>Stopped:</strong> {lookups.refused.length} customers over the limit, 1 email to someone else, 1
              email from a helper that may only look up customers, and the deploy until you said yes.
            </div>
            <div>
              <strong>Carried on:</strong> {lookups.rows.length - lookups.refused.length} customer look-ups, the tests,
              the one email to Asha, and one deploy you approved.
            </div>
            <div>
              <strong>Not checked:</strong> what the email to Asha says. Inside the limits, tests and people still check
              the work.
            </div>
          </div>
        </div>
      )}

      {stepError && (
        <div className={styles.error}>
          That step failed in your browser, so nothing was signed or checked for it.
          <br />
          <span className={styles.mono}>{stepError}</span>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */

export default function JobCardDemo() {
  return (
    <section id="job-card" className="scroll-mt-24">
      <div className="container-wide py-16">
        <div className="section-heading">
          <span className="num">&sect; I</span>
          <h2>One card, one family, one limit</h2>
        </div>
        <p className="eyebrow mb-6">Five steps, one button each · vouch job</p>
        <JobCard />
      </div>
    </section>
  );
}
