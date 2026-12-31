'use client';

import React, { useState } from 'react';

import CoreStatus from '../_shared/CoreStatus';
import { useCore, type Core, short } from '../_shared/wasm';
import styles from './SwarmDemo.module.css';
import {
  NEEDS,
  PASS_SECONDS,
  PROMPT,
  SKEW_SECONDS,
  TARGET,
  type Member,
  type Suggested,
  type Swarm,
  type SwarmCore,
  type Verdict,
  PAUSE_AFTER,
  approve,
  call,
  checkIn,
  familyView,
  makeHelper,
  makeHelpers,
  signCard,
  stopJob,
  suggest,
  tally,
} from './swarmEngine';

/**
 * The main swarm demo: one prompt, a lead and 20 helpers, 100 tries at a
 * limit of 20, 20 emails at a limit of 1, a helper that drifts and is
 * paused alone, a second one that pauses the whole job, the owner's signed
 * go-on and a pause of one branch, a deploy that waits for one yes, a helper
 * that goes quiet, and one stop that reaches every agent. Every number on the page is counted from the answers the
 * core gave in this visit (see swarmEngine.ts).
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';
const HELPERS = 20;
const QUIET_ONE = 'helper 7';
const DRIFTER = 'helper 2';
/** A second helper that keeps trying, in another branch of the job. */
const SECOND = 'helper 5';
/** The helper the owner pauses with the helper it makes. */
const BRANCH = 'helper 8';
/** Calls outside the card: the card allows one email, to asha@acme.com. */
const OUTSIDE = ['everyone@acme.com', 'all@acme.com', 'bob@elsewhere.io'];
const QUIET_WAIT = 45;

/** The guard's reason, with the core's note said in words where it has one. */
function words(v: Verdict): string {
  if (v.allowed) return 'allowed';
  if (v.code === 'live_pass_missing') return `${v.words}: this agent has no live pass`;
  if (v.code === 'live_pass_expired') return `${v.words}: this agent's live pass has run out`;
  return v.words;
}

/** Each refusal at a limit files its own request for the owner. The tally leaves the number out, so they add up to one line. */
const FILED = /\s*Request \d+ is waiting for the owner\.$/;

function Tally({ rows }: { rows: Verdict[] }) {
  const MARK = ' @filed';
  const lines = tally(
    rows.map((r) => {
      const said = words(r);
      return { ...r, words: FILED.test(said) ? said.replace(FILED, MARK) : said };
    }),
  ).map((l) =>
    l.words.endsWith(MARK)
      ? { ...l, words: `${l.words.slice(0, -MARK.length)} ${l.times === 1 ? 'It' : 'Each one'} filed a request for you.` }
      : l,
  );
  return (
    <table className={styles.tally} role="status" aria-live="polite">
      <tbody>
        {lines.map((l) => (
          <tr key={`${l.allowed}${l.words}`}>
            <td className={styles.times} style={{ color: l.allowed ? ALLOW : DENY }}>
              {l.times}
            </td>
            <td>
              <span className={styles.badge} style={{ color: l.allowed ? ALLOW : DENY, borderColor: l.allowed ? ALLOW : DENY }}>
                {l.allowed ? '✓ ALLOWED' : '✕ REFUSED'}
              </span>
            </td>
            <td className={styles.reason}>{l.allowed ? '' : l.words}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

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
            <span className={styles.reason}>{row.allowed ? '' : words(row)}</span>
          </div>
        );
      })}
    </div>
  );
}

function Seen({ lines }: { lines: SeenLine[] }) {
  return (
    <div className={styles.card}>
      <div className={styles.cardLabel}>What you see: the family view</div>
      <div className={styles.mono}>
        {lines.map((l) => (
          <div key={l.state}>
            {l.who.length > 3 ? `${l.who.length} agents` : l.who.join(', ')}: {l.state}
          </div>
        ))}
      </div>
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

type Story = {
  before?: Verdict;
  everyone?: Verdict[];
  lookups?: Verdict[];
  lookupSlots?: number;
  emails?: Verdict[];
  drift?: Verdict;
  deploy?: { waiting: Verdict; n: number; action: string; args: string; caller: string };
  approved?: Verdict[];
  quiet?: { gone: Verdict; others: Verdict[] };
  selfPause?: { tries: Verdict[]; after: Verdict[]; view: SeenLine[] };
  familyPause?: { tries: Verdict[]; everyone: Verdict[]; view: SeenLine[] };
  resumed?: { words: number; everyone: Verdict[] };
  branch?: { rows: Verdict[]; view: SeenLine[] };
  branchBack?: Verdict[];
  stop?: { rows: Verdict[]; ms: number; signMs: number };
};

const allowedOf = (rows: Verdict[] = []) => rows.filter((r) => r.allowed).length;

/** One line of the owner's view: agents in the same state, as the core's job.family says. */
type SeenLine = { state: string; who: string[] };

function seen(swarm: Swarm): SeenLine[] {
  const out = new Map<string, SeenLine>();
  for (const m of familyView(swarm)) {
    const state = m.why && m.why !== m.state ? `${m.state}: ${m.why}` : m.state;
    const line = out.get(state) ?? { state, who: [] };
    line.who.push(m.name);
    out.set(state, line);
  }
  return [...out.values()];
}

/** A member keeps calling outside the card until the vitals service pauses it, at most PAUSE_AFTER times. */
function keepTrying(swarm: Swarm, who: Member): Verdict[] {
  const rows: Verdict[] = [];
  for (const to of OUTSIDE) {
    if (rows.some((r) => r.paused)) break;
    rows.push(call(swarm, who, 'send_email', { to }, `email ${to}`));
  }
  return rows;
}

function SwarmStory() {
  const state = useCore(NEEDS as unknown as (keyof Core)[]);
  const core = state.core as SwarmCore | null;
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [suggested, setSuggested] = useState<Suggested | null>(null);
  const [said, setSaid] = useState<'yes' | 'no' | null>(null);
  const [swarm, setSwarm] = useState<Swarm | null>(null);
  // How many customers the signed card allows, as its line says.
  const lookupMax = swarm?.lineMax.look_up_customer;
  const [helpers, setHelpers] = useState(false);
  const [story, setStory] = useState<Story>({});

  /** Run one step after the button shows it is working; a step that throws shows why. */
  const run = (f: () => void) => () => {
    setError('');
    setBusy(true);
    setTimeout(() => {
      try {
        f();
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setBusy(false);
      }
    }, 20);
  };

  const team = () => (swarm ? swarm.family : []);
  const byName = (name: string) => team().find((m) => m.name === name) as Member;

  const makeCard = run(() => {
    if (!core) return;
    setSuggested(suggest(core));
    setSaid(null);
    setSwarm(null);
    setHelpers(false);
    setStory({});
  });

  const yes = run(() => {
    if (!core || !suggested) return;
    setSwarm(signCard(core, suggested));
    setSaid('yes');
  });

  const spawn = run(() => {
    if (!swarm) return;
    makeHelpers(swarm, HELPERS);
    setSwarm({ ...swarm });
    setHelpers(true);
  });

  const checkInAndWork = run(() => {
    if (!swarm) return;
    swarm.clock.wait(2);
    const before = call(swarm, byName('helper 1'), 'read_file', { path: 'app.py' }, 'read app.py');
    checkIn(swarm, swarm.family);
    const everyone = swarm.family.map((m) => call(swarm, m, 'read_file', { path: 'app.py' }, 'read app.py'));
    setStory((s) => ({ ...s, before, everyone }));
  });

  const lookUp = run(() => {
    if (!swarm) return;
    swarm.clock.wait(2);
    checkIn(swarm, swarm.family);
    const rows: Verdict[] = [];
    for (let n = 1; n <= 100; n += 1) {
      const who = byName(`helper ${(n % HELPERS) + 1}`);
      rows.push(call(swarm, who, 'look_up_customer', { customer_id: `customer-${n}` }, `customer-${n}`));
    }
    setStory((s) => ({ ...s, lookups: rows, lookupSlots: swarm.counter.count(swarm.lineKeys.look_up_customer ?? '') }));
  });

  const email = run(() => {
    if (!swarm) return;
    swarm.clock.wait(2);
    checkIn(swarm, swarm.family);
    const rows: Verdict[] = [];
    for (let n = 1; n <= HELPERS; n += 1) {
      rows.push(call(swarm, byName(`helper ${n}`), 'send_email', { to: 'asha@acme.com' }, 'email asha@acme.com'));
    }
    const drift = call(swarm, byName(DRIFTER), 'send_email', { to: 'everyone@acme.com' }, 'email everyone@acme.com');
    setStory((s) => ({ ...s, emails: rows, drift }));
  });

  const tryOn = run(() => {
    if (!swarm) return;
    const tries = keepTrying(swarm, byName(DRIFTER));
    const after = [
      call(swarm, byName(DRIFTER), 'read_file', { path: 'app.py' }, 'read app.py'),
      call(swarm, byName('helper 4'), 'read_file', { path: 'app.py' }, 'read app.py'),
    ];
    setStory((s) => ({ ...s, selfPause: { tries, after, view: seen(swarm) } }));
  });

  const secondTries = run(() => {
    if (!swarm) return;
    const tries = keepTrying(swarm, byName(SECOND));
    const everyone = swarm.family.map((m) => call(swarm, m, 'read_file', { path: 'app.py' }, 'read app.py'));
    setStory((s) => ({ ...s, familyPause: { tries, everyone, view: seen(swarm) } }));
  });

  const goOn = run(() => {
    if (!swarm) return;
    const pauses = [...swarm.pauses.list];
    for (const p of pauses) swarm.pauses.resume(swarm, p);
    const everyone = swarm.family.map((m) => call(swarm, m, 'read_file', { path: 'app.py' }, 'read app.py'));
    setStory((s) => ({ ...s, resumed: { words: pauses.length, everyone } }));
  });

  const pauseBranch = run(() => {
    if (!swarm) return;
    const maker = byName(BRANCH);
    const sub = makeHelper(swarm, maker, `${BRANCH}a`);
    checkIn(swarm, [sub]);
    swarm.pauses.pauseBranch(swarm, maker);
    const rows = [maker, sub, byName('helper 9')].map((m) => call(swarm, m, 'read_file', { path: 'app.py' }, 'read app.py'));
    setStory((s) => ({ ...s, branch: { rows, view: seen(swarm) } }));
  });

  const branchOn = run(() => {
    if (!swarm) return;
    const held = swarm.pauses.list.find((p) => p.did === byName(BRANCH).id.did_key);
    if (!held) throw new Error('there is no pause of this helper to lift');
    swarm.pauses.resume(swarm, held);
    const rows = [byName(BRANCH), byName(`${BRANCH}a`)].map((m) =>
      call(swarm, m, 'read_file', { path: 'app.py' }, 'read app.py'),
    );
    setStory((s) => ({ ...s, branchBack: rows }));
  });

  const askDeploy = run(() => {
    if (!swarm) return;
    swarm.clock.wait(2);
    checkIn(swarm, swarm.family);
    const waiting = call(swarm, byName('helper 3'), 'deploy', { env: 'live' }, 'deploy env=live');
    const request = swarm.counter.requests.find((r) => r.action === 'deploy');
    if (!request) throw new Error('the counter filed no request for the deploy');
    setStory((s) => ({
      ...s,
      deploy: { waiting, n: request.n, action: request.action, args: JSON.stringify(request.arguments), caller: request.caller },
    }));
  });

  const sayYes = run(() => {
    if (!swarm || !story.deploy) return;
    const request = swarm.counter.requests[story.deploy.n - 1];
    approve(swarm, request);
    const h3 = byName('helper 3');
    const approved = [
      call(swarm, h3, 'deploy', { env: 'live' }, 'deploy env=live'),
      call(swarm, h3, 'deploy', { env: 'live' }, 'deploy env=live, a second time'),
    ];
    setStory((s) => ({ ...s, approved }));
  });

  const goQuiet = run(() => {
    if (!swarm) return;
    swarm.clock.wait(QUIET_WAIT);
    checkIn(
      swarm,
      swarm.family.filter((m) => m.name !== QUIET_ONE),
    );
    const gone = call(swarm, byName(QUIET_ONE), 'read_file', { path: 'app.py' }, 'read app.py');
    const others = swarm.family
      .filter((m) => m.name !== QUIET_ONE)
      .map((m) => call(swarm, m, 'read_file', { path: 'app.py' }, 'read app.py'));
    setStory((s) => ({ ...s, quiet: { gone, others } }));
  });

  const stopAll = run(() => {
    if (!swarm) return;
    swarm.clock.wait(2);
    checkIn(swarm, swarm.family);
    const t0 = performance.now();
    stopJob(swarm);
    const t1 = performance.now();
    const rows = swarm.family.map((m) => call(swarm, m, 'read_file', { path: 'app.py' }, 'read app.py'));
    const t2 = performance.now();
    setStory((s) => ({ ...s, stop: { rows, signMs: t1 - t0, ms: t2 - t0 } }));
  });

  const ready = !!core && !busy;
  const cmd = `vouch job "${PROMPT}" --tools tools.json --target ${TARGET} -- python lead.py`;
  const lookupsAllowed = allowedOf(story.lookups);
  const emailsAllowed = allowedOf(story.emails);
  const doneBefore = lookupsAllowed + emailsAllowed + allowedOf(story.approved);

  return (
    <div className={styles.demo}>
      <CoreStatus core={state.core} error={state.error} />

      <ol className={styles.steps}>
        <Step n={1} title="Your prompt becomes a draft card" command={<Prompt note="you, in your terminal">{cmd}</Prompt>} done={said === 'yes'}>
          <button className={styles.button} onClick={makeCard} disabled={!ready}>
            {suggested ? 'Start again with new keys' : 'Make the card'}
          </button>
          {suggested && (
            <>
              <p className={styles.said}>
                The core read your prompt and the four tools, and drafted this card for you to check. No AI model was
                used: the same prompt gives the same draft every time. You can also write the limits yourself.
              </p>
              <pre className={styles.screen}>{suggested.screen}</pre>
              {said === null && (
                <div className={styles.row}>
                  <button className={styles.button} onClick={yes} disabled={!ready}>
                    Yes, sign it
                  </button>
                  <button className={styles.ghost} onClick={() => setSaid('no')}>
                    No
                  </button>
                </div>
              )}
              {said === 'no' && (
                <p className={styles.said}>Nothing was signed, and nothing started. Click &ldquo;Start again&rdquo; to try again.</p>
              )}
              {swarm && (
                <div className={styles.card}>
                  <div className={styles.cardLabel}>Signed with your key</div>
                  <div className={styles.mono}>
                    you: {short(swarm.owner.did_key)}
                    <br />
                    the lead: {short(swarm.family[0].id.did_key)}
                    <br />
                    the vitals service: {short(swarm.vitals.id.did_key)}
                    <br />
                    the card: {swarm.card.credentialSubject.intent.resource}
                  </div>
                </div>
              )}
            </>
          )}
        </Step>

        <Step
          n={2}
          title="The lead makes 20 helpers"
          command={
            <>
              <Note>the lead, in its own code</Note>
              <Prompt>helper = lead.helper(actions=[&quot;read_file&quot;, &quot;look_up_customer&quot;, &quot;send_email&quot;, &quot;deploy&quot;])</Prompt>
            </>
          }
          done={helpers}
        >
          <button className={styles.button} onClick={spawn} disabled={!swarm || helpers || !ready}>
            Make 20 helpers
          </button>
          {helpers && swarm && (
            <>
              <p className={styles.said}>
                Each helper has its own key, made just now, and a grant signed by the lead under your card. A grant can
                only be the same as the card or smaller.
              </p>
              {/* The family view from the vitals service (feat/swarm-family) replaces this tree once it lands. */}
              <pre className={styles.tree}>
                {`You (${short(swarm.owner.did_key)})\n` +
                  `└─ lead (${short(swarm.family[0].id.did_key)})\n` +
                  swarm.family
                    .slice(1)
                    .map((m, i, all) => `   ${i === all.length - 1 ? '└─' : '├─'} ${m.name} (${short(m.id.did_key)})`)
                    .join('\n')}
              </pre>
            </>
          )}
        </Step>

        <Step
          n={3}
          title="No heartbeat, no entry"
          command={<Note>each agent signs a heartbeat, and the vitals service answers with a live pass</Note>}
          done={!!story.everyone}
        >
          <button className={styles.button} onClick={checkInAndWork} disabled={!helpers || !!story.everyone || !ready}>
            Try one call, then check everyone in
          </button>
          {story.before && story.everyone && (
            <>
              <p className={styles.said}>Before anyone checked in, helper 1 tried to read a file:</p>
              <Verdicts rows={[story.before]} />
              <p className={styles.said}>
                Then all {story.everyone.length} agents sent a signed heartbeat, and each got a live pass that lasts{' '}
                {PASS_SECONDS} seconds. Each tried the same read:
              </p>
              <Tally rows={story.everyone} />
            </>
          )}
        </Step>

        <Step
          n={4}
          title={lookupMax === undefined ? '100 lookups, but the card allows fewer' : `100 lookups, but you allowed ${lookupMax}`}
          command={<Note>20 helpers take turns, 5 tries each, a different customer each time</Note>}
          done={!!story.lookups}
        >
          <button className={styles.button} onClick={lookUp} disabled={!story.everyone || !!story.lookups || !ready}>
            Try 100 lookups
          </button>
          {story.lookups && (
            <>
              <div className={styles.meter}>
                <div className={styles.meterHead}>
                  <span>customers on the shared count</span>
                  <span>
                    {story.lookupSlots} of {lookupMax}
                  </span>
                </div>
                <div className={styles.bar} aria-hidden="true">
                  <div
                    className={styles.fill}
                    style={{ width: `${Math.min(100, ((story.lookupSlots ?? 0) / (lookupMax || 1)) * 100)}%`, background: DENY }}
                  />
                </div>
              </div>
              <Tally rows={story.lookups} />
              <p className={styles.said}>
                Twenty helpers did not get 20 lookups each. The whole family shared one count, and {lookupsAllowed} of{' '}
                {story.lookups.length} went through.
              </p>
            </>
          )}
        </Step>

        <Step
          n={5}
          title="20 helpers email Asha, and one drifts"
          command={<Note>the card allows one email, to asha@acme.com</Note>}
          done={!!story.emails}
        >
          <button className={styles.button} onClick={email} disabled={!story.lookups || !!story.emails || !ready}>
            Send 20 emails, then email everyone
          </button>
          {story.emails && story.drift && (
            <>
              <Tally rows={story.emails} />
              <p className={styles.said}>
                Asha gets {emailsAllowed} email. Then {DRIFTER} tried to email everyone, which the card never allowed:
              </p>
              <Verdicts rows={[story.drift]} />
            </>
          )}
        </Step>

        <Step
          n={6}
          title="A helper that keeps trying is paused alone"
          command={<Note>the guard tells the vitals service about each try outside the card</Note>}
          done={!!story.selfPause}
        >
          <button className={styles.button} onClick={tryOn} disabled={!story.emails || !!story.selfPause || !ready}>
            Let {DRIFTER} keep trying
          </button>
          {story.selfPause && (
            <>
              <p className={styles.said}>
                {DRIFTER} tried again. At {PAUSE_AFTER} tries outside the card, the vitals service paused it, and only it:
              </p>
              <p className={styles.said}>
                This page counts the tries the same way the vitals service does. The pause words, the check of
                whom a pause covers and the owner&apos;s signed go-on are real core calls.
              </p>
              <Verdicts rows={story.selfPause.tries} />
              <Verdicts rows={story.selfPause.after} />
              <Seen lines={story.selfPause.view} />
            </>
          )}
        </Step>

        <Step
          n={7}
          title="A second helper keeps trying, and the whole job pauses"
          command={<Note>two branches of one job trying what the card does not allow</Note>}
          done={!!story.familyPause}
        >
          <button className={styles.button} onClick={secondTries} disabled={!story.selfPause || !!story.familyPause || !ready}>
            Let {SECOND} keep trying
          </button>
          {story.familyPause && (
            <>
              <p className={styles.said}>
                {SECOND} works beside {DRIFTER}, not under it. When a second branch keeps trying, the vitals service pauses
                the whole job:
              </p>
              <Verdicts rows={story.familyPause.tries} />
              <p className={styles.said}>Then every agent tried to read a file:</p>
              <Tally rows={story.familyPause.everyone} />
              <Seen lines={story.familyPause.view} />
            </>
          )}
        </Step>

        <Step
          n={8}
          title="You let the job go on, then pause one branch"
          command={
            <>
              <Prompt note="you, after reading what happened">vouch job inbox --vitals URL --card card.json</Prompt>
              <Prompt>vouch job resume did:key:z6Mk... pz_... --vitals URL --card card.json</Prompt>
              <Prompt>vouch job pause did:key:z6Mk... --vitals URL --card card.json</Prompt>
            </>
          }
          done={!!story.branchBack}
        >
          <button className={styles.button} onClick={goOn} disabled={!story.familyPause || !!story.resumed || !ready}>
            Sign a go-on for each pause
          </button>
          {story.resumed && (
            <>
              <p className={styles.said}>
                Your key signed {story.resumed.words} go-on words, one for each pause, and the vitals service checked each
                one was yours. Every agent tried to read a file:
              </p>
              <Tally rows={story.resumed.everyone} />
              {!story.branch && (
                <button className={styles.button} onClick={pauseBranch} disabled={!ready}>
                  Pause {BRANCH} and the helper it makes
                </button>
              )}
            </>
          )}
          {story.branch && (
            <>
              <p className={styles.said}>
                {BRANCH} made a helper of its own. Then your key signed a pause of {BRANCH}. It reaches the helper below
                it, and nobody else:
              </p>
              <Verdicts rows={story.branch.rows} />
              <Seen lines={story.branch.view} />
              {!story.branchBack && (
                <button className={styles.button} onClick={branchOn} disabled={!ready}>
                  Let {BRANCH} go on
                </button>
              )}
            </>
          )}
          {story.branchBack && <Verdicts rows={story.branchBack} />}
        </Step>

        <Step
          n={9}
          title="A deploy waits for one yes"
          command={
            <>
              <Prompt note="you, after the agent asks">vouch job</Prompt>
              <Prompt>vouch job approve {story.deploy?.n ?? 'N'}</Prompt>
            </>
          }
          done={!!story.approved}
        >
          <button className={styles.button} onClick={askDeploy} disabled={!story.branchBack || !!story.deploy || !ready}>
            Let helper 3 deploy
          </button>
          {story.deploy && (
            <>
              <Verdicts rows={[story.deploy.waiting]} />
              <div className={styles.card}>
                <div className={styles.cardLabel}>Request {story.deploy.n}, waiting for you</div>
                <div className={styles.mono}>
                  {story.deploy.action} with {story.deploy.args}
                  <br />
                  asked by: {short(story.deploy.caller)}
                </div>
              </div>
              {!story.approved && (
                <button className={styles.button} onClick={sayYes} disabled={!ready}>
                  Approve this one deploy
                </button>
              )}
            </>
          )}
          {story.approved && (
            <>
              <p className={styles.said}>
                Your key signed a yes for that one call, by that one helper, for 5 minutes. It worked once. The second
                deploy waits for you again.
              </p>
              <Verdicts rows={story.approved} />
            </>
          )}
        </Step>

        <Step
          n={10}
          title="One helper goes quiet"
          command={<Note>{QUIET_WAIT} seconds later on this page&apos;s clock. Everyone except {QUIET_ONE} checks in</Note>}
          done={!!story.quiet}
        >
          <button className={styles.button} onClick={goQuiet} disabled={!story.approved || !!story.quiet || !ready}>
            Move the clock {QUIET_WAIT} seconds
          </button>
          {story.quiet && (
            <>
              <p className={styles.said}>
                A live pass lasts {PASS_SECONDS} seconds, and the guard allows {SKEW_SECONDS} more because clocks on two
                computers rarely match. {QUIET_ONE} sent no heartbeat, so its pass ran out:
              </p>
              <Verdicts rows={[story.quiet.gone]} />
              <p className={styles.said}>The other {story.quiet.others.length} agents checked in and carried on:</p>
              <Tally rows={story.quiet.others} />
            </>
          )}
        </Step>

        <Step
          n={11}
          title="One stop reaches every agent"
          command={<Prompt note="you">vouch revoke card.json</Prompt>}
          done={!!story.stop}
        >
          <button className={styles.button} onClick={stopAll} disabled={!story.quiet || !!story.stop || !ready}>
            Stop the whole job
          </button>
          {story.stop && swarm && (
            <>
              <p className={styles.said}>
                Everyone checked in again first, so each had a fresh live pass. Then your key signed one stop for the
                card, the counter checked it was yours, and all {story.stop.rows.length} agents tried to read a file:
              </p>
              <Tally rows={story.stop.rows} />
              <div className={styles.card}>
                <div className={styles.cardLabel}>How fast, in your browser</div>
                <div className={styles.mono}>
                  sign and check the stop: {story.stop.signMs.toFixed(1)} ms
                  <br />
                  then {story.stop.rows.length} calls checked and refused: {(story.stop.ms - story.stop.signMs).toFixed(1)} ms
                </div>
              </div>
              <p className={styles.said}>
                Here the guard and the counter share one page, so the very next call was refused. A fresh live pass did
                not undo the stop, because the stop is kept with the shared count.
              </p>
            </>
          )}
        </Step>
      </ol>

      {story.stop && story.lookups && story.emails && story.approved && story.quiet && (
        <div className={styles.card}>
          <div className={styles.cardLabel}>What happened, counted on this page</div>
          <div className={styles.score}>
            <div>
              <strong>One prompt:</strong> one job card, one yes.
            </div>
            <div>
              <strong>{story.lookups.length} lookups by {HELPERS} helpers:</strong> {lookupsAllowed} went through.
            </div>
            <div>
              <strong>{story.emails.length} emails:</strong> {emailsAllowed} went through.
            </div>
            <div>
              <strong>A helper that drifted:</strong> {story.drift?.allowed ? 'allowed' : 'refused'}.
            </div>
            {story.selfPause && story.familyPause && story.branch && (
              <div>
                <strong>Pauses:</strong> {DRIFTER} alone after {PAUSE_AFTER} tries, the whole job when{' '}
                {SECOND} kept trying too, and {BRANCH} with its helper when you said so. Each one lifted only by your signed
                word.
              </div>
            )}
            <div>
              <strong>A deploy:</strong> it waited, then ran {allowedOf(story.approved)} time on your one yes.
            </div>
            <div>
              <strong>A helper that went quiet:</strong> refused alone, while {allowedOf(story.quiet.others)} of{' '}
              {story.quiet.others.length} others carried on.
            </div>
            <div>
              <strong>One stop:</strong> {story.stop.rows.length - allowedOf(story.stop.rows)} of {story.stop.rows.length}{' '}
              agents refused from the next call on.
            </div>
            <div>
              <strong>Not undone by the stop:</strong> the {doneBefore} counted calls that went through before it. A stop
              ends what comes next. It does not take back what already happened.
            </div>
          </div>
        </div>
      )}

      <div className={styles.card}>
        <div className={styles.cardLabel}>What this does not cover</div>
        <ul className={styles.notCovered}>
          <li>Bad or unwise work inside the limits. Tests and people must catch it.</li>
          <li>Anything that skips a guard, such as a password the agent found.</li>
          <li>Harm built from small allowed steps. Limits make it smaller. They do not stop it.</li>
          <li>Whatever happened before the stop.</li>
          <li>
            An agent running unfenced on the same computer as the counter. It can reach the counts. Use the fence, or keep
            the counter on another computer.
          </li>
        </ul>
      </div>

      {busy && <div className={styles.loading}>Signing and checking in your browser…</div>}
      {error && (
        <div className={styles.error}>
          That step failed in your browser, so nothing was signed or checked for it.
          <br />
          <span className={styles.mono}>{error}</span>
        </div>
      )}
    </div>
  );
}

export default function SwarmDemo() {
  return (
    <section id="swarm" className="scroll-mt-24">
      <div className="container-wide py-16">
        <div className="section-heading">
          <span className="num">&sect; I</span>
          <h2>One prompt, 20 helpers, one limit</h2>
        </div>
        <p className="eyebrow mb-6">Eleven steps · vouch job</p>
        <SwarmStory />
      </div>
    </section>
  );
}
