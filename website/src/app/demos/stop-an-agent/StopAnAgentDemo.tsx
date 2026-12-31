'use client';

import React, { useEffect, useState } from 'react';

import { bothKeys, mldsaKeysOf, newIdentity, type Identity, type KeyCore } from '../_shared/wasm';
import styles from './StopAnAgentDemo.module.css';

/**
 * Stopping an agent, as the terminal walks it: a company gives an agent a
 * grant, the agent passes a part of it on to a helper, and both call a server.
 * Then the server's owner stops the agent, takes that back, stops one grant,
 * and last the file that holds all this gets damaged.
 *
 * Everything is real. The Vouch Protocol core, compiled to WebAssembly, makes
 * the keys, signs the grants and each call with Ed25519 and ML-DSA
 * (issueCredential), and decides every call with the text of the server's own
 * list (verifyDecision with `revokedList`), as a guard does. The list has the
 * form `vouch revoke` writes to vouch-revoked.json.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

/* ------------------------------------------------------------------ */
/* WASM core loader, same approach as the other live-crypto demos.       */
/* ------------------------------------------------------------------ */

type Core = KeyCore & {
  issueCredential: (requestJson: string) => string;
  verifyDecision: (requestJson: string) => string;
  grantChainRules: (requestJson: string) => string;
};

type Json = Record<string, unknown>;

let corePromise: Promise<Core> | null = null;

function loadCore(): Promise<Core> {
  if (!corePromise) {
    corePromise = (async () => {
      const dynamicImport = new Function('u', 'return import(u)') as (u: string) => Promise<Record<string, unknown>>;
      const mod = await dynamicImport('/wasm/vouch_core_wasm.js');
      await (mod.default as () => Promise<unknown>)();
      return mod as unknown as Core;
    })();
  }
  return corePromise;
}

/* ------------------------------------------------------------------ */

const TARGET = 'reports-api';
const READ = { action: 'read', target: TARGET, resource: 'reports/q3' };

/** The answers of a server's guard (vouch/guard), for what the core says. */
const WORDS: Record<string, string> = {
  'revoked_here:agent': 'credential revoked: this server revoked the agent, or one above it',
  'revoked_here:grant': 'grant revoked: this server revoked it',
  revoked_list_unavailable: "revocation status unavailable: this server's revoked list cannot be used",
};

const iso = (date: Date) => date.toISOString().replace(/\.\d{3}Z$/, 'Z');
const short = (text: string) => `${text.slice(0, 18)}…${text.slice(-6)}`;

type World = {
  company: Identity;
  agent: Identity;
  helper: Identity;
  /** The company's grant to the agent. */
  grant: Json;
  /** The part of it the agent gave the helper. */
  part: Json;
};

type Answer = { allowed: boolean; reason: string };
type Round = { agent: Answer; helper: Answer };
type Entry = { did: string; at: string } | { grant: string; at: string };

function issue(core: Core, by: Identity, intent: Json, parent?: Json[], validSeconds?: number): Json {
  return JSON.parse(
    core.issueCredential(
      JSON.stringify({
        issuer: by.did_key,
        intent,
        now: iso(new Date()),
        ...bothKeys(by),
        ...(parent && { parentCredential: parent.length === 1 ? parent[0] : parent }),
        ...(validSeconds && { validSeconds }),
      }),
    ),
  ) as Json;
}

function begin(core: Core): World {
  const [company, agent, helper] = [0, 1, 2].map(() => newIdentity(core));
  const grant = issue(core, company, { action: 'read', resource: 'reports', delegatee: agent.did_key }, undefined, 3600);
  const part = issue(core, agent, { action: 'read', resource: 'reports/q3', delegatee: helper.did_key }, [grant], 3600);
  return { company, agent, helper, grant, part };
}

/** The server's answer to one call. */
function decide(core: Core, world: World, call: Json, list: string | null): Answer {
  const decision = JSON.parse(
    core.verifyDecision(
      JSON.stringify({
        credential: call,
        now: iso(new Date()),
        clockSkewSeconds: 30,
        checkStatus: false,
        trustedRoot: [world.company.did_key],
        mldsaKeys: mldsaKeysOf(world.company, world.agent, world.helper),
        ...(list !== null && { revokedList: list }),
      }),
    ),
  ) as { valid: boolean; reason: string | null };
  if (decision.valid) return { allowed: true, reason: 'signed, and the grants lead back to the company' };
  return { allowed: false, reason: WORDS[decision.reason ?? ''] ?? decision.reason ?? 'refused' };
}

/** Both sign a new call, and the server answers each with its list as it is now. */
function callBoth(core: Core, world: World, list: string | null): Round {
  return {
    agent: decide(core, world, issue(core, world.agent, READ, [world.grant]), list),
    helper: decide(core, world, issue(core, world.helper, READ, [world.grant, world.part]), list),
  };
}

const listOf = (...revoked: Entry[]) =>
  `{\n  "version": 1,\n  "revoked": [${revoked.map((entry) => `\n    ${JSON.stringify(entry)}`).join(',')}${revoked.length ? '\n  ' : ''}]\n}\n`;

/** The name a list has for a grant. */
function digestOf(core: Core, grant: Json): string {
  const answer = JSON.parse(core.grantChainRules(JSON.stringify({ fn: 'contentDigest', grant }))) as {
    ok?: string;
    error?: string;
  };
  if (!answer.ok) throw new Error(answer.error ?? 'the grant could not be read');
  return answer.ok;
}

/* ------------------------------------------------------------------ */

function Verdicts({ round }: { round: Round }) {
  return (
    <div className={styles.checks} role="status" aria-live="polite">
      {(['agent', 'helper'] as const).map((who) => {
        const { allowed, reason } = round[who];
        const color = allowed ? ALLOW : DENY;
        return (
          <div key={who} className={styles.verdict}>
            <span className={styles.caller}>The {who}</span>
            <span className={styles.badge} style={{ color, borderColor: color }}>
              {allowed ? '✓ LET IN' : '✕ REFUSED'}
            </span>
            <span className={styles.reason}>{reason}</span>
          </div>
        );
      })}
    </div>
  );
}

function File({ text }: { text: string }) {
  return (
    <div className={styles.card}>
      <div className={styles.cardLabel}>vouch-revoked.json, next to your server&apos;s rules</div>
      <div className={`${styles.mono} ${styles.file}`}>{text}</div>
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

/** What a step after the first one left: the list, and the answers to both calls. */
type Done = { list: string | null; round: Round };

function StopAnAgent() {
  const [status, setStatus] = useState<'loading' | 'ready' | 'error'>('loading');
  const [errorMsg, setErrorMsg] = useState('');
  const [stepError, setStepError] = useState('');
  const [core, setCore] = useState<Core | null>(null);
  const [world, setWorld] = useState<World | null>(null);
  const [steps, setSteps] = useState<Done[]>([]);

  useEffect(() => {
    let active = true;
    loadCore()
      .then((c) => {
        if (!active) return;
        setCore(c);
        setStatus('ready');
      })
      .catch((e) => {
        if (!active) return;
        setErrorMsg(e instanceof Error ? e.message : String(e));
        setStatus('error');
      });
    return () => {
      active = false;
    };
  }, []);

  const run = (f: () => void) => () => {
    setStepError('');
    try {
      f();
    } catch (e) {
      setStepError(e instanceof Error ? e.message : String(e));
    }
  };

  const start = run(() => {
    if (!core) return;
    setSteps([]);
    setWorld(begin(core));
  });

  /** Put a new list in the server's folder, if any, and let both call. */
  const next = (list: (core: Core, world: World) => string | null) =>
    run(() => {
      if (!core || !world) return;
      const text = list(core, world);
      setSteps([...steps, { list: text, round: callBoth(core, world, text) }]);
    });

  const now = () => iso(new Date());
  const agent = world?.agent.did_key ?? '<the agent’s DID>';
  const [called, stopped, undone, oneGrant, damaged] = steps;
  const open = (step: number) => status === 'ready' && !!world && steps.length === step;

  return (
    <div className={styles.demo}>
      {status === 'loading' && <div className={styles.loading}>Loading the WebAssembly core…</div>}
      {status === 'error' && (
        <div className={styles.error}>
          The in-browser core could not load, so nothing was signed or verified. Nothing here is faked.
          <br />
          <span className={styles.mono}>{errorMsg}</span>
        </div>
      )}

      <ol className={styles.steps}>
        <Step
          n={1}
          title="A company gives an agent permission"
          command={
            <>
              <Prompt note="the company">vouch delegate --to {agent} --action read --resource reports --out grant.json</Prompt>
              <Prompt note="the agent passes a part of it on to a helper">
                vouch delegate --to {world?.helper.did_key ?? '<the helper’s DID>'} --action read --resource reports/q3
                --parent grant.json --out part.json
              </Prompt>
            </>
          }
          done={!!world}
        >
          <button className={styles.button} onClick={start} disabled={status !== 'ready'}>
            {world ? 'Start again with new keys' : 'Give the permission'}
          </button>
          {world && (
            <>
              <p className={styles.said}>
                Your browser made keys for all three and signed two grants. The agent may read <code className={styles.code}>reports</code>.
                The helper may read only <code className={styles.code}>reports/q3</code>.
              </p>
              <div className={styles.card}>
                <div className={styles.cardLabel}>Who is who</div>
                <div className={styles.mono}>
                  the company: {short(world.company.did_key)}
                  <br />
                  the agent: {short(world.agent.did_key)}
                  <br />
                  the helper: {short(world.helper.did_key)}
                </div>
              </div>
            </>
          )}
        </Step>

        <Step
          n={2}
          title="Both of them call your server"
          command={
            <>
              <Prompt note="your server lets in whoever the company gave a grant to">
                vouch policy init --root {world?.company.did_key ?? '<the company’s DID>'}
              </Prompt>
              <Prompt note="once for each of the three: the second key its vouch whoami --mldsa-key prints">
                vouch trust --mldsa-key &quot;$DID=$KEY&quot;
              </Prompt>
              <Prompt note="the agent">VOUCH_GRANT=grant.json python3 agent.py</Prompt>
              <Prompt note="the helper">VOUCH_GRANT=part.json python3 helper.py</Prompt>
            </>
          }
          done={!!called}
        >
          <button className={styles.button} onClick={next(() => null)} disabled={!open(0)}>
            Let both read reports/q3
          </button>
          {called && (
            <>
              <p className={styles.said}>
                Each call is signed on its way out, under the grant in the file. The code of the agent and the helper
                says nothing about it.
              </p>
              <Verdicts round={called.round} />
            </>
          )}
        </Step>

        <Step
          n={3}
          title="The agent goes wrong, and you stop it"
          command={<Prompt note="in the folder with your server’s rules">vouch revoke {agent}</Prompt>}
          done={!!stopped}
        >
          <button
            className={styles.button}
            onClick={next((_, w) => listOf({ did: w.agent.did_key, at: now() }))}
            disabled={!open(1)}
          >
            Stop it, and let both call again
          </button>
          {stopped && (
            <>
              <p className={styles.said}>
                The server reads this file at every call, so nothing is started again. The helper is refused too: its
                permission came from the agent.
              </p>
              <File text={stopped.list ?? ''} />
              <Verdicts round={stopped.round} />
            </>
          )}
        </Step>

        <Step
          n={4}
          title="It was a mistake, so you let it in again"
          command={<Prompt>vouch revoke --undo {agent}</Prompt>}
          done={!!undone}
        >
          <button className={styles.button} onClick={next(() => listOf())} disabled={!open(2)}>
            Take it back, and let both call again
          </button>
          {undone && (
            <>
              <File text={undone.list ?? ''} />
              <Verdicts round={undone.round} />
            </>
          )}
        </Step>

        <Step
          n={5}
          title="You take back one grant only"
          command={<Prompt>vouch revoke part.json</Prompt>}
          done={!!oneGrant}
        >
          <button
            className={styles.button}
            onClick={next((c, w) => listOf({ grant: digestOf(c, w.part), at: now() }))}
            disabled={!open(3)}
          >
            Take back the helper&apos;s grant, and let both call again
          </button>
          {oneGrant && (
            <>
              <p className={styles.said}>
                The list now names the helper&apos;s grant by its fingerprint. The agent keeps its own permission. If
                the agent gives the helper a new grant, that one works.
              </p>
              <File text={oneGrant.list ?? ''} />
              <Verdicts round={oneGrant.round} />
            </>
          )}
        </Step>

        <Step
          n={6}
          title="The file gets damaged"
          command={<Prompt note="a disk that was full, or a hand that slipped">truncate -s 40 vouch-revoked.json</Prompt>}
          done={!!damaged}
        >
          <button
            className={styles.button}
            onClick={next(() => (oneGrant.list ?? '').slice(0, 40))}
            disabled={!open(4)}
          >
            Cut the file short, and let both call again
          </button>
          {damaged && (
            <>
              <p className={styles.said}>
                Your server can no longer tell who is stopped. So it lets nobody in until the file is right again, and
                its log says which file to look at.
              </p>
              <File text={damaged.list ?? ''} />
              <Verdicts round={damaged.round} />
            </>
          )}
        </Step>
      </ol>

      {stepError && (
        <div className={styles.error}>
          That step failed in your browser, so nothing was signed or verified for it.
          <br />
          <span className={styles.mono}>{stepError}</span>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */

export default function StopAnAgentDemo() {
  return (
    <section id="stop-an-agent" className="scroll-mt-24">
      <div className="container-wide py-16">
        <div className="section-heading">
          <span className="num">§ I</span>
          <h2>Stop it, undo it, take back one grant</h2>
        </div>
        <p className="eyebrow mb-6">Six steps, one button each · vouch delegate, revoke</p>
        <StopAnAgent />
      </div>
    </section>
  );
}
