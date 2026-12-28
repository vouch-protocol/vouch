'use client';

import React, { useEffect, useState } from 'react';

import styles from './ReplicaDemo.module.css';

/**
 * One agent, many copies: the agent gives each running copy an identity of
 * its own (a replica grant), every copy calls a server, one copy tries to do
 * more than the agent and to pass its grant on, and one copy is cut off
 * alone. Last, a critical action asks the agent's owners for a live co-sign.
 *
 * Everything is real. The Vouch Protocol core, compiled to WebAssembly, makes
 * the keys, signs each replica grant (issueReplicaGrant, or issueCredential
 * with the same grant on a core from before it), signs each call and refuses
 * the calls a copy may not sign (issueCredential), and decides every call as
 * a guard does (verifyDecision with `revokedList`). The co-sign is a 2-of-3
 * FROST signature (threshold*) over the bytes the core gives
 * (authorityStateRules cosignSigningInput), checked by verifyLiveCosign.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

/* ------------------------------------------------------------------ */
/* WASM core loader, same approach as the other live-crypto demos.       */
/* ------------------------------------------------------------------ */

type Core = {
  generateEd25519: () => string;
  didKeyFromEd25519: (publicKeyB64: string) => string;
  issueCredential: (requestJson: string) => string;
  issueReplicaGrant?: (requestJson: string) => string;
  verifyDecision: (requestJson: string) => string;
  authorityStateRules: (requestJson: string) => string;
  thresholdGenerateKey: (minSigners: number, maxSigners: number) => string;
  thresholdCommit: (keyShareJson: string) => string;
  thresholdSignShare: (messageB64: string, keyShareJson: string, noncesB64: string, commitmentsJson: string) => string;
  thresholdAggregate: (messageB64: string, commitmentsJson: string, sharesJson: string, groupPublicKeyJson: string) => string;
};

type Identity = { seed_b64: string; did_key: string };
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

const TARGET = 'crm';
const GRANTED = { action: 'read', target: TARGET, resource: 'customers' };
const READ = { action: 'read', target: TARGET, resource: 'customers/42' };
const OWNERS = ['Asha', 'Ben', 'Chen'] as const;

/** A guard's words for what the core says. */
const WORDS: Record<string, string> = {
  'revoked_here:agent': 'credential revoked: this server stopped this copy',
  cosign_nonce_mismatch: 'the co-sign answers an older question, so it can’t be used again',
};

const iso = (date: Date) => date.toISOString().replace(/\.\d{3}Z$/, 'Z');
const short = (text: string) => `${text.slice(0, 18)}…${text.slice(-6)}`;

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** base58btc, for a co-sign's proofValue (a multibase "z" value). */
function base58(bytes: Uint8Array): string {
  const digits: number[] = [];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i] << 8;
      digits[i] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let out = '';
  for (const byte of bytes) {
    if (byte !== 0) break;
    out += '1';
  }
  for (let i = digits.length - 1; i >= 0; i--) out += B58[digits[i]];
  return out;
}

const fromB64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

function issue(core: Core, by: Identity, intent: Json, parent?: Json, validSeconds?: number): Json {
  return JSON.parse(
    core.issueCredential(
      JSON.stringify({
        issuer: by.did_key,
        intent,
        now: iso(new Date()),
        ed25519Seed: by.seed_b64,
        ...(parent && { parentCredential: parent }),
        ...(validSeconds && { validSeconds }),
      }),
    ),
  ) as Json;
}

/** The agent signs a copy its replica grant. */
function replicaGrant(core: Core, agent: Identity, copy: Identity): Json {
  if (core.issueReplicaGrant) {
    return JSON.parse(
      core.issueReplicaGrant(
        JSON.stringify({
          issuer: agent.did_key,
          ed25519Seed: agent.seed_b64,
          replica: copy.did_key,
          ...GRANTED,
          now: iso(new Date()),
        }),
      ),
    ) as Json;
  }
  // A core from before issueReplicaGrant: the very same grant, signed the same way.
  return issue(core, agent, { ...GRANTED, delegatee: copy.did_key, replicaOf: agent.did_key }, undefined, 86400);
}

type Group = { key: { shares: Json[]; group_public_key: { verifying_key: string } & Json }; did: string };

type World = {
  agent: Identity;
  copies: Identity[];
  grants: Json[];
  helper: Identity;
  owners: Group;
};

function begin(core: Core): World {
  const make = () => JSON.parse(core.generateEd25519()) as Identity;
  const agent = make();
  const copies = [make(), make(), make()];
  const grants = copies.map((copy) => replicaGrant(core, agent, copy));
  const key = JSON.parse(core.thresholdGenerateKey(2, 3)) as Group['key'];
  const owners = { key, did: core.didKeyFromEd25519(key.group_public_key.verifying_key) };
  return { agent, copies, grants, helper: make(), owners };
}

type Answer = { allowed: boolean; reason: string };

/** Copy n (0 to 2) signs a call, and the server answers with its list as it is now. */
function call(core: Core, world: World, n: number, list: string | null): Answer {
  const credential = issue(core, world.copies[n], READ, world.grants[n]);
  const decision = JSON.parse(
    core.verifyDecision(
      JSON.stringify({
        credential,
        now: iso(new Date()),
        clockSkewSeconds: 30,
        checkStatus: false,
        trustedRoots: [world.agent.did_key],
        ...(list !== null && { revokedList: list }),
      }),
    ),
  ) as { valid: boolean; reason: string | null };
  if (decision.valid) return { allowed: true, reason: 'signed by the copy, under a grant from the agent' };
  return { allowed: false, reason: WORDS[decision.reason ?? ''] ?? decision.reason ?? 'refused' };
}

/** What the copy's own signer says to an intent: signed, or the refusal. */
function trySign(core: Core, world: World, intent: Json): Answer {
  try {
    issue(core, world.copies[0], intent, world.grants[0]);
    return { allowed: true, reason: 'signed' };
  } catch (e) {
    const text = e instanceof Error ? e.message : String(e);
    return { allowed: false, reason: text.replace(/^json error: /, '') };
  }
}

const listOf = (did: string) =>
  `{\n  "version": 1,\n  "revoked": [\n    ${JSON.stringify({ did, at: iso(new Date()) })}\n  ]\n}\n`;

type Cosign = Json & { nonce: string };

/** Two of the three owners sign the authority's state now, for this nonce. */
function cosign(core: Core, owners: Group, nonce: string): Cosign {
  const state = { authority: owners.did, authorityEpoch: 1, status: 'active', nonce, created: iso(new Date()) };
  const { signingInput } = JSON.parse(
    core.authorityStateRules(JSON.stringify({ fn: 'cosignSigningInput', ...state })),
  ) as { signingInput: string };
  const signers = owners.key.shares.slice(0, 2).map((share) => JSON.stringify(share));
  const ids = owners.key.shares.slice(0, 2).map((share) => share.identifier as string);
  const rounds = signers.map((share) => JSON.parse(core.thresholdCommit(share)) as { nonces: string; commitments: string });
  const commitments = JSON.stringify(Object.fromEntries(ids.map((id, i) => [id, rounds[i].commitments])));
  const parts = JSON.stringify(
    Object.fromEntries(ids.map((id, i) => [id, core.thresholdSignShare(signingInput, signers[i], rounds[i].nonces, commitments)])),
  );
  const signature = core.thresholdAggregate(signingInput, commitments, parts, JSON.stringify(owners.key.group_public_key));
  return { type: 'AuthorityStateCosign', ...state, proofValue: 'z' + base58(fromB64(signature)) };
}

function checkCosign(core: Core, owners: Group, sign: Cosign, expectedNonce: string): Answer {
  const answer = JSON.parse(
    core.authorityStateRules(
      JSON.stringify({
        fn: 'verifyLiveCosign',
        cosign: sign,
        groupPublicKey: owners.key.group_public_key.verifying_key,
        expectedNonce,
        maxAgeSeconds: 30,
        now: iso(new Date()),
      }),
    ),
  ) as { ok: boolean; reason: string };
  return { allowed: answer.ok, reason: WORDS[answer.reason] ?? answer.reason };
}

/** The intent of a signed grant, with its DIDs cut short to fit. */
function intentOf(grant: Json): string {
  const intent = ((grant.credentialSubject ?? {}) as Json).intent as Record<string, string>;
  const shown = Object.fromEntries(Object.entries(intent).map(([k, v]) => [k, v.startsWith('did:') ? short(v) : v]));
  return JSON.stringify(shown, null, 2);
}

const newNonce = () => crypto.randomUUID().replace(/-/g, '');

/* ------------------------------------------------------------------ */

function Verdict({ who, answer, yes = 'LET IN', no = 'REFUSED' }: { who: string; answer: Answer; yes?: string; no?: string }) {
  const color = answer.allowed ? ALLOW : DENY;
  return (
    <div className={styles.verdict}>
      <span className={styles.caller}>{who}</span>
      <span className={styles.badge} style={{ color, borderColor: color }}>
        {answer.allowed ? `✓ ${yes}` : `✕ ${no}`}
      </span>
      <span className={styles.reason}>{answer.reason}</span>
    </div>
  );
}

function Verdicts({ answers }: { answers: Answer[] }) {
  return (
    <div className={styles.checks} role="status" aria-live="polite">
      {answers.map((answer, i) => (
        <Verdict key={i} who={`Copy ${i + 1}`} answer={answer} />
      ))}
    </div>
  );
}

function Line({ children, note, prompt = '>>> ' }: { children: React.ReactNode; note?: string; prompt?: string }) {
  return (
    <div className={styles.termLine}>
      {note && <span className={styles.termNote}># {note}</span>}
      <span>
        <span className={styles.termDollar}>{prompt}</span>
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

type State = {
  called?: Answer[];
  wider?: Answer;
  passOn?: Answer;
  stopped?: { list: string; answers: Answer[] };
  live?: { sign: Cosign; answer: Answer };
  replay?: Answer;
};

function OneAgentManyCopies() {
  const [status, setStatus] = useState<'loading' | 'ready' | 'error'>('loading');
  const [errorMsg, setErrorMsg] = useState('');
  const [stepError, setStepError] = useState('');
  const [core, setCore] = useState<Core | null>(null);
  const [world, setWorld] = useState<World | null>(null);
  const [state, setState] = useState<State>({});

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

  const run = (f: (core: Core, world: World) => State) => () => {
    setStepError('');
    if (!core || !world) return;
    try {
      setState({ ...state, ...f(core, world) });
    } catch (e) {
      setStepError(e instanceof Error ? e.message : String(e));
    }
  };

  const start = () => {
    setStepError('');
    if (!core) return;
    try {
      setState({});
      setWorld(begin(core));
    } catch (e) {
      setStepError(e instanceof Error ? e.message : String(e));
    }
  };

  const ready = status === 'ready' && !!world;
  const agent = world?.agent.did_key ?? '<the agent’s DID>';
  const copy3 = world?.copies[2].did_key ?? '<copy 3’s DID>';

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
          title="The agent makes three copies of itself"
          command={
            <>
              <Line note="once for each copy">
                copy, grant = issue_replica_identity(agent, action=&quot;read&quot;, target=&quot;crm&quot;,
                resource=&quot;customers&quot;)
              </Line>
            </>
          }
          done={!!world}
        >
          <button className={styles.button} onClick={start} disabled={status !== 'ready'}>
            {world ? 'Start again with new keys' : 'Make three copies'}
          </button>
          {world && (
            <>
              <p className={styles.said}>
                Your browser made a key for the agent and one for each copy, and the agent signed each copy a grant.
                Each copy may read <code className={styles.code}>customers</code>, as the agent may. Each has its own
                DID, like a badge with its own name.
              </p>
              <div className={styles.copies}>
                {world.copies.map((copy, i) => (
                  <div key={copy.did_key} className={styles.copy}>
                    <div className={styles.cardLabel}>Copy {i + 1}</div>
                    <div className={styles.mono}>{short(copy.did_key)}</div>
                  </div>
                ))}
              </div>
              <div className={styles.card}>
                <div className={styles.cardLabel}>What copy 1&apos;s grant says, signed by the agent</div>
                <div className={`${styles.mono} ${styles.file}`}>{intentOf(world.grants[0])}</div>
              </div>
              <p className={styles.said}>
                <code className={styles.code}>delegatee</code> is the copy. <code className={styles.code}>replicaOf</code>{' '}
                is the agent it is a copy of. It tells every verifier that this grant is for a copy, so it may be used to act and
                never to pass permission on.
              </p>
            </>
          )}
        </Step>

        <Step
          n={2}
          title="All three copies call your server"
          command={
            <Line note="your server trusts one name: the agent's" prompt="$ ">
              vouch policy init --root {agent} --target crm --action read --resource customers
            </Line>
          }
          done={!!state.called}
        >
          <button
            className={styles.button}
            onClick={run((c, w) => ({ called: [0, 1, 2].map((n) => call(c, w, n, null)) }))}
            disabled={!ready}
          >
            Let each copy read customers/42
          </button>
          {state.called && (
            <>
              <p className={styles.said}>
                Three different signatures, from three different keys. Each one leads back to the agent through its
                own grant. Your server can tell exactly which copy made each call.
              </p>
              <Verdicts answers={state.called} />
            </>
          )}
        </Step>

        <Step
          n={3}
          title="Copy 1 tries to do more than the agent"
          command={
            <Line>
              copy.sign(action=&quot;delete&quot;, target=&quot;crm&quot;, resource=&quot;customers/42&quot;,
              parent_credential=grant)
            </Line>
          }
          done={!!state.wider}
        >
          <button
            className={styles.button}
            onClick={run((c, w) => ({ wider: trySign(c, w, { ...READ, action: 'delete' }) }))}
            disabled={!ready}
          >
            Ask copy 1 to delete customers/42
          </button>
          {state.wider && (
            <>
              <p className={styles.said}>
                The grant says read. The copy&apos;s own signer refuses, so nothing is sent at all.
              </p>
              <Verdict who="Copy 1" answer={state.wider} no="NOT SIGNED" />
            </>
          )}
        </Step>

        <Step
          n={4}
          title="Copy 1 tries to hand its permission on"
          command={
            <Line note="a grant from the copy to a helper">
              copy.sign(intent={'{'}&quot;action&quot;: &quot;read&quot;, ..., &quot;delegatee&quot;: helper.did{'}'},
              parent_credential=grant)
            </Line>
          }
          done={!!state.passOn}
        >
          <button
            className={styles.button}
            onClick={run((c, w) => ({ passOn: trySign(c, w, { ...GRANTED, delegatee: w.helper.did_key }) }))}
            disabled={!ready}
          >
            Ask copy 1 to give a helper its grant
          </button>
          {state.passOn && (
            <>
              <p className={styles.said}>
                A copy may only act. Its signer won&apos;t sign a grant under a copy&apos;s grant, and every verifier
                refuses such a chain too. New copies come from the agent alone.
              </p>
              <Verdict who="Copy 1" answer={state.passOn} no="NOT SIGNED" />
            </>
          )}
        </Step>

        <Step
          n={5}
          title="Copy 3 goes wrong, and you cut it off alone"
          command={
            <Line note="in the folder with your server's rules" prompt="$ ">
              vouch revoke {copy3}
            </Line>
          }
          done={!!state.stopped}
        >
          <button
            className={styles.button}
            onClick={run((c, w) => {
              const list = listOf(w.copies[2].did_key);
              return { stopped: { list, answers: [0, 1, 2].map((n) => call(c, w, n, list)) } };
            })}
            disabled={!ready}
          >
            Stop copy 3, and let all three call again
          </button>
          {state.stopped && (
            <>
              <p className={styles.said}>
                The server&apos;s list names one copy. That copy is refused from its next call on. The other two never
                notice.
              </p>
              <div className={styles.card}>
                <div className={styles.cardLabel}>vouch-revoked.json, next to your server&apos;s rules</div>
                <div className={`${styles.mono} ${styles.file}`}>{state.stopped.list}</div>
              </div>
              <Verdicts answers={state.stopped.answers} />
            </>
          )}
        </Step>

        <Step
          n={6}
          title="A critical action asks the owners to co-sign, live"
          command={
            <>
              <Line note="the verifier sends a fresh nonce; two of the three owners sign right now">
                cosign = build_live_authority_cosign(authority_did=owners, authority_epoch=1, nonce=nonce, sign=two_of_three)
              </Line>
              <Line>verify_live_authority_cosign(cosign, owners_key, expected_nonce=nonce).ok</Line>
            </>
          }
          done={!!state.replay}
        >
          <p className={styles.said}>
            Before copy 1 exports the whole customer list, the guard wants the owners&apos; word from this very moment.
            {` ${OWNERS.join(', ')}`} share one key, and any two of them can sign with it.
          </p>
          <div className={styles.buttons}>
            <button
              className={styles.button}
              onClick={run((c, w) => {
                const nonce = newNonce();
                const sign = cosign(c, w.owners, nonce);
                return { live: { sign, answer: checkCosign(c, w.owners, sign, nonce) }, replay: undefined };
              })}
              disabled={!ready}
            >
              {OWNERS[0]} and {OWNERS[1]} co-sign now
            </button>
            <button
              className={styles.ghost}
              onClick={run((c, w) => ({ replay: checkCosign(c, w.owners, state.live!.sign, newNonce()) }))}
              disabled={!ready || !state.live}
            >
              Send the same co-sign for the next action
            </button>
          </div>
          {state.live && (
            <>
              <div className={styles.card}>
                <div className={styles.cardLabel}>The live co-sign</div>
                <div className={`${styles.mono} ${styles.file}`}>
                  {JSON.stringify({ ...state.live.sign, authority: short(state.live.sign.authority as string) }, null, 2)}
                </div>
              </div>
              <Verdict who="Co-sign" answer={state.live.answer} yes="ACCEPTED" />
            </>
          )}
          {state.replay && (
            <>
              <p className={styles.said}>
                The next action comes with a new nonce. The old co-sign answers the old one, so it is refused.
              </p>
              <Verdict who="Again" answer={state.replay} />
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

export default function ReplicaDemo() {
  return (
    <section id="replicas" className="scroll-mt-24">
      <div className="container-wide py-16">
        <div className="section-heading">
          <span className="num">§ I</span>
          <h2>Copies that act, and never pass it on</h2>
        </div>
        <p className="eyebrow mb-6">Six steps, one button each · issue_replica_identity, revoke, live co-sign</p>
        <OneAgentManyCopies />
      </div>
    </section>
  );
}
