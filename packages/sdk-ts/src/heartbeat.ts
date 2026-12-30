/**
 * Heartbeats (Specification §11): an agent proves every interval that it is
 * still running and still itself, and a vitals service answers with a
 * short-lived live pass the agent sends with each call.
 *
 * - The agent: `agent.heartbeat({ to })` makes one signed heartbeat;
 *   `agent.startHeartbeats(vitals, { every })` sends one every interval and
 *   keeps `agent.livePass` fresh; `agent.stopHeartbeats()` ends it.
 * - The vitals service: `new Vitals(identity)`, then `vitals.check(heartbeat)`
 *   gives the signed live pass, or throws `HeartbeatRefused` saying why.
 * - `CanaryChain`: the chain of secrets that links one heartbeat to the next.
 *
 * Every rule runs in the Rust core (`./core`), the same code as the Python
 * reference and every other Vouch Protocol SDK. This file keeps the host's
 * jobs: the clock, randomness, signing with the agent's key, and the timer.
 *
 * @example
 * ```ts
 * import { AgentIdentity, Vitals } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const vitals = new Vitals(await AgentIdentity.create(undefined, { persist: false }));
 * const livePass = await vitals.check(await agent.heartbeat({ to: vitals.did }));
 * console.log((livePass.type as string[]).at(-1)); // LivePass
 * ```
 */

import * as crypto from 'crypto';

import { core, coreJson } from './core';
import { jobPassContext, jobRule, jobTime, sessionKeyOf, sessionProof as sessionProofFor } from './job';
import { encodeEd25519Public } from './multikey';
import type { Signer } from './signer';

/** What the heartbeat code needs of an agent: its DID, key and signer. */
export interface HeartbeatIdentity {
  readonly did: string;
  readonly publicKeyJwk: string;
  readonly signer: Signer;
}

type Json = Record<string, unknown>;

/**
 * One heartbeat rule of the core. The session and service state stay JSON
 * text here (`asText`), so no number in them is read by JavaScript and
 * written back another way.
 */
function rules(request: Json): Json {
  try {
    return coreJson(core().heartbeatRules, request);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    throw new Error(message.replace(/^json error: /, ''));
  }
}

function nowText(): string {
  return new Date().toISOString();
}

function publicMultikey(identity: HeartbeatIdentity): string {
  const jwk = JSON.parse(identity.publicKeyJwk) as { x?: string };
  return encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x ?? '', 'base64url')));
}

function asText(heartbeat: string | Json): string {
  return typeof heartbeat === 'string' ? heartbeat : JSON.stringify(heartbeat);
}

/**
 * A vitals service refused a heartbeat. The message says why in plain words;
 * `reasons` holds the codes, `answer` the service's whole answer.
 * @example
 * ```ts
 * import { AgentIdentity, HeartbeatRefused, Vitals } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const vitals = new Vitals(await AgentIdentity.create(undefined, { persist: false }));
 * const heartbeat = await agent.heartbeat({ to: vitals.did });
 * await vitals.check(heartbeat);
 * try {
 *   await vitals.check(heartbeat); // the same heartbeat twice
 * } catch (e) {
 *   if (!(e instanceof HeartbeatRefused)) throw e;
 *   console.log(e.message); // why, in plain words
 * }
 * agent.stopHeartbeats();
 * ```
 */
export class HeartbeatRefused extends Error {
  readonly reasons: string[];
  readonly answer: Json;

  constructor(answer: Json) {
    super(typeof answer.words === 'string' ? answer.words : 'The vitals service refused this heartbeat.');
    this.name = 'HeartbeatRefused';
    this.reasons = Array.isArray(answer.reasons)
      ? answer.reasons.filter((r): r is string => typeof r === 'string')
      : [];
    this.answer = answer;
  }
}

/** One step of the canary chain: the commitment to send, and the secret shown. */
export interface CanaryStep {
  commitment: string;
  reveal: string | null;
}

/**
 * The agent's side of the canary chain: each heartbeat promises a fresh
 * secret (its commitment) and shows the secret promised the heartbeat before.
 * A vitals service checks each shown secret against the last promise, so a
 * second copy of the agent's key breaks the chain at once.
 * @example
 * ```ts
 * import { CanaryChain } from '@vouch-protocol-official/sdk';
 *
 * const chain = new CanaryChain();
 * const first = chain.next(); // a commitment, and no secret shown yet
 * const second = chain.next(); // shows the secret the first one promised
 * ```
 */
export class CanaryChain {
  private pending: string | null = null;

  /** The next step, without moving the chain. Keep `fresh` once it was sent. */
  peek(): CanaryStep & { fresh: string } {
    const fresh = core().canarySecret();
    return { commitment: core().canaryCommitment(fresh), reveal: this.pending, fresh };
  }

  /** Keep `fresh` as the secret the next heartbeat shows. */
  keep(fresh: string): void {
    this.pending = fresh;
  }

  /** Move the chain one heartbeat on. */
  next(): CanaryStep {
    const { commitment, reveal, fresh } = this.peek();
    this.keep(fresh);
    return { commitment, reveal };
  }

  /** True when the next heartbeat shows a secret. */
  get hasPendingReveal(): boolean {
    return this.pending !== null;
  }
}

/**
 * One agent's heartbeat session: it makes each heartbeat, signs it with the
 * agent's key and keeps the canary chain going. A signer that fails moves
 * nothing: the next build makes the same heartbeat.
 * @example
 * ```ts
 * import { AgentIdentity, HeartbeatSession, Vitals } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const vitals = new Vitals(await AgentIdentity.create(undefined, { persist: false }));
 * const session = new HeartbeatSession(agent, vitals.did);
 * session.recordAction('submit_claim:HC-001');
 * const livePass = await vitals.check(await session.build());
 * ```
 */
export class HeartbeatSession {
  private state: string;
  private chain = new CanaryChain();
  private readonly identity: HeartbeatIdentity;

  /**
   * @param to the vitals service DID, or the DIDs of several (a quorum).
   * @param follow the session this one follows, when it is known.
   * @throws Error `to` names the agent itself, or no vitals service.
   */
  constructor(identity: HeartbeatIdentity, to: string | string[], follow?: string) {
    this.identity = identity;
    const start: Json = {
      fn: 'agentStart',
      did: identity.did,
      publicKey: publicMultikey(identity),
      sessionId: `urn:uuid:${crypto.randomUUID()}`,
      to,
      asText: true,
    };
    if (follow !== undefined) start.predecessor = { session: follow };
    this.state = rules(start).agent as string;
  }

  private view(): Json {
    return JSON.parse(this.state) as Json;
  }

  private step(event: Json): Json {
    const out = rules({ fn: 'agentStep', agent: this.state, event });
    return out;
  }

  private keepStep(event: Json): Json {
    const out = this.step(event);
    this.state = out.agent as string;
    return out;
  }

  /** This session's id. */
  get sessionId(): string {
    return this.view().sessionId as string;
  }

  /** The number of the next heartbeat in this session, from 0. */
  get intervalIndex(): number {
    return this.view().intervalIndex as number;
  }

  /** Record one action the agent took. The next heartbeat reports it. */
  recordAction(action: string): void {
    this.keepStep({ type: 'record', actions: [action] });
  }

  /** Record one call the agent made, for the activity summary. The next heartbeat's lastCallAt is now. */
  recordApiCall(endpoint: string, opts: { tokens?: number; resource?: string } = {}): void {
    this.keepStep({
      type: 'record',
      calls: [{ endpoint, tokens: opts.tokens ?? 0, resource: opts.resource ?? null }],
      now: nowText(),
    });
  }

  private async finish(out: Json): Promise<Json> {
    const sign = out.sign as Json | null;
    if (!sign) throw new Error('no heartbeat waits for a signature');
    const input = new Uint8Array(Buffer.from(sign.signingInput as string, 'base64'));
    const signature = await this.identity.signer.signBytes(input);
    const done = rules({
      fn: 'agentStep',
      agent: out.agent,
      event: { type: 'signed', signature: Buffer.from(signature).toString('base64') },
    });
    this.state = done.agent as string;
    return done.request as Json;
  }

  /**
   * The session key this session's job passes name, and the commitment to its
   * restart secret, for its first heartbeat; with `predecessorReveal`, the
   * restart secret of the session it follows. Only before the first heartbeat.
   * @internal
   */
  _setJobKey(sessionKey: string, restartCommitment: string, predecessorReveal?: string): void {
    const event: Json = { type: 'jobKey', sessionKey, restartCommitment };
    if (predecessorReveal !== undefined) event.predecessorReveal = predecessorReveal;
    this.keepStep(event);
  }

  /** The session this one follows, or null. @internal */
  get _follows(): string | null {
    const before = this.view().predecessor as Json | string | null | undefined;
    return before && typeof before === 'object' ? ((before.session as string) ?? null) : null;
  }

  /**
   * The next heartbeat, signed. Send it to the vitals service. With `end`, it
   * is the session's signed last heartbeat.
   */
  async build(opts: { end?: boolean } = {}): Promise<Json> {
    const { commitment, reveal, fresh } = this.chain.peek();
    const event: Json = { type: 'build', now: nowText(), commitment, reveal };
    if (opts.end) event.end = true;
    const out = this.step(event);
    const heartbeat = await this.finish(out);
    this.chain.keep(fresh);
    return heartbeat;
  }

  /** The last heartbeat again, dated at least a second later. */
  async retry(): Promise<Json> {
    return this.finish(this.step({ type: 'resend', now: nowText() }));
  }

  /**
   * What the heartbeat timer does about the service's answer to the
   * heartbeat sent last, decided by the core: confirm it, start a new
   * session, or report a problem and send the same heartbeat again.
   * @internal
   */
  _readAnswer(answer: Json): { outcome: string; resend: boolean; problem: string | null } {
    const out = this.keepStep({ type: 'answer', answer, newSessionId: `urn:uuid:${crypto.randomUUID()}` });
    if (out.outcome === 'newSession') this.chain = new CanaryChain();
    return { outcome: out.outcome as string, resend: out.resend === true, problem: (out.problem as string | null) ?? null };
  }

  /** Start a new session that follows this one (or `follow`). */
  startNewSession(follow?: string): string {
    const event: Json = { type: 'newSession', sessionId: `urn:uuid:${crypto.randomUUID()}` };
    if (follow !== undefined) event.follow = follow;
    this.keepStep(event);
    this.chain = new CanaryChain();
    return this.sessionId;
  }

  /** A vitals service accepted a heartbeat of `sessionId`. */
  confirm(sessionId: string): void {
    this.keepStep({ type: 'confirm', sessionId });
  }

  /** Refuse other vitals services than this session's. */
  checkTo(to: string | string[]): void {
    this.step({ type: 'to', to });
  }
}

/** More about a vitals service. */
export interface VitalsOptions {
  /** The heartbeat interval in seconds (60 by default). */
  every?: number;
  /** Other settings, by their JSON names: maxMissed, livePassValidity, sessionLineage, agents... */
  settings?: Json;
}

/**
 * A vitals service: it checks heartbeats and signs live passes with its own
 * identity. It never gives a live pass to a heartbeat from its own DID or its
 * own key, so an agent cannot vouch for itself.
 * @example
 * ```ts
 * import { AgentIdentity, Vitals } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const vitals = new Vitals(await AgentIdentity.create(undefined, { persist: false }));
 * const livePass = await vitals.check(await agent.heartbeat({ to: vitals.did }));
 * agent.stopHeartbeats();
 * ```
 */
export class Vitals {
  private state: string;
  private readonly identity: HeartbeatIdentity;

  /** @throws Error a setting cannot be used. */
  constructor(identity: HeartbeatIdentity, opts: VitalsOptions = {}) {
    const settings: Json = { ...(opts.settings ?? {}) };
    for (const own of ['did', 'ownKey', 'refuseOwn', 'verificationMethod']) {
      if (own in settings) throw new Error(`a vitals service takes ${own} from its identity: leave it out`);
    }
    if (opts.every !== undefined) {
      if (!(typeof opts.every === 'number' && Number.isFinite(opts.every) && opts.every > 0)) {
        throw new Error('every must be a number of seconds above 0');
      }
      settings.interval = opts.every;
    }
    if (!('requireAudience' in settings)) settings.requireAudience = true;
    settings.did = identity.did;
    settings.ownKey = publicMultikey(identity);
    settings.refuseOwn = true;
    this.identity = identity;
    this.state = rules({ fn: 'vitalsStart', settings, now: nowText(), asText: true }).vitals as string;
  }

  /** The service's DID: what agents name in `agent.heartbeat({ to })`. */
  get did(): string {
    return this.identity.did;
  }

  private step(event: Json): Json {
    const out = rules({ fn: 'vitalsStep', vitals: this.state, now: nowText(), event });
    this.state = out.vitals as string;
    return out.answer as Json;
  }

  /**
   * The service's answer to one heartbeat: `{ok: true, livePass}` with the
   * signed live pass, or `{ok: false, reasons, words}`.
   */
  async answer(heartbeat: string | Json): Promise<Json> {
    const answer = this.step({ type: 'heartbeat', request: asText(heartbeat) });
    const sign = answer.sign as Json | undefined;
    delete answer.sign;
    if (answer.ok !== true || !sign) return answer;
    const input = new Uint8Array(Buffer.from(sign.signingInput as string, 'base64'));
    const signature = await this.identity.signer.signBytes(input);
    const signed = rules({
      fn: 'vitalsStep',
      vitals: this.state,
      now: nowText(),
      event: {
        type: 'signed',
        livePass: answer.livePass,
        proof: sign.proof,
        signature: Buffer.from(signature).toString('base64'),
      },
    });
    return { ...answer, livePass: (signed.answer as Json).livePass };
  }

  /**
   * Check one heartbeat and give back the signed live pass.
   *
   * @throws HeartbeatRefused the service refused it; the message says why.
   */
  async check(heartbeat: string | Json): Promise<Json> {
    const answer = await this.answer(heartbeat);
    if (answer.ok === true && answer.livePass && typeof answer.livePass === 'object') {
      return answer.livePass as Json;
    }
    throw new HeartbeatRefused(answer);
  }

  /** Take a newer authority state about an agent. Says whether it was kept, and why. */
  pushAuthorityState(state: Json): { kept: boolean; reason: string } {
    return this.step({ type: 'authorityState', state }) as { kept: boolean; reason: string };
  }

  /** The operator's reset of one session. True when it was latched. */
  resetSession(agentDid: string, sessionId: string): boolean {
    return this.step({ type: 'reset', did: agentDid, sessionId }).wasLatched === true;
  }

  /** The operator's reset after an agent rotated its key. True when it was frozen. */
  rotateAgentKey(agentDid: string, newKey: string): boolean {
    const answer = this.step({ type: 'reset', did: agentDid, newKey });
    if (typeof answer.error === 'string') throw new Error(answer.error);
    return answer.wasFrozen === true;
  }

  /** The operator's reset of the authority records kept for an agent. */
  resetAuthority(agentDid: string, issuer?: string): number {
    return this.step({ type: 'reset', did: agentDid, authorityIssuer: issuer ?? '*' }).dropped as number;
  }

  /** What the service keeps of one session, or null. */
  sessionState(agentDid: string, sessionId: string): Json | null {
    return (this.step({ type: 'session', did: agentDid, sessionId }).session as Json | null) ?? null;
  }

  /** The sessions the service keeps. */
  knownSessions(): string[] {
    return this.step({ type: 'sessions' }).sessions as string[];
  }

  /** An agent's lineage records: its chain head, frozen keys and proofs. */
  lineage(agentDid: string): Json {
    return this.step({ type: 'lineage', did: agentDid });
  }
}

/**
 * Where the heartbeat timer sends: a vitals service in this program, or your
 * own sender. `askJobPass`, when given, sends a job pass request and the
 * card it is for to the vitals service (`POST /job-pass`) and gives back its
 * answer; `vitalsAt`
 * makes a sender with both.
 */
export type HeartbeatTarget =
  | Vitals
  | {
      did: string;
      send: (heartbeat: Json) => Promise<Json>;
      askJobPass?: (request: Json, card: Json) => Promise<Json>;
    };

interface Beats {
  session: HeartbeatSession;
  livePass: Json | null;
  timer: { stop: () => void } | null;
  resend: boolean;
  /**
   * The current session's job key: its session id, the session key's seed
   * and its restart secret. Made here, in memory, and never saved. A new
   * session gets new ones.
   */
  job: { sessionId: string; seed: Uint8Array; restart: string } | null;
  card: Json | null;
  target: HeartbeatTarget | null;
  jobPass: Json | null;
}

/** The longest wait a JavaScript timer keeps (about 24 days). */
const MAX_TIMER_MS = 2 ** 31 - 1;

const beatsByDid = new Map<string, Beats>();
const endedSessions = new Map<string, string>();
/** The restart secret of each ended session that had a job key. */
const endedSecrets = new Map<string, { sessionId: string; secret: string }>();
/** The signed last heartbeat on its way, so a new session opens after it. */
const lastBeats = new Map<string, Promise<unknown>>();

/**
 * Give the session its job key before its first heartbeat, when the card is
 * counted at a vitals service. A session that follows one this program ended
 * shows that one's restart secret.
 */
function keyTheSession(identity: { did: string }, beats: Beats): void {
  const session = beats.session;
  if (!beats.card || !jobPassContext(beats.card) || session.intervalIndex !== 0) return;
  if (beats.job?.sessionId === session.sessionId) return;
  const seed = new Uint8Array(crypto.randomBytes(32));
  const restart = core().canarySecret();
  const follows = session._follows;
  const ended = endedSecrets.get(identity.did);
  const before =
    follows !== null && beats.job && follows === beats.job.sessionId
      ? beats.job.restart
      : follows !== null && ended?.sessionId === follows
        ? ended.secret
        : undefined;
  session._setJobKey(sessionKeyOf(seed), core().canaryCommitment(restart), before);
  beats.job = { sessionId: session.sessionId, seed, restart };
}

function beatsFor(identity: HeartbeatIdentity, to: string | string[]): Beats {
  let beats = beatsByDid.get(identity.did);
  if (beats) {
    beats.session.checkTo(to);
    return beats;
  }
  const session = new HeartbeatSession(identity, to, endedSessions.get(identity.did));
  beats = {
    session,
    livePass: null,
    timer: null,
    resend: false,
    job: null,
    card: null,
    target: null,
    jobPass: null,
  };
  beatsByDid.set(identity.did, beats);
  return beats;
}

async function beat(beats: Beats, target: HeartbeatTarget, did: string): Promise<string | null> {
  let heartbeat: Json;
  try {
    if (!beats.resend) keyTheSession({ did }, beats);
    heartbeat = beats.resend ? await beats.session.retry() : await beats.session.build();
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  let answer: Json;
  try {
    answer = target instanceof Vitals ? await target.answer(heartbeat) : await target.send(heartbeat);
  } catch (e) {
    beats.resend = true;
    return `the heartbeat was not delivered: ${e instanceof Error ? e.message : String(e)}`;
  }
  // Until the answer is read as accepted, the next beat sends this one again.
  beats.resend = true;
  let read: { outcome: string; resend: boolean; problem: string | null };
  try {
    read = beats.session._readAnswer(answer);
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  beats.resend = read.resend;
  if (read.outcome !== 'pass') return read.problem;
  const pass = answer.livePass;
  if (pass && typeof pass === 'object' && !Array.isArray(pass)) {
    beats.livePass = pass as Json;
    return null;
  }
  return 'the answer carries no live pass';
}

/** See `AgentIdentity.heartbeat`. */
export async function heartbeat(
  identity: HeartbeatIdentity,
  opts: { to: string | string[]; retry?: boolean },
): Promise<Json> {
  const beats = beatsFor(identity, opts.to);
  if (beats.timer) {
    throw new Error(
      "This agent's heartbeats run on a timer. Read agent.livePass, or call agent.stopHeartbeats() first.",
    );
  }
  return opts.retry ? beats.session.retry() : beats.session.build();
}

/** See `AgentIdentity.startHeartbeats`. */
export async function startHeartbeats(
  identity: HeartbeatIdentity,
  target: HeartbeatTarget,
  opts: { every?: number; onProblem?: (problem: string) => void; card?: Json } = {},
): Promise<void> {
  const every = opts.every ?? 60;
  if (!(typeof every === 'number' && Number.isFinite(every) && every > 0)) {
    throw new Error('every must be a number of seconds above 0');
  }
  if (every * 1000 > MAX_TIMER_MS) {
    throw new Error(`every must be at most ${Math.floor(MAX_TIMER_MS / 1000)} seconds`);
  }
  await lastBeats.get(identity.did);
  lastBeats.delete(identity.did);
  const beats = beatsFor(identity, target.did);
  if (beats.timer) throw new Error("This agent's heartbeats already run on a timer");
  beats.card = opts.card ?? null;
  beats.target = target;
  beats.jobPass = null;
  let stopped = false;
  let handle: ReturnType<typeof setTimeout> | null = null;
  beats.timer = {
    stop: () => {
      stopped = true;
      if (handle) clearTimeout(handle);
    },
  };
  const tell = (problem: string | null): void => {
    if (problem === null) return;
    if (opts.onProblem) {
      try {
        opts.onProblem(problem);
      } catch {
        // A failing handler must not stop the heartbeats.
      }
    }
  };
  tell(await beat(beats, target, identity.did));
  const schedule = (): void => {
    if (stopped) return;
    handle = setTimeout(() => {
      void beat(beats, target, identity.did)
        .catch((e: unknown) => (e instanceof Error ? e.message : String(e)))
        .then((p) => {
          tell(p);
          schedule();
        });
    }, every * 1000);
    (handle as { unref?: () => void }).unref?.();
  };
  schedule();
}

/** See `AgentIdentity.stopHeartbeats`. */
export function stopHeartbeats(identity: HeartbeatIdentity): void {
  const beats = beatsByDid.get(identity.did);
  if (!beats) return;
  beatsByDid.delete(identity.did);
  beats.timer?.stop();
  endedSessions.set(identity.did, beats.session.sessionId);
  const job = beats.job;
  if (job && job.sessionId === beats.session.sessionId) {
    endedSecrets.set(identity.did, { sessionId: job.sessionId, secret: job.restart });
    // The session's signed last heartbeat, best effort: without it the
    // session lapses as before.
    const target = beats.target;
    if (target && beats.session.intervalIndex > 0 && !beats.resend) {
      const sent = beats.session
        .build({ end: true })
        .then((last) => (target instanceof Vitals ? target.answer(last) : target.send(last)))
        .catch(() => undefined);
      lastBeats.set(identity.did, sent);
    }
  }
}

/** See `AgentIdentity.livePass`. */
export function livePassOf(identity: HeartbeatIdentity): Json | null {
  const latest = beatsByDid.get(identity.did)?.livePass;
  if (!latest) return null;
  const until = Date.parse(String(latest.validUntil));
  return Number.isFinite(until) && until > Date.now() ? latest : null;
}

/** A job pass with less than this many seconds left is renewed before use. */
const JOB_PASS_RENEW_SECONDS = 10;

function secondsLeft(pass: Json | null): number {
  if (!pass) return 0;
  const until = Date.parse(String(pass.validUntil));
  return Number.isFinite(until) ? (until - Date.now()) / 1000 : 0;
}

/** See `Agent.jobPass`. */
export async function jobPassOf(identity: HeartbeatIdentity): Promise<Json | null> {
  const beats = beatsByDid.get(identity.did);
  if (!beats || !beats.timer || !beats.card || !beats.target) return null;
  if (secondsLeft(beats.jobPass) > JOB_PASS_RENEW_SECONDS) return beats.jobPass;
  const context = jobPassContext(beats.card);
  const target = beats.target;
  if (!context || target instanceof Vitals || !target.askJobPass || target.did !== context.vitals) {
    return null;
  }
  const job = beats.job;
  // The key the session's first heartbeat named, for this very session.
  if (!job || job.sessionId !== beats.session.sessionId) return null;
  const key = sessionKeyOf(job.seed);
  const made = jobRule<{ request: Json; toSign: string }>('job.passRequestToSign', {
    agent: identity.did,
    sessionId: job.sessionId,
    sessionKey: key,
    card: context.cardDigest,
    created: jobTime(),
  });
  const signature = await identity.signer.signBytes(new Uint8Array(Buffer.from(made.toSign, 'hex')));
  const { request } = jobRule<{ request: Json }>('job.passRequestAttach', {
    request: made.request,
    signature: Buffer.from(signature).toString('hex'),
  });
  let answer: Json;
  try {
    answer = await target.askJobPass(request, beats.card);
  } catch {
    return null;
  }
  const got = answer.jobPass as Json | undefined;
  const subject = got?.credentialSubject as Json | undefined;
  const issuer = got?.issuer;
  // Only a pass for this agent, its session key and this card is kept.
  if (
    !got ||
    !subject ||
    subject.id !== identity.did ||
    subject.sessionKey !== key ||
    subject.job !== context.cardDigest ||
    !Array.isArray(issuer) ||
    issuer.length !== 1 ||
    issuer[0] !== context.vitals
  ) {
    return null;
  }
  beats.jobPass = got;
  return got;
}

/** See `Agent.sessionProof`. */
export function sessionProofOf(identity: HeartbeatIdentity, credential: Json): Json | null {
  const job = beatsByDid.get(identity.did)?.job;
  return job ? sessionProofFor(credential, job.seed) : null;
}

/**
 * A heartbeat target for the vitals service at `url` (`http://` or
 * `https://`), whose DID is `did`: you pin it, from the card
 * (`countedAt.vitals`) or from what `vouch vitals` prints when it starts.
 * It sends heartbeats to `POST /heartbeat` and job pass requests to
 * `POST /job-pass`.
 *
 * @example
 * ```ts
 * import { AgentIdentity, vitalsAt } from '@vouch-protocol-official/sdk';
 *
 * // The vitals service's did:key: the card's countedAt.vitals.
 * const vitals = await AgentIdentity.create(undefined, { persist: false });
 * const target = vitalsAt('http://127.0.0.1:8090', vitals.did);
 * console.log(target.did === vitals.did); // true
 * // Then: await agent.startHeartbeats(target, { card });
 * ```
 */
export function vitalsAt(
  url: string,
  did: string,
  opts: { timeoutMs?: number } = {},
): {
  did: string;
  send: (heartbeat: Json) => Promise<Json>;
  askJobPass: (request: Json, card: Json) => Promise<Json>;
} {
  if (!/^https?:\/\//.test(url)) throw new Error("the vitals service's address must start with http:// or https://");
  if (!did.startsWith('did:key:')) throw new Error('the vitals service must be a did:key');
  const base = url.replace(/\/+$/, '').replace(/\/heartbeat$/, '');
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const post = async (path: string, body: Json, okOnly: boolean): Promise<Json> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(base + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        redirect: 'manual',
        signal: controller.signal,
      });
      if (okOnly && !response.ok) throw new Error(`the vitals service answered ${response.status}`);
      const reply: unknown = await response.json();
      if (reply === null || typeof reply !== 'object' || Array.isArray(reply)) {
        throw new Error("the vitals service's answer is not an object");
      }
      return reply as Json;
    } finally {
      clearTimeout(timer);
    }
  };
  return {
    did,
    send: (heartbeat) => post('/heartbeat', heartbeat, true),
    askJobPass: (request, card) => post('/job-pass', { request, jobCard: card }, false),
  };
}
