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

  /** Record one call the agent made, for the activity summary. */
  recordApiCall(endpoint: string, opts: { tokens?: number; resource?: string; drift?: number } = {}): void {
    this.keepStep({
      type: 'record',
      calls: [{ endpoint, tokens: opts.tokens ?? 0, resource: opts.resource ?? null, drift: opts.drift ?? null }],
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

  /** The next heartbeat, signed. Send it to the vitals service. */
  async build(): Promise<Json> {
    const { commitment, reveal, fresh } = this.chain.peek();
    const out = this.step({ type: 'build', now: nowText(), commitment, reveal });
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

/** Where the heartbeat timer sends: a vitals service in this program, or your own sender. */
export type HeartbeatTarget = Vitals | { did: string; send: (heartbeat: Json) => Promise<Json> };

interface Beats {
  session: HeartbeatSession;
  livePass: Json | null;
  timer: { stop: () => void } | null;
  resend: boolean;
}

/** The longest wait a JavaScript timer keeps (about 24 days). */
const MAX_TIMER_MS = 2 ** 31 - 1;

const beatsByDid = new Map<string, Beats>();
const endedSessions = new Map<string, string>();

function beatsFor(identity: HeartbeatIdentity, to: string | string[]): Beats {
  let beats = beatsByDid.get(identity.did);
  if (beats) {
    beats.session.checkTo(to);
    return beats;
  }
  const session = new HeartbeatSession(identity, to, endedSessions.get(identity.did));
  beats = { session, livePass: null, timer: null, resend: false };
  beatsByDid.set(identity.did, beats);
  return beats;
}

async function beat(beats: Beats, target: HeartbeatTarget): Promise<string | null> {
  let heartbeat: Json;
  try {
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
  opts: { every?: number; onProblem?: (problem: string) => void } = {},
): Promise<void> {
  const every = opts.every ?? 60;
  if (!(typeof every === 'number' && Number.isFinite(every) && every > 0)) {
    throw new Error('every must be a number of seconds above 0');
  }
  if (every * 1000 > MAX_TIMER_MS) {
    throw new Error(`every must be at most ${Math.floor(MAX_TIMER_MS / 1000)} seconds`);
  }
  const beats = beatsFor(identity, target.did);
  if (beats.timer) throw new Error("This agent's heartbeats already run on a timer");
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
  tell(await beat(beats, target));
  const schedule = (): void => {
    if (stopped) return;
    handle = setTimeout(() => {
      void beat(beats, target)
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
}

/** See `AgentIdentity.livePass`. */
export function livePassOf(identity: HeartbeatIdentity): Json | null {
  const latest = beatsByDid.get(identity.did)?.livePass;
  if (!latest) return null;
  const until = Date.parse(String(latest.validUntil));
  return Number.isFinite(until) && until > Date.now() ? latest : null;
}
