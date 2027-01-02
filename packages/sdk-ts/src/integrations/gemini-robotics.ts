/**
 * Vouch Protocol for Gemini Robotics-ER 2: check every tool call before the
 * robot moves.
 *
 * Gemini Robotics-ER 2 plans a task and asks for robot tools through Gemini
 * API function calling. `guardRobotTools` sits between that function call and
 * the robot's hardware. Before a tool runs, the call is checked against the
 * robot's signed grant, in the Vouch Protocol core:
 *
 * 1. no trusted emergency stop is out for this robot, and its heartbeat is
 *    fresh (when you give one);
 * 2. the tool is one the grant names, the grant is signed by someone the
 *    robot trusts, has not ended and has not been revoked;
 * 3. the point the call moves to (in meters, never image pixels) is inside
 *    the signed work area, and the force, speed, zone and time of day fit the
 *    physical limits the work area carries;
 * 4. the grant's call rate is not used up;
 * 5. a tool marked `needsApproval` waits for a person's signed approval of
 *    this exact call, and is refused when none comes in time.
 *
 * A refused call never reaches the hardware. The refusal goes back to the
 * model as the function response, in plain words (the same words as every
 * Vouch Protocol SDK), so ER 2 can plan another step. Every decision goes into
 * an audit trail file.
 *
 * Vouch Protocol is the permission and record layer. It is not collision
 * avoidance and it is not a safety-rated controller: keep the robot's own
 * emergency stop, speed and force limits and safety controller in place.
 *
 * ```ts
 * import { guardRobotTools } from '@vouch-protocol-official/sdk';
 *
 * const robotTools = guardRobotTools(
 *   [{ declaration: moveArmDeclaration, run: moveArm, robotTool: { force: 0 } }],
 *   { robot: robotSigner, grant, trust: { [operatorDid]: { ed25519: operatorKey, mldsa: operatorMldsaKey } }, trail: 'robot-audit.jsonl' },
 * );
 * // Plain calls: config.tools = [{ functionDeclarations: robotTools.declarations }]
 * // Live API: session.sendToolResponse({ functionResponses: await robotTools.respond(message.toolCall) })
 * // and robotTools.supersede() whenever the app sends new text or speech, or reconnects.
 * ```
 *
 * The module never imports `@google/genai`: function calls and responses are
 * plain objects of the SDK's shape, so the SDK stays an optional peer
 * dependency.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import * as crypto from 'crypto';

import { AuditTrail } from '../accountability';
import { coreMessage, ruleCall, stripKind } from '../core';
import { canonicalizeToString } from '../jcs';
import { EMERGENCY_STOP, verifyKillswitchCredential } from '../robotics/blackbox';
import { checkPhysicalAction } from '../robotics/capability';
import { buildHandoff, buildRelease, verifyHandoff } from '../robotics/custody';
import { geoscopePermits, verifyGeoscopedGrant } from '../robotics/dtn';
import { isLive, verifyRobotHeartbeat } from '../robotics/liveness';
import { verifyActionAuthorization } from '../robotics/physical_quorum';
import { signingMembers, type MldsaKeys } from '../robotics/post-quantum-rule';
import { checkRobotCredentialStatus } from '../robotics/revocation';
import { MemoryReplayStore, type ReplayStore } from '../replay';
import type { Signer } from '../signer';
import type { VouchCredential } from '../types';
import { verify, verifyOnClock, type PublicKeyInput } from '../verifier';

type Obj = Record<string, unknown>;

/** The `type` of the small JSON object that carries a robot's two signed grants. */
export const ROBOT_GRANT_TYPE = 'RobotToolGrant';
/** The `type` of a signed message from one robot to another. */
export const ROBOT_PEER_MESSAGE_TYPE = 'RobotPeerMessage';
/** How long a signed order for a hand-off tool holds, in seconds. */
export const ORDER_SECONDS = 300;
/**
 * The member of a hand-off order that holds the narrower limits its motor
 * commands must fit, when another tool needs a person's approval.
 */
const HAND_OFF_LIMITS = 'handOffLimits';
/** Each limit a hand-off order can narrow: the tool's amount and the limit's name. */
const HAND_OFF_DIMENSIONS: Array<['force' | 'speed', 'maxForceN' | 'maxSpeedMps']> = [
  ['force', 'maxForceN'],
  ['speed', 'maxSpeedMps'],
];
/** How old a robot-to-robot message may be when it arrives, in seconds. */
export const PEER_MESSAGE_SECONDS = 120;
/** How far ahead of the reader's clock a robot-to-robot message may be signed, in seconds. */
const PEER_CLOCK_AHEAD_SECONDS = 5;

const NOT_MOVED = 'The robot did not move, so plan another step.';
const POSITION_NAMES: [string, string, string] = ['x', 'y', 'z'];
const MAX_EXACT = Number.MAX_SAFE_INTEGER;
const NUMBER_TEXT = /^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/;
const INT_TEXT = /^[+-]?\d+$/;

/** A force or speed: an argument name, a fixed number, or argument names whose values are a vector's parts. */
export type RobotAmount = string | number | string[];

/** How one tool's arguments map to the physical checks. */
export interface RobotTool {
  /** The three arguments that hold the point, in meters. Default: x, y, z when the tool has all three. */
  position?: [string, string, string];
  /** The argument with the force in newtons, a fixed number, or the names of a force vector's parts. Default: `force_n`. */
  force?: RobotAmount;
  /** The same for speed in m/s; a drive tool gives `['vx', 'vy']` and the vector's size is checked. Default: `speed_mps`. */
  speed?: RobotAmount;
  /** The argument with the zone name. Default: `zone` when the tool has it. */
  zone?: string;
  /** Wait for a person's signed approval of each call. */
  needsApproval?: boolean;
  /** The arguments are ER 2 image points ([y, x], 0 to 1000): `resolve` turns them into meters before any check. */
  imagePoints?: boolean;
  /**
   * The argument with a plain-language instruction for the robot's own
   * controller. The call is signed with the robot's physical limits (see
   * {@link currentRobotOrder}), so the controller checks each motor command
   * itself with {@link checkMotorCommand}. When another tool needs a person's
   * approval and this one does not, the order is narrowed to what the tools
   * that run without a person may do, and setup refuses a tool set where
   * that cannot keep a step from doing what the other tool needs approval for.
   */
  instruction?: string;
}

/** A Gemini function declaration, as `@google/genai` writes it. */
export interface FunctionDeclarationLike {
  name: string;
  description?: string;
  parameters?: {
    type?: string;
    properties?: Record<string, { type?: string; default?: unknown; [k: string]: unknown }>;
    required?: string[];
    [k: string]: unknown;
  };
  [k: string]: unknown;
}

/** One robot tool: what ER 2 sees, and the function that moves the robot. */
export interface RobotToolDefinition {
  declaration: FunctionDeclarationLike;
  run: (args: Obj) => unknown | Promise<unknown>;
  robotTool?: RobotTool;
}

/**
 * One call waiting for a person's approval. The approver signs an approval for
 * `actionId` and `robotDid`. `actionId` is a digest of the robot, the tool,
 * the arguments, the place in the room, the grant, the call id, a fresh
 * one-time value and `expires`: an approval holds for this one call and no
 * other, and only until `expires`. `world` is the place in meters (and any
 * force or speed) that the image points were turned into, for a tool that
 * takes image points; show it to the person.
 */
export interface RobotApprovalRequest {
  tool: string;
  arguments: Obj;
  actionId: string;
  robotDid: string;
  callId: string;
  expires: string;
  world?: Obj;
}

/** What a resolver returns for a tool whose arguments are image points. */
export interface RobotWorldValues {
  /** The place in meters, in the work area's frame. */
  point: number[];
  forceN?: number;
  speedMps?: number;
}

export interface GuardRobotToolsOptions {
  /** The robot's Signer: its DID is the grant's holder, and it signs each allowed call. */
  robot: Signer;
  /**
   * `false` is the opt-out, logged when it is used: the robot signs with its
   * Ed25519 key alone, and a signer pinned by its Ed25519 key alone is
   * accepted. A pin that names an ML-DSA key still needs that proof.
   * Left out, everything carries both signatures.
   */
  postQuantum?: boolean;
  /** The robot's grant: `{type: 'RobotToolGrant', toolGrant, areaGrant}`. */
  grant: Obj;
  /**
   * `{did: pin}` of the operators whose grants the robot accepts. Grants
   * carry two signatures, Ed25519 and ML-DSA, and both must hold, so each pin
   * names both keys, as a policy's `trust.keys` does:
   * `{ ed25519: Multikey, mldsa: Multikey }`.
   * `approvers`, `peers` and `stopAuthorities` take pins the same way. The
   * robot's own ML-DSA key comes from its Signer.
   */
  trust: Record<string, unknown>;
  /** The audit trail: a file path or an AuditTrail. Every decision is written to it. */
  trail: string | AuditTrail;
  /** The robot's position [x, y, z] in meters, for tools that name no point. */
  where?: () => number[];
  /** Whether a person is near. Left out or undefined, the slower near-people limit applies. */
  nearHumans?: () => boolean | undefined;
  /** The zone the robot is in, for limits that list zones. */
  zone?: () => string | undefined;
  /** Turns a tool's image points into meters. Only its answer is checked, never the pixels. */
  resolve?: (tool: string, args: Obj) => RobotWorldValues | undefined | Promise<RobotWorldValues | undefined>;
  /** Asks a person; returns their signed approval(s), or nothing. */
  approve?: (request: RobotApprovalRequest) => unknown | Promise<unknown>;
  /** `{did: pin}` of the people who may approve, each pin with both keys as in `trust`. */
  approvers?: Record<string, unknown>;
  /** How many approvers must agree (default 1). */
  threshold?: number;
  /**
   * How long to wait for an approval, in seconds (default 60, at most 300:
   * how long the robot's signed call holds).
   */
  approvalTimeoutSeconds?: number;
  /** Returns the emergency stops seen so far. Give it with `stopAuthorities`. */
  stops?: () => Obj[] | Promise<Obj[]>;
  /** `{did: pin}` of those allowed to stop this robot. A stop signed by the Ed25519 key counts, with or without its ML-DSA signature. */
  stopAuthorities?: Record<string, unknown>;
  /** Fleet or zone names a stop may name instead of the robot's DID. */
  fleet?: string[];
  /** Fetches a status list by its URL, for grants that can be revoked. */
  statusLists?: (url: string) => Obj | Promise<Obj>;
  /** Returns the robot's latest signed heartbeat. Given, a missing or stale one refuses every call. */
  heartbeat?: () => Obj | undefined | Promise<Obj | undefined>;
  /** `{did: pin}` of robots that may send this one messages, each pin with both keys as in `trust`. */
  peers?: Record<string, unknown>;
  /**
   * Where messages already read are kept, until four minutes after they were
   * signed (default: in memory). Give a store that keeps them on disk or in
   * Redis to remember them across a restart. A store that cannot answer drops
   * the message.
   */
  peerReplayStore?: ReplayStore;
  /** Seconds in which the same call, sent again, is answered from the first run instead of moving twice (default 0: off). */
  repeatWindowSeconds?: number;
  /** The clock (default: now). */
  clock?: () => Date;
}

/** The answer for one call: `{output}` when the tool ran, `{error}` when it did not. */
export type FunctionResponseBody = { output: unknown } | { error: string };

/** What was decided for one call. */
export interface RobotDecision {
  tool: string;
  decision: 'allowed' | 'approved' | 'already_done' | 'refused';
  reasons: string[];
  words: string;
  approvers: string[];
  callId: string;
}

const WHY: Record<string, string> = {
  unknown_tool: "it is not one of this robot's tools",
  stopped: 'an emergency stop is in force for this robot',
  stale_heartbeat: "the robot's heartbeat is missing or too old",
  tool_not_granted: "the robot's signed grant does not cover this tool",
  grant_not_verified:
    "the robot's signed grant does not hold now (it may have ended, or it is not signed by someone the robot trusts)",
  revoked: "the robot's signed grant has been revoked",
  status_unknown: "the robot's grant could not be checked for revocation",
  area_not_verified:
    "the robot's signed work area does not hold now (it may have ended, or it is not signed by someone the robot trusts)",
  no_resolver: 'its arguments are image points and there is no way to turn them into a place in the room',
  bad_resolution: 'its image points could not be turned into a place in the room',
  outside_area: "the point is outside the robot's allowed work area",
  rate_limited: "the robot's grant allows no more calls right now",
  rate_not_counted:
    "the robot's grant sets a call rate and the installed Vouch Protocol core cannot count call rates yet, so every call under this grant is refused until a newer core is installed",
  no_approval: 'no person approved it in time',
  approval_not_valid: 'the approval does not hold for this exact call',
  superseded: 'a newer instruction replaced it',
  not_recorded: 'its record could not be written',
};

/**
 * The plain sentence for a refusal code, the same in every Vouch Protocol SDK.
 *
 * @example
 * ```ts
 * import { robotRefusalWords } from '@vouch-protocol-official/sdk';
 *
 * console.log(robotRefusalWords('grip', 'no_approval'));
 * // Vouch Protocol refused grip: no person approved it in time. The robot did not move, so plan another step.
 * ```
 */
export function robotRefusalWords(tool: string, code: string, detail = ''): string {
  let why: string;
  if (code === 'bad_arguments') why = detail;
  else if (code === 'over_limits') why = `it is past the robot's physical limits (${detail})`;
  else why = WHY[code];
  return `Vouch Protocol refused ${tool}: ${why}. ${NOT_MOVED}`;
}

class ArgumentProblem extends Error {}

class Refused extends Error {
  constructor(readonly decision: RobotDecision) {
    super(decision.words);
  }
}

function finite(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v);
}

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** SHA-256 (hex) of the JCS form of `value`, the same in every SDK. */
function sha256Jcs(value: unknown): string {
  return crypto.createHash('sha256').update(canonicalizeToString(value), 'utf8').digest('hex');
}

/** `value` as plain JSON with every number finite, or an ArgumentProblem. */
function plainJson(name: string, value: unknown): unknown {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new ArgumentProblem(`argument ${name} is not a finite number`);
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => plainJson(name, v));
  if (isObj(value)) {
    const out: Obj = {};
    for (const [k, v] of Object.entries(value)) out[k] = plainJson(name, v);
    return out;
  }
  throw new ArgumentProblem(`argument ${name} is not plain JSON`);
}

/** The value the tool gets for one argument, or an ArgumentProblem in plain words. */
function coerce(name: string, kind: string | undefined, value: unknown): unknown {
  if (kind === 'number') {
    if (typeof value === 'string' && NUMBER_TEXT.test(value.trim())) value = Number(value.trim());
    if (!finite(value)) throw new ArgumentProblem(`argument ${name} is not a finite number`);
    return value;
  }
  if (kind === 'integer') {
    if (typeof value === 'string' && INT_TEXT.test(value.trim())) value = Number(value.trim());
    if (typeof value !== 'number' || !Number.isInteger(value)) {
      throw new ArgumentProblem(`argument ${name} is not a whole number`);
    }
    if (Math.abs(value) > MAX_EXACT) throw new ArgumentProblem(`argument ${name} is too large`);
    return value;
  }
  if (kind === 'boolean') {
    if (typeof value === 'string' && ['true', 'false'].includes(value.trim().toLowerCase())) {
      value = value.trim().toLowerCase() === 'true';
    }
    if (typeof value !== 'boolean') throw new ArgumentProblem(`argument ${name} is not true or false`);
    return value;
  }
  if (kind === 'string') {
    if (typeof value !== 'string') throw new ArgumentProblem(`argument ${name} is not text`);
    return value;
  }
  return plainJson(name, value);
}

/**
 * The installed @vouch-protocol-official/core-wasm is older than the call rate
 * rule (`rate.take`). Until a core with it is released, a grant with a rate
 * refuses every call, with words that say why.
 */
class RateNotCounted extends Error {
  constructor() {
    super(
      'the installed Vouch Protocol core (@vouch-protocol-official/core-wasm) cannot count call rates yet. Install a newer core, or leave the rate out of the grant',
    );
  }
}

/** The core's answer says it has no `rate.take` rule at all. */
function coreCannotCountRates(text: string): boolean {
  return (
    (text.startsWith('"fn" must be one of') && !text.includes('rate.take')) ||
    text.startsWith('the installed core has no limitsRules')
  );
}

/**
 * Whether one more call may run now under `rate`, counted in the core
 * (`rate.take`), and the call times to keep. Throws for a rate that cannot be read.
 */
function takeRate(rate: unknown, usedMs: number[], atMs: number): [boolean, number[]] {
  let answer: { allowed?: unknown; usedMs?: unknown };
  try {
    answer = ruleCall('limitsRules', { fn: 'rate.take', rate, usedMs, atMs });
  } catch (e) {
    const text = stripKind(coreMessage(e));
    if (coreCannotCountRates(text)) throw new RateNotCounted();
    throw new Error(`rate must look like {limit: 30, window: "PT1M"}: ${text}`);
  }
  return [answer.allowed === true, Array.isArray(answer.usedMs) ? (answer.usedMs as number[]) : []];
}

/** What a developer's reading function returns, or undefined when there is none or it fails. */
function ask<T>(read: (() => T) | undefined): T | undefined {
  if (!read) return undefined;
  try {
    return read();
  } catch {
    return undefined;
  }
}

function isoSeconds(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function hhmm(d: Date): string {
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

// ---------------------------------------------------------------------------
// Orders for a robot's own controller
// ---------------------------------------------------------------------------

const ORDERS = new AsyncLocalStorage<Obj | undefined>();

/**
 * The signed order for the hand-off tool call running now, else undefined.
 * Inside a tool marked `robotTool: { instruction: ... }`, hand this to the
 * robot's own controller with the instruction; the controller checks each
 * motor command against it with {@link checkMotorCommand}.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AgentIdentity, checkMotorCommand, currentRobotOrder, guardRobotTools, issueRobotGrant } from '@vouch-protocol-official/sdk';
 *
 * const operator = await AgentIdentity.create(undefined, { persist: false });
 * const robot = await AgentIdentity.create(undefined, { persist: false });
 * const grant = await issueRobotGrant(operator.signer, {
 *   robot: robot.did,
 *   tools: ['run_instruction'],
 *   area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
 *   limits: { maxForceN: 20, maxSpeedMps: 0.5 },
 *   validSeconds: 3600,
 * });
 * // Grants and orders carry two signatures, so each pin names both keys.
 * const pin = async (s: typeof robot.signer) => ({ ed25519: await s.getPublicKeyMultikey(), mldsa: s.publicKeyMLDSAMultikey() });
 * const trust = { [operator.did]: await pin(operator.signer) };
 * let order: Record<string, unknown> | undefined;
 * const robotTools = guardRobotTools(
 *   [
 *     {
 *       declaration: { name: 'run_instruction', parameters: { type: 'OBJECT', properties: { instruction: { type: 'STRING' } } } },
 *       run: () => {
 *         order = currentRobotOrder(); // hand this to the robot's controller
 *         return 'started';
 *       },
 *       robotTool: { instruction: 'instruction' },
 *     },
 *   ],
 *   { robot: robot.signer, grant, trust, trail: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-')), 'robot-audit.jsonl') },
 * );
 * await robotTools.call('run_instruction', { instruction: 'wipe the table' });
 * // In the controller, before each motor command:
 * const check = await checkMotorCommand(order, {
 *   robot: robot.did,
 *   robotKey: await pin(robot.signer), // from the controller's own configuration
 *   trust,
 *   point: [0.5, 0.5, 0.2],
 *   forceN: 5,
 *   speedMps: 0.3,
 *   nearHumans: false,
 * });
 * console.log(check.ok); // true
 * ```
 */
export function currentRobotOrder(): Obj | undefined {
  return ORDERS.getStore();
}

/** What {@link checkMotorCommand} found: `ok` only when every check passed. */
export interface MotorCheck {
  ok: boolean;
  reasons: string[];
  instruction: string;
}

export interface CheckMotorCommandOptions {
  /** The robot's DID: the order must be signed by it. */
  robot: string;
  /**
   * `false` is the opt-out, for a robot whose guard runs with it, and it is
   * logged: an order or grant signed with the Ed25519 key alone is accepted
   * when its signer's pin names no ML-DSA key.
   */
  postQuantum?: boolean;
  /**
   * The robot's pin: `{ ed25519, mldsa }`, its two public keys. The order
   * carries both signatures, so a did:key robot, which carries its Ed25519
   * key in its DID, still needs its pin for the ML-DSA key. For any other
   * robot (did:web, for example) the command is refused with
   * `robot_key_needed` when this is left out. Take it from the controller's own
   * configuration, never from the order or a message: it is what ties the
   * order to the robot. It only checks the robot's own signature and never
   * starts a grant.
   */
  robotKey?: PublicKeyInput | { ed25519: PublicKeyInput; mldsa?: string | Uint8Array };
  /**
   * `{did: pin}` of the operators whose grants the robot accepts, each pin
   * with both keys: `{ ed25519: Multikey, mldsa: Multikey }`. The order and
   * its grants carry two signatures, Ed25519 and ML-DSA, and both must hold.
   */
  trust: Record<string, unknown>;
  /** Where the command moves to, in meters, in the work area's frame. */
  point: number[];
  forceN?: number;
  speedMps?: number;
  /** Left out, it counts as a person near. */
  nearHumans?: boolean;
  zone?: string;
  now?: Date;
  /**
   * Returns the emergency stops seen so far. Give it with `stopAuthorities`.
   * A stop halts the commands of an order that was already signed, and stops
   * that cannot be read count as a stop.
   */
  stops?: () => Obj[] | Promise<Obj[]>;
  /** `{did: pin}` of those allowed to stop this robot. A stop signed by the Ed25519 key counts, with or without its ML-DSA signature. */
  stopAuthorities?: Record<string, unknown>;
  /** Fleet or zone names a stop may name instead of the robot's DID. */
  fleet?: string[];
  /**
   * Fetches a signed status list by its URL. Needed when a grant can be
   * revoked: without it, or when the list cannot be read, the command is refused.
   */
  statusLists?: (url: string) => Obj | Promise<Obj>;
}

/**
 * Check one motor command on the robot's side, against a signed order. Run
 * it in the robot's controller for every command it is about to send, when
 * the plan came from a hand-off tool. It checks, in the Vouch Protocol core,
 * that no trusted emergency stop names the robot (when `stops` is given, so a
 * stop halts an order that was already signed); that the order is signed by
 * the robot under a tool grant from someone it trusts and still holds; that
 * neither grant was revoked (a grant that can be revoked needs `statusLists`,
 * and a status that cannot be read refuses); that the work area it carries
 * is signed for this robot and holds; that the point is inside it; and that
 * force, speed, people near, zone and time of day fit the limits (a value the
 * limits need but the command leaves out is refused). When another tool needs
 * a person's approval, the order also carries `handOffLimits`: what the tools
 * that run without a person may do. The command must fit those as well, so a
 * step cannot do what a person said no to (its reasons then start with
 * `hand_off_limits: `). A hand-off order under a grant that names tools
 * needing approval (`needsApproval` in {@link issueRobotGrant}) and carries
 * no such limits is refused as `order_not_verified`. Send the command only
 * when `ok`.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AgentIdentity, checkMotorCommand, currentRobotOrder, guardRobotTools, issueRobotGrant } from '@vouch-protocol-official/sdk';
 *
 * const operator = await AgentIdentity.create(undefined, { persist: false });
 * const robot = await AgentIdentity.create(undefined, { persist: false });
 * const grant = await issueRobotGrant(operator.signer, {
 *   robot: robot.did,
 *   tools: ['run_instruction'],
 *   area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
 *   limits: { maxForceN: 20, maxSpeedMps: 0.5 },
 *   validSeconds: 3600,
 * });
 * // Grants and orders carry two signatures, so each pin names both keys.
 * const pin = async (s: typeof robot.signer) => ({ ed25519: await s.getPublicKeyMultikey(), mldsa: s.publicKeyMLDSAMultikey() });
 * const trust = { [operator.did]: await pin(operator.signer) };
 * let order: Record<string, unknown> | undefined;
 * const robotTools = guardRobotTools(
 *   [
 *     {
 *       declaration: { name: 'run_instruction', parameters: { type: 'OBJECT', properties: { instruction: { type: 'STRING' } } } },
 *       run: () => {
 *         order = currentRobotOrder(); // hand this to the robot's controller
 *         return 'started';
 *       },
 *       robotTool: { instruction: 'instruction' },
 *     },
 *   ],
 *   { robot: robot.signer, grant, trust, trail: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-')), 'robot-audit.jsonl') },
 * );
 * await robotTools.call('run_instruction', { instruction: 'wipe the table' });
 * // In the controller, before each motor command:
 * const check = await checkMotorCommand(order, {
 *   robot: robot.did,
 *   robotKey: await pin(robot.signer), // from the controller's own configuration
 *   trust,
 *   point: [0.5, 0.5, 0.2],
 *   forceN: 5,
 *   speedMps: 0.3,
 *   nearHumans: false,
 * });
 * console.log(check.ok); // true
 * ```
 */
export async function checkMotorCommand(order: unknown, opts: CheckMotorCommandOptions): Promise<MotorCheck> {
  checkStopOptions(opts.stops, opts.stopAuthorities, opts.fleet);
  const both = postQuantumChoice(opts.postQuantum, 'checkMotorCommand');
  const moment = opts.now ?? new Date();
  const no = (reasons: string[], instruction = ''): MotorCheck => ({ ok: false, reasons, instruction });
  const targets = new Set([opts.robot, ...(opts.fleet ?? [])]);
  const trust = pinned(opts.trust, 'trust');
  const robotPin = pinned(opts.robotKey === undefined ? {} : { [opts.robot]: opts.robotKey }, 'robotKey');
  if (await stopInForce(opts.stops, pinned(opts.stopAuthorities, 'stopAuthorities').ed25519, targets, moment)) return no(['stopped']);
  if (!isObj(order) || order.issuer !== opts.robot) return no(['order_not_verified']);
  if (opts.robotKey === undefined && !String(opts.robot).startsWith('did:key:')) return no(['robot_key_needed']);
  let valid = false;
  try {
    const key = robotPin.ed25519[opts.robot] as PublicKeyInput | undefined;
    // The order must be this one robot's: no grant further down gives its key.
    const named = both ? [opts.robot] : [];
    const result = await verifyOnClock(order as unknown as VouchCredential, key, 30, {
      trustedRoot: trust.ed25519 as never,
      mldsaKeyResolver: mldsaLookup(trust.mldsa, opts.robot, robotPin.mldsa[opts.robot]),
      requirePostQuantum: both,
      allowDidResolution: false,
      replayStore: false,
      checkStatus: false,
      now: moment,
    }, named);
    valid = result.valid === true;
  } catch {
    valid = false;
  }
  const intent = isObj(order.credentialSubject) ? order.credentialSubject.intent : undefined;
  const instruction = isObj(intent) ? intent.instruction : undefined;
  const areaGrant = isObj(intent) ? intent.areaGrant : undefined;
  const chain = isObj(order.credentialSubject) ? order.credentialSubject.delegationChain : undefined;
  const grants = Array.isArray(chain) ? chain.map((link) => (isObj(link) ? link.parentCredential : undefined)) : [];
  if (!valid || typeof instruction !== 'string' || !isObj(areaGrant) || grants.length === 0 || !grants.every(isObj)) {
    return no(['order_not_verified']);
  }
  // A grant that names tools needing a person's approval holds every hand-off
  // order made under it to the hand-off limits, unless the hand-off tool
  // itself needs approval. An order without them was not made by a guard that
  // follows the grant.
  const limited = Object.prototype.hasOwnProperty.call(intent, HAND_OFF_LIMITS);
  for (const g of grants) {
    const listed = approvalTools(g);
    if (listed === undefined) return no(['order_not_verified']);
    if (listed.length > 0 && !listed.includes((intent as Obj).action as string) && !limited) {
      return no(['order_not_verified']);
    }
  }
  const status = await revocationCode([...grants, areaGrant], trust.ed25519, opts.statusLists, moment, trust.mldsa);
  if (status) return no([status], instruction);
  const subject = verifyGeoscopedGrant(areaGrant, trust.ed25519 as never, undefined, moment, {
    mldsaKeys: trust.mldsa,
    requirePostQuantum: both,
  });
  if (!isObj(subject) || subject.id !== opts.robot) return no(['area_not_verified'], instruction);
  const point = Array.isArray(opts.point) ? opts.point : [];
  if (point.length !== 3 || !point.every(finite) || !geoscopePermits(subject, point as [number, number, number])) {
    return no(['outside_area'], instruction);
  }
  const action: Obj = {
    forceN: opts.forceN,
    speedMps: opts.speedMps,
    nearHumans: opts.nearHumans,
    zone: opts.zone,
    timeHm: hhmm(moment),
  };
  for (const k of Object.keys(action)) if (action[k] === undefined) delete action[k];
  const scope = subject.physicalScope;
  if (scope !== undefined && scope !== null) {
    const result = checkPhysicalAction(scope as Obj, action as never);
    if (!result.ok) return no(['over_limits', ...result.reasons], instruction);
  }
  if (Object.prototype.hasOwnProperty.call(intent, HAND_OFF_LIMITS)) {
    // The robot signed narrower limits into the order: what its tools that
    // run without a person may do. They only narrow the work area's limits.
    const result = checkPhysicalAction((intent as Obj)[HAND_OFF_LIMITS] as Obj, action as never);
    if (!result.ok) {
      return no(['over_limits', ...result.reasons.map((r) => `hand_off_limits: ${r}`)], instruction);
    }
  }
  return { ok: true, reasons: [], instruction };
}

/**
 * The tools the operator's grant says need a person's approval (the
 * `needsApproval` list in the tool grant's intent), or undefined when the list
 * cannot be read. A grant with no list names none.
 */
function approvalTools(toolGrant: unknown): string[] | undefined {
  const subject = isObj(toolGrant) ? toolGrant.credentialSubject : undefined;
  const intent = isObj(subject) ? subject.intent : undefined;
  const listed = isObj(intent) && 'needsApproval' in intent ? intent.needsApproval : [];
  if (!Array.isArray(listed) || !listed.every((n) => typeof n === 'string' && n)) return undefined;
  return [...listed] as string[];
}

/**
 * What a hand-off step may do when no person approves it: at most what the
 * tools that run without a person may do (`tools`), within the work area's
 * limits `scope`.
 *
 * For each of force and speed, a tool's fixed amount counts, and a tool that
 * reads the amount from its arguments (or does not say) counts as the work
 * area's limit. The highest one is the hand-off limit. When the work area has
 * no limit there, and a tool may use any amount, there is no hand-off limit
 * for it either.
 */
function handOffLimits(tools: ToolSpec[], scope: unknown): Obj {
  const limits: Obj = {};
  for (const [dim, key] of HAND_OFF_DIMENSIONS) {
    const given = isObj(scope) ? scope[key] : undefined;
    const cap = finite(given) && given >= 0 ? given : undefined; // undefined: no limit
    let top: number | undefined = 0;
    for (const spec of tools) {
      const fixed = spec[dim];
      let value: number | undefined;
      if (finite(fixed)) {
        value = Math.max(fixed, 0);
        if (cap !== undefined) value = Math.min(value, cap);
      } else {
        value = cap;
      }
      if (value === undefined) {
        top = undefined;
        break;
      }
      top = Math.max(top, value);
    }
    if (top !== undefined) limits[key] = top;
  }
  return limits;
}

/**
 * Whether the hand-off limits keep a hand-off step from doing what the tool
 * `spec` (one that needs a person) does: the tool uses some force or speed
 * above zero that the hand-off limits hold at zero. A hand-off tool can ask
 * for anything in its instruction, so it is never held apart.
 */
function heldApart(spec: ToolSpec, limits: Obj): boolean {
  if (spec.instruction) return false;
  for (const [dim, key] of HAND_OFF_DIMENSIONS) {
    const amount = spec[dim];
    const aboveZero = typeof amount === 'string' || Array.isArray(amount) || (finite(amount) && amount > 0);
    if (aboveZero && key in limits && limits[key] === 0) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Stops and revocation, for the guard and for the robot's controller
// ---------------------------------------------------------------------------

function checkStopOptions(stops: unknown, authorities: unknown, fleet?: unknown): void {
  // A name on its own would be read letter by letter, and its stops missed.
  const names = fleet instanceof Set ? [...fleet] : fleet;
  if (names !== undefined && names !== null && !(Array.isArray(names) && names.every((n) => typeof n === 'string' && n))) {
    throw new Error('fleet must be a list of names, for example ["fleet:cell-1"]');
  }
  const hasAuthorities = isObj(authorities) && Object.keys(authorities).length > 0;
  if ((stops === undefined) === hasAuthorities) {
    throw new Error(
      'give stops (returns the emergency stops seen so far) together with stopAuthorities (the DIDs and keys allowed to stop this robot)',
    );
  }
}

/**
 * Split `{did: key}` into its Ed25519 keys and its ML-DSA keys. A key is the
 * DID's Ed25519 key, or a pin `{ ed25519, mldsa }`. Throws for a pin with no
 * Ed25519 key, or with a key a robot check does not read.
 */
function pinned(keys: Record<string, unknown> | undefined, name: string): { ed25519: Record<string, unknown>; mldsa: MldsaKeys } {
  const ed25519: Record<string, unknown> = {};
  const mldsa: MldsaKeys = {};
  for (const [did, key] of Object.entries(keys ?? {})) {
    if (isObj(key) && ('ed25519' in key || 'mldsa' in key)) {
      const other = Object.keys(key).filter((k) => k !== 'ed25519' && k !== 'mldsa').sort();
      if (other.length > 0 || key.ed25519 === undefined || key.ed25519 === null) {
        throw new Error(
          `${name}: the pin of ${did.slice(0, 80)} names "ed25519" and "mldsa" keys only, and always its Ed25519 key` +
            (other.length > 0 ? `, not "${other[0]}"` : ''),
        );
      }
      ed25519[did] = key.ed25519;
      if (key.mldsa !== undefined && key.mldsa !== null) mldsa[did] = key.mldsa as string | Uint8Array;
    } else {
      ed25519[did] = key;
    }
  }
  return { ed25519, mldsa };
}

/**
 * The guard's post-quantum choice: left out or true keeps the defaults (two
 * signatures on everything the robot signs, both checked everywhere).
 * `false` is the opt-out, and it is logged: the robot signs with its Ed25519
 * key alone, and a signer pinned by its Ed25519 key alone is accepted. A pin
 * that names an ML-DSA key still needs that proof.
 */
function postQuantumChoice(value: unknown, where: string): boolean | undefined {
  if (value === undefined || value === true) return value;
  if (value !== false) throw new TypeError('postQuantum must be true or false');
  console.warn(
    `${where} runs with postQuantum: false: the robot signs with its Ed25519 key alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.`
  );
  return false;
}

/** A key lookup for the main verifier: `robot`'s own ML-DSA key, else the one pinned in `trust`. */
function mldsaLookup(trust: MldsaKeys, robot: string, own: string | Uint8Array | undefined): (did: string) => string | Uint8Array | undefined {
  return (did) => (did === robot ? own : Object.prototype.hasOwnProperty.call(trust, did) ? trust[did] : undefined);
}

/** Whether `entry` has the parts every signed stop has. Whether the signature holds is a separate question. */
function readableStop(entry: unknown): boolean {
  if (!isObj(entry) || !entry.issuer || !entry.proof) return false;
  const subject = entry.credentialSubject;
  return isObj(subject) && typeof subject.id === 'string' && typeof subject.command === 'string';
}

/**
 * True when a trusted emergency stop names one of `targets`, or when the stops
 * cannot be read (not a list, or an entry that is not a whole stop). A target
 * matches only as exactly the same text.
 */
async function stopInForce(
  stops: (() => Obj[] | Promise<Obj[]>) | undefined,
  authorities: Record<string, unknown>,
  targets: Set<string>,
  now: Date,
): Promise<boolean> {
  if (!stops) return false;
  let seen: unknown;
  try {
    seen = await stops();
  } catch {
    return true;
  }
  if (!Array.isArray(seen)) return true;
  for (const credential of seen) {
    if (!readableStop(credential)) return true;
    let answer: { ok: boolean; subject?: Obj };
    try {
      // A stop fails safe: one signed by a trusted authority's Ed25519 key
      // is honored, with or without its ML-DSA proof.
      answer = verifyKillswitchCredential(credential as Obj, authorities as never, {
        trustedAuthorities: new Set(Object.keys(authorities)),
        now,
        requirePostQuantum: false,
      });
    } catch {
      continue;
    }
    const subject = answer.subject;
    if (answer.ok && isObj(subject) && subject.command === EMERGENCY_STOP && typeof subject.id === 'string' && targets.has(subject.id)) {
      return true;
    }
  }
  return false;
}

/** undefined when none of `credentials` is revoked; `revoked`, or `status_unknown` when a status cannot be read. */
async function revocationCode(
  credentials: unknown[],
  trust: Record<string, unknown>,
  statusLists: ((url: string) => Obj | Promise<Obj>) | undefined,
  now: Date,
  mldsaKeys: MldsaKeys | undefined,
): Promise<string | undefined> {
  for (const credential of credentials) {
    if (!isObj(credential)) return 'status_unknown';
    const raw = credential.credentialStatus;
    if (raw === undefined || raw === null) continue;
    if (!statusLists) return 'status_unknown';
    const entries = Array.isArray(raw) ? raw : [raw];
    const urls = new Set(entries.map((e) => (isObj(e) ? e.statusListCredential : undefined)));
    if (urls.size === 0 || ![...urls].every((u) => typeof u === 'string' && u)) return 'status_unknown';
    for (const url of [...urls].sort() as string[]) {
      try {
        const list = await statusLists(url);
        if (checkRobotCredentialStatus(credential, list, { keys: trust as never, now, mldsaKeys })) return 'revoked';
      } catch {
        return 'status_unknown';
      }
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Messages from one robot to another
// ---------------------------------------------------------------------------

/**
 * A peer message's signed time in milliseconds: UTC (`Z`), whole seconds or
 * one to three fraction digits. Every SDK reads that exactly, so each gives
 * the same answer; any other form is NaN (refused).
 */
/** @internal Exported for the shared peer-times vector test only. */
export function peerTime(value: unknown): number {
  const m = typeof value === 'string' ? /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,3}))?Z$/.exec(value) : null;
  // Year 0000 is not a protocol time, though Date reads it.
  const whole = m && !m[1].startsWith('0000') ? Date.parse(`${m[1]}Z`) : NaN;
  // Date.parse rolls a day that does not exist (February 30) into the next month.
  if (!m || !Number.isFinite(whole) || new Date(whole).toISOString().slice(0, 19) !== m[1]) return NaN;
  return whole + Number((m[2] ?? '').padEnd(3, '0'));
}

function peerTaskId(text: string, nonce: string): string {
  return `urn:vouch:robot-message:${sha256Jcs({ text, nonce })}`;
}

/** Where a message already read is kept: 64 hex characters, the same in every SDK. */
function peerReplayKey(robot: string, sender: string, taskId: string): string {
  return crypto.createHash('sha256').update(`robot-message:${robot}:${sender}:${taskId}`, 'utf8').digest('hex');
}

/**
 * A signed message from robot `sender` to the robot whose DID is `to`. It
 * carries a custody release signed by the sender naming a digest of the text
 * and a one-time value, so the receiver can tell who sent it, that the text
 * was not changed and that it is not an old message sent again. The receiver
 * reads it with {@link RobotTools.readPeerMessage}.
 *
 * @example
 * ```ts
 * import { AgentIdentity, robotPeerMessage } from '@vouch-protocol-official/sdk';
 *
 * const sender = await AgentIdentity.create(undefined, { persist: false });
 * const receiver = await AgentIdentity.create(undefined, { persist: false });
 * const message = await robotPeerMessage(sender.signer, { to: receiver.did, text: 'the shelf is clear' });
 * console.log(message.type, message.text); // RobotPeerMessage the shelf is clear
 * ```
 */
export async function robotPeerMessage(sender: Signer, opts: { to: string; text: string }): Promise<Obj> {
  if (typeof opts?.text !== 'string' || !opts.text || typeof opts.to !== 'string' || !opts.to) {
    throw new Error("a peer message needs text and the receiving robot's DID");
  }
  const nonce = crypto.randomBytes(16).toString('hex');
  const release = await buildRelease(sender, { taskId: peerTaskId(opts.text, nonce), toActor: opts.to });
  return { type: ROBOT_PEER_MESSAGE_TYPE, text: opts.text, nonce, release };
}

// ---------------------------------------------------------------------------
// The guard
// ---------------------------------------------------------------------------

interface ToolSpec {
  position?: [string, string, string];
  force?: RobotAmount;
  speed?: RobotAmount;
  zone?: string;
  needsApproval: boolean;
  imagePoints: boolean;
  instruction?: string;
}

interface Tool {
  name: string;
  run: (args: Obj) => unknown | Promise<unknown>;
  spec: ToolSpec;
  kinds: Record<string, string | undefined>;
  required: Set<string>;
  defaults: Record<string, unknown>;
}

interface Run {
  key: string;
  callId: string;
  done: Promise<void>;
  finish: () => void;
  isDone: boolean;
  ok: boolean;
  result?: unknown;
  finished: number;
}

interface Checked {
  args: Obj;
  signed?: Obj;
  order?: Obj;
  world?: Obj;
}

function specOf(def: RobotToolDefinition, params: string[]): ToolSpec {
  const said = def.robotTool ?? {};
  const has = (n: string) => params.includes(n);
  const readsPoint = !said.imagePoints && !said.instruction;
  const spec: ToolSpec = {
    position: said.position ?? (readsPoint && POSITION_NAMES.every(has) ? POSITION_NAMES : undefined),
    force: said.force ?? (has('force_n') ? 'force_n' : undefined),
    speed: said.speed ?? (has('speed_mps') ? 'speed_mps' : undefined),
    zone: said.zone ?? (has('zone') ? 'zone' : undefined),
    needsApproval: said.needsApproval === true,
    imagePoints: said.imagePoints === true,
    instruction: said.instruction,
  };
  const names: string[] = [...(spec.position ?? [])];
  for (const v of [spec.force, spec.speed]) {
    if (typeof v === 'string') names.push(v);
    else if (Array.isArray(v)) {
      if (v.length === 0 || !v.every((n) => typeof n === 'string' && n)) {
        throw new Error('a force or speed vector must name the arguments that are its parts');
      }
      names.push(...v);
    } else if (v !== undefined && !finite(v)) throw new Error('a fixed force or speed must be a finite number');
  }
  if (spec.zone) names.push(spec.zone);
  if (spec.instruction !== undefined) {
    if (typeof spec.instruction !== 'string' || !spec.instruction) {
      throw new Error('instruction must name the argument that holds the instruction');
    }
    names.push(spec.instruction);
  }
  for (const n of names) if (!has(n)) throw new Error(`${def.declaration.name} has no argument '${n}'`);
  if (spec.imagePoints && spec.instruction) {
    throw new Error(`${def.declaration.name} cannot both take image points and an instruction`);
  }
  return spec;
}

/**
 * The guarded tools. Build them with {@link guardRobotTools}.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AgentIdentity, guardRobotTools, issueRobotGrant } from '@vouch-protocol-official/sdk';
 *
 * const operator = await AgentIdentity.create(undefined, { persist: false });
 * const robot = await AgentIdentity.create(undefined, { persist: false });
 * const grant = await issueRobotGrant(operator.signer, {
 *   robot: robot.did,
 *   tools: ['move_arm'],
 *   area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
 *   limits: { maxForceN: 20, maxSpeedMps: 0.5 },
 *   validSeconds: 3600,
 * });
 * const moveArm = {
 *   declaration: {
 *     name: 'move_arm',
 *     parameters: { type: 'OBJECT', properties: { x: { type: 'NUMBER' }, y: { type: 'NUMBER' }, z: { type: 'NUMBER' } } },
 *   },
 *   run: (args: Record<string, unknown>) => `moved to ${args.x}`,
 *   robotTool: { force: 0, speed: 0.2 },
 * };
 * const robotTools = guardRobotTools([moveArm], {
 *   robot: robot.signer,
 *   grant,
 *   trust: {
 *     [operator.did]: { ed25519: await operator.signer.getPublicKeyMultikey(), mldsa: operator.signer.publicKeyMLDSAMultikey() },
 *   },
 *   nearHumans: () => false,
 *   trail: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-')), 'robot-audit.jsonl'),
 * });
 * robotTools.supersede(); // the app sent new text or speech: drop calls still waiting
 * const [answer] = await robotTools.respond({ functionCalls: [{ id: 'c1', name: 'move_arm', args: { x: 0.4, y: 0.5, z: 0.2 } }] });
 * console.log(answer.id, answer.response); // c1 { output: 'moved to 0.4' }
 * ```
 */
export class RobotTools {
  /** The function declarations for ER 2, unchanged. */
  readonly declarations: FunctionDeclarationLike[];
  /** The robot's DID. */
  readonly robotDid: string;
  /** Where every decision is written. */
  readonly trail: AuditTrail;
  private readonly tools = new Map<string, Tool>();
  private readonly usedActions = new Set<string>();
  /** The options, with each pin's Ed25519 key in place of the pin. */
  private readonly opts: GuardRobotToolsOptions;
  private readonly trustMldsa: MldsaKeys;
  private readonly approversMldsa: MldsaKeys;
  private readonly peersMldsa: MldsaKeys;
  /** The guard's post-quantum choice: undefined keeps the defaults, false is the opt-out. */
  private readonly both: boolean | undefined;
  private readonly threshold: number;
  private readonly timeoutMs: number;
  private readonly repeatWindow: number;
  private readonly grantDigest: string;
  private readonly stopTargets: Set<string>;
  private generation = 0;
  private readonly cancelled: string[] = [];
  private readonly waiting = new Set<() => void>();
  private usedMs: number[] = [];
  private lastRun: Run | undefined;
  private readonly peerStore: ReplayStore;
  /** The limits signed into each order of a hand-off tool that needs no person, when another tool needs one. */
  private handOffLimits: Obj | undefined;
  /** Whether the grant names tools that need a person's approval. */
  private grantGates: string[] = [];

  constructor(tools: RobotToolDefinition[], opts: GuardRobotToolsOptions) {
    const did = opts?.robot && typeof opts.robot.getDid === 'function' ? opts.robot.getDid() : undefined;
    if (typeof did !== 'string' || !did) throw new Error("robot must be the robot's Signer");
    this.robotDid = did;
    const grant = opts.grant;
    if (!isObj(grant) || grant.type !== ROBOT_GRANT_TYPE) {
      throw new Error(`grant must be a ${ROBOT_GRANT_TYPE} from issueRobotGrant`);
    }
    if (!isObj(grant.toolGrant) || !isObj(grant.areaGrant)) {
      throw new Error('grant must hold a toolGrant and an areaGrant');
    }
    if (!isObj(opts.trust) || Object.keys(opts.trust).length === 0) {
      throw new Error('trust must map each DID you trust to issue grants to its key');
    }
    const threshold = opts.threshold ?? 1;
    if (!Number.isInteger(threshold) || threshold < 1) throw new Error('threshold must be a whole number of at least 1');
    const timeout = opts.approvalTimeoutSeconds ?? 60;
    if (!finite(timeout) || timeout <= 0) throw new Error('approvalTimeoutSeconds must be a positive number of seconds');
    if (timeout > ORDER_SECONDS) {
      throw new Error(`approvalTimeoutSeconds must be at most ${ORDER_SECONDS} seconds, how long the robot's signed call holds`);
    }
    if (opts.trail === undefined || opts.trail === null) throw new Error('trail must name the audit trail file');
    checkStopOptions(opts.stops, opts.stopAuthorities, opts.fleet);
    const peerStore = opts.peerReplayStore ?? new MemoryReplayStore();
    if (!peerStore || typeof (peerStore as ReplayStore).checkAndMark !== 'function') {
      throw new Error('peerReplayStore must be a replay store with checkAndMark, for example MemoryReplayStore');
    }
    this.peerStore = peerStore;
    const repeat = opts.repeatWindowSeconds ?? 0;
    if (!finite(repeat) || repeat < 0) throw new Error('repeatWindowSeconds must be a number of seconds, zero or more');
    this.both = postQuantumChoice(opts.postQuantum, 'guardRobotTools');
    const trust = pinned(opts.trust, 'trust');
    const approvers = pinned(opts.approvers, 'approvers');
    const peers = pinned(opts.peers, 'peers');
    this.trustMldsa = trust.mldsa;
    this.approversMldsa = approvers.mldsa;
    this.peersMldsa = peers.mldsa;
    this.opts = {
      ...opts,
      trust: trust.ed25519,
      approvers: opts.approvers === undefined ? undefined : approvers.ed25519,
      peers: opts.peers === undefined ? undefined : peers.ed25519,
      stopAuthorities: opts.stopAuthorities === undefined ? undefined : pinned(opts.stopAuthorities, 'stopAuthorities').ed25519,
    };
    this.threshold = threshold;
    this.timeoutMs = timeout * 1000;
    this.repeatWindow = repeat;
    this.grantDigest = sha256Jcs(grant.toolGrant);
    this.stopTargets = new Set([did, ...(opts.fleet ?? [])]);
    this.trail = opts.trail instanceof AuditTrail ? opts.trail : new AuditTrail(opts.trail);
    this.declarations = [];
    for (const def of tools) {
      const name = def?.declaration?.name;
      if (typeof name !== 'string' || !name || this.tools.has(name)) {
        throw new Error(`tool names must be unique and present, got ${JSON.stringify(name)}`);
      }
      if (typeof def.run !== 'function') throw new TypeError(`${name} needs a run function`);
      const props = def.declaration.parameters?.properties ?? {};
      const params = Object.keys(props);
      const kinds: Record<string, string | undefined> = {};
      const defaults: Record<string, unknown> = {};
      for (const p of params) {
        kinds[p] = typeof props[p]?.type === 'string' ? String(props[p].type).toLowerCase() : undefined;
        if (props[p] && 'default' in props[p]) defaults[p] = props[p].default;
      }
      this.tools.set(name, {
        name,
        run: def.run,
        spec: specOf(def, params),
        kinds,
        required: new Set(def.declaration.parameters?.required ?? []),
        defaults,
      });
      this.declarations.push(def.declaration);
    }
    const all = [...this.tools.values()];
    // A tool the operator's grant says needs a person's approval needs it
    // here too, whatever its definition says.
    const listed = approvalTools(opts.grant.toolGrant);
    if (listed === undefined) throw new Error("the grant's needsApproval must list tool names");
    this.grantGates = listed;
    for (const t of all) {
      if (listed.includes(t.name) && !t.spec.needsApproval) t.spec = { ...t.spec, needsApproval: true };
    }
    if (all.some((t) => t.spec.needsApproval)) {
      if (!opts.approve || !opts.approvers || Object.keys(opts.approvers).length === 0) {
        throw new Error(
          'a tool needs approval: give approve (asks a person) and approvers (the DIDs and keys of the people who may approve)',
        );
      }
      if (threshold > Object.keys(opts.approvers).length) throw new Error('threshold is more than the number of approvers');
    }
    this.handOffLimits = this.narrowHandOffs(all);
    for (const t of all) {
      if (t.spec.position === undefined && !t.spec.imagePoints && !t.spec.instruction && !opts.where) {
        throw new Error(`${t.name} names no point to move to, so give where (the robot's position [x, y, z] in meters)`);
      }
    }
  }

  /**
   * The limits signed into each order of a hand-off tool that runs with no
   * person's approval, when another tool needs one (here, or in the grant's
   * `needsApproval` list); else undefined. Throws
   * when those limits cannot keep a hand-off step from doing what a tool that
   * needs a person does: then the hand-off tool needs a person's approval too.
   */
  private narrowHandOffs(all: Tool[]): Obj | undefined {
    const listed = this.grantGates;
    // A hand-off order that waited for a person carries no limits, and the
    // controller accepts that only for a tool on the grant's list.
    const unlisted = all
      .filter((t) => listed.length > 0 && t.spec.instruction && t.spec.needsApproval && !listed.includes(t.name))
      .map((t) => t.name);
    if (unlisted.length > 0) {
      const names = unlisted.join(', ');
      const one = unlisted.length === 1;
      throw new Error(
        `${names} ${one ? 'needs' : 'need'} a person's approval, and the grant's needsApproval leaves ` +
          `${one ? 'it' : 'them'} out, so the robot's controller would refuse ${one ? 'its' : 'their'} orders: ` +
          `add ${names} to the grant's needsApproval`,
      );
    }
    const handOffs = all.filter((t) => t.spec.instruction && !t.spec.needsApproval).map((t) => t.name);
    const gated = all.filter((t) => t.spec.needsApproval);
    if (handOffs.length === 0 || (gated.length === 0 && listed.length === 0)) return undefined;
    const subject = (this.opts.grant.areaGrant as Obj).credentialSubject;
    const scope = isObj(subject) ? subject.physicalScope : undefined;
    const free = all.filter((t) => !t.spec.instruction && !t.spec.needsApproval).map((t) => t.spec);
    const limits = handOffLimits(free, scope);
    // This guard cannot tell what a tool on the grant's list that it does not
    // have does, so no limit keeps a hand-off step from it.
    const blocker =
      gated.find((t) => !heldApart(t.spec, limits))?.name ?? listed.find((n) => !this.tools.has(n));
    if (blocker !== undefined) {
      const names = handOffs.join(', ');
      const verb = handOffs.length === 1 ? 'hands' : 'hand';
      throw new Error(
        `${names} ${verb} steps to the robot's controller with no person's approval, and the robot's limits ` +
          `cannot keep those steps from doing what ${blocker} needs approval for, so mark ${names} needsApproval: true`,
      );
    }
    return limits;
  }

  /**
   * Mark calls that have not reached the robot yet as replaced. In a Live
   * session, new text or speech replaces any tool call still waiting, and ER 2
   * sends no cancel message for it; a reconnect drops it too. Call this
   * whenever the app sends new text or speech, and after a reconnect (camera
   * frames alone do not replace a call). A waiting call is then refused, and
   * an approval that arrives later does not move the robot. With `callIds`,
   * only those calls are replaced ({@link respond} does this for a
   * `toolCallCancellation` message). A call already running on the hardware
   * is not stopped by this: use the robot's own stop for that.
   */
  supersede(callIds?: string[]): void {
    if (callIds === undefined) this.generation += 1;
    else {
      for (const id of callIds) if (typeof id === 'string') this.cancelled.push(id);
      if (this.cancelled.length > 1024) this.cancelled.splice(0, this.cancelled.length - 1024);
    }
    for (const wake of [...this.waiting]) wake();
  }

  private replaced(generation: number, cid: string): boolean {
    return generation !== this.generation || this.cancelled.includes(cid);
  }

  /**
   * Check one function call and run it when it is allowed. Resolves to
   * `{output}` when the tool ran (or had already run, see
   * `repeatWindowSeconds`), `{error}` when it was refused (the hardware was
   * not called) or failed.
   */
  async call(name: unknown, args?: unknown, callId?: string): Promise<FunctionResponseBody> {
    return this.callIn(name, args, callId, this.generation);
  }

  private async callIn(name: unknown, args: unknown, callId: string | undefined, generation: number): Promise<FunctionResponseBody> {
    const cid = typeof callId === 'string' && callId ? callId : crypto.randomBytes(8).toString('hex');
    const tool = typeof name === 'string' ? this.tools.get(name) : undefined;
    const shown = typeof name === 'string' && name ? name : 'a tool';
    let checked: Checked | undefined;
    let approvers: string[] = [];
    let run: Run;
    try {
      if (!tool) throw new Refused(this.refuse(shown, cid, 'unknown_tool'));
      checked = await this.check(tool, args, cid);
      const [earlier, waited] = await this.alreadyDone(tool, checked);
      if (earlier) return this.repeat(tool, cid, checked, earlier);
      if (tool.spec.needsApproval) approvers = await this.askApproval(tool, checked, cid, generation);
      // Time passed: check again, at this moment, before the robot moves.
      if (waited || approvers.length) await this.checkStanding(tool, checked, cid);
      const [next, same] = this.gate(tool, cid, checked, generation);
      if (same) return this.repeat(tool, cid, checked, same);
      run = next;
    } catch (e) {
      if (!(e instanceof Refused)) throw e;
      this.tryRecord(e.decision, checked ? checked.args : args);
      return { error: e.decision.words };
    }
    const decision: RobotDecision = {
      tool: tool.name,
      decision: approvers.length ? 'approved' : 'allowed',
      reasons: [],
      words: '',
      approvers,
      callId: cid,
    };
    try {
      this.record(decision, checked.args, checked);
    } catch {
      run.finish();
      return { error: this.refuse(tool.name, cid, 'not_recorded').words };
    }
    try {
      const result = await ORDERS.run(checked.order, () => tool.run(checked!.args));
      run.result = result;
      run.ok = true;
      return { output: result };
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      const words = `${tool.name} failed: ${err.name}: ${err.message}`;
      try {
        this.trail.append({
          action: tool.name,
          actor: this.robotDid,
          resource: this.resource(),
          decision: 'failed',
          metadata: { callId: cid, why: words },
        });
      } catch {
        // The failure is still told to the model.
      }
      return { error: words };
    } finally {
      run.finished = this.seconds();
      run.finish();
    }
  }

  /**
   * Answer one Live API tool call message (`LiveServerToolCall`, or a single
   * `FunctionCall`). Each call is checked and run in order; the answer is the
   * `functionResponses` list to send back. A `toolCallCancellation` message
   * (it has `ids`) marks those calls replaced and answers an empty list.
   */
  async respond(toolCall: unknown): Promise<Array<{ id?: string; name?: string; response: FunctionResponseBody }>> {
    if (isObj(toolCall) && !Array.isArray(toolCall.functionCalls) && Array.isArray(toolCall.ids)) {
      this.supersede(toolCall.ids as string[]);
      return [];
    }
    const calls = isObj(toolCall) && Array.isArray(toolCall.functionCalls) ? toolCall.functionCalls : [toolCall];
    const generation = this.generation;
    const out = [];
    for (const fc of calls) {
      const call = isObj(fc) ? fc : {};
      const id = typeof call.id === 'string' ? call.id : undefined;
      const name = typeof call.name === 'string' ? call.name : undefined;
      const response = await this.callIn(name, call.args, id, generation);
      out.push({ ...(id !== undefined ? { id } : {}), ...(name !== undefined ? { name } : {}), response });
    }
    return out;
  }

  /**
   * The whole audit trail, signed by the robot (a `VouchAuditTrailExport`): with both its keys, or with
   * its Ed25519 key alone when the guard runs with `postQuantum: false`.
   */
  async signedRecord(): Promise<Obj> {
    const robot = this.opts.robot as unknown as { seed(): Promise<string>; verificationMethodId(): string };
    const answer = this.trail.signedExport({
      did: this.robotDid,
      verificationMethod: robot.verificationMethodId(),
      created: isoSeconds(new Date()),
      seed: await robot.seed(),
      ...signingMembers(this.opts.robot, this.both),
    });
    const doc = answer.document;
    return (typeof doc === 'string' ? JSON.parse(doc) : doc) as Obj;
  }

  /**
   * The text of a signed message from another robot, or undefined. The
   * message (from {@link robotPeerMessage}) is accepted only when it comes
   * from a robot in `peers`, is addressed to this robot, was signed in the
   * last two minutes, was not seen before and its text was not changed.
   * Messages already read are kept in `peerReplayStore` (in memory by
   * default; give one that keeps them on disk or in Redis to remember them
   * across a restart). A store that cannot answer drops the message. The
   * robot then signs its own acceptance (a custody hand-off, checked in the
   * core with `verifyHandoff`). Every message goes into the audit trail. Pass
   * the text on to the Live session only when this returns it.
   */
  async readPeerMessage(message: unknown): Promise<string | undefined> {
    const peers = this.opts.peers ?? {};
    if (Object.keys(peers).length === 0) {
      throw new Error('give peers (the DIDs and keys of robots that may message this one)');
    }
    const text = isObj(message) ? message.text : undefined;
    let sender: unknown;
    try {
      if (!isObj(message) || message.type !== ROBOT_PEER_MESSAGE_TYPE) throw new Error('not a peer message');
      const nonce = message.nonce;
      const release = message.release;
      if (typeof text !== 'string' || typeof nonce !== 'string' || !nonce) throw new Error('no text');
      if (!isObj(release)) throw new Error('no release');
      sender = release.issuer;
      if (typeof sender !== 'string' || !(sender in peers)) throw new Error('not a known robot');
      const taskId = peerTaskId(text, nonce);
      const now = this.now();
      const validFrom = release.validFrom;
      const signedAt = peerTime(validFrom);
      const age = (now.getTime() - signedAt) / 1000;
      if (!Number.isFinite(age) || age > PEER_MESSAGE_SECONDS || age < -PEER_CLOCK_AHEAD_SECONDS) {
        throw new Error('too old');
      }
      // The hand-over is checked at the later of now and the release's signed
      // time, so a release signed a little ahead (just checked) is not refused
      // as not yet valid. A later time never loosens an expiry.
      const checkAt = signedAt > now.getTime() ? (validFrom as string) : now;
      const handoff = await buildHandoff(this.opts.robot, {
        taskId,
        fromActor: sender,
        toActor: this.robotDid,
        release,
        handoffAt: now,
        validSeconds: PEER_MESSAGE_SECONDS,
        postQuantum: this.both !== false && this.opts.robot.hasMLDSAKey(),
      });
      const ok = verifyHandoff(handoff, { [this.robotDid]: await this.opts.robot.getPublicKeyMultikey() } as never, {
        mldsaKeys: {
          ...(Object.prototype.hasOwnProperty.call(this.peersMldsa, sender) ? { [sender]: this.peersMldsa[sender] } : {}),
          ...this.ownMldsaKeys(),
        },
        taskId,
        releaserKeys: { [sender]: peers[sender] } as never,
        requireRelease: true,
        requirePostQuantum: this.both,
        fromActor: sender,
        toActor: this.robotDid,
        now: checkAt,
      }).ok;
      if (!ok) throw new Error('not verified');
      // Kept well past the two minutes a message is read in, and no longer.
      const until = signedAt + 2 * PEER_MESSAGE_SECONDS * 1000;
      const key = peerReplayKey(this.robotDid, sender, taskId);
      if (!(await this.peerStore.checkAndMark(key, until, now.getTime()))) throw new Error('seen before');
    } catch {
      this.tryPeerRecord(sender, 'refused', text);
      return undefined;
    }
    try {
      this.peerRecord(sender, 'accepted', text);
    } catch {
      // A message whose record is not written is refused.
      return undefined;
    }
    return text as string;
  }

  // -- the checks -------------------------------------------------------------

  private refuse(tool: string, cid: string, code: string, detail = '', reasons?: string[]): RobotDecision {
    return {
      tool,
      decision: 'refused',
      reasons: reasons ?? [code],
      words: robotRefusalWords(tool, code, detail),
      approvers: [],
      callId: cid,
    };
  }

  private no(tool: Tool, cid: string, code: string, detail = ''): Refused {
    return new Refused(this.refuse(tool.name, cid, code, detail));
  }

  private now(): Date {
    return this.opts.clock ? this.opts.clock() : new Date();
  }

  private seconds(): number {
    return this.now().getTime() / 1000;
  }

  private async check(tool: Tool, args: unknown, cid: string): Promise<Checked> {
    let read: Obj;
    try {
      read = this.readArguments(tool, args);
    } catch (e) {
      if (!(e instanceof ArgumentProblem)) throw e;
      throw this.no(tool, cid, 'bad_arguments', e.message);
    }
    const checked: Checked = { args: read };
    await this.checkStanding(tool, checked, cid);
    return checked;
  }

  /**
   * Checks 1 to 3. They run again right before the robot moves when the call
   * waited (for a person, or for the same call to finish), so a stop, a
   * revocation, an ended grant or a person who came near in the meantime
   * still refuses it.
   */
  private async checkStanding(tool: Tool, checked: Checked, cid: string): Promise<void> {
    // 1. No emergency stop for this robot, and its heartbeat is fresh.
    if (await this.stopped()) throw this.no(tool, cid, 'stopped');
    if (this.opts.heartbeat && !(await this.heartbeatLive())) throw this.no(tool, cid, 'stale_heartbeat');
    // 2. The tool is in the signed grant, which holds now and is not revoked.
    let code: string | undefined;
    if (checked.signed === undefined) [code, checked.signed] = await this.checkToolGrant(tool, checked.args, cid);
    else if (!(await this.signedCallHolds(checked.signed))) code = 'grant_not_verified';
    if (code) throw this.no(tool, cid, code);
    const status = await this.checkRevocation();
    if (status) throw this.no(tool, cid, status);
    if (tool.spec.instruction) checked.order = checked.signed;
    // 3. The point and the physical limits, from the signed work area.
    await this.checkArea(tool, checked, cid);
  }

  private readArguments(tool: Tool, args: unknown): Obj {
    if (args === undefined || args === null) args = {};
    if (!isObj(args)) throw new ArgumentProblem('the arguments are not an object');
    const out: Obj = {};
    for (const key of Object.keys(args).sort()) {
      if (!(key in tool.kinds)) throw new ArgumentProblem(`argument ${key} is not one of its arguments`);
      out[key] = coerce(key, tool.kinds[key], args[key]);
    }
    for (const p of Object.keys(tool.kinds)) {
      if (p in out) continue;
      if (tool.required.has(p) || !(p in tool.defaults)) {
        if (tool.required.has(p)) throw new ArgumentProblem(`argument ${p} is missing`);
        continue;
      }
      // The default is what the tool will use, so it is what is checked.
      out[p] = plainJson(p, tool.defaults[p]);
    }
    return out;
  }

  private resource(): string | undefined {
    const intent = ((this.opts.grant.toolGrant as Obj).credentialSubject as Obj | undefined)?.intent;
    const res = isObj(intent) ? intent.resource : undefined;
    return typeof res === 'string' ? res : undefined;
  }

  /** True when a trusted emergency stop names this robot (or its fleet), or when the stops cannot be read. */
  private stopped(): Promise<boolean> {
    return stopInForce(this.opts.stops, this.opts.stopAuthorities ?? {}, this.stopTargets, this.now());
  }

  /**
   * `{robot DID: ML-DSA public key}` when the robot's Signer holds one, else
   * empty. Empty with the opt-out too: the robot then signs with its Ed25519
   * key alone.
   */
  private ownMldsaKeys(): MldsaKeys {
    const robot = this.opts.robot;
    return this.both !== false && robot.hasMLDSAKey() ? { [this.robotDid]: robot.publicKeyMLDSA() } : {};
  }

  private async heartbeatLive(): Promise<boolean> {
    try {
      const beat = await this.opts.heartbeat!();
      if (!isObj(beat)) return false;
      const now = this.now();
      const key = await this.opts.robot.getPublicKeyMultikey();
      const { ok } = verifyRobotHeartbeat(beat, { [this.robotDid]: key } as never, {
        now,
        mldsaKeys: this.ownMldsaKeys(),
        requirePostQuantum: this.both,
      });
      return ok && isObj(beat.credentialSubject) && beat.credentialSubject.id === this.robotDid && isLive(beat, { now });
    } catch {
      return false;
    }
  }

  /** undefined when neither grant is revoked; a refusal code otherwise. */
  private checkRevocation(): Promise<string | undefined> {
    const grant = this.opts.grant;
    return revocationCode([grant.toolGrant, grant.areaGrant], this.opts.trust, this.opts.statusLists, this.now(), this.trustMldsa);
  }

  /**
   * Sign this call under the tool grant, then verify it in the core. For a
   * hand-off tool, the signed call is the order the controller checks.
   */
  private async checkToolGrant(tool: Tool, args: Obj, cid: string): Promise<[string | undefined, Obj | undefined]> {
    const resource = this.resource();
    if (resource === undefined) return ['grant_not_verified', undefined];
    const intent: Obj = {
      action: tool.name,
      target: this.robotDid,
      resource,
      argumentsSha256: sha256Jcs(args),
      callId: cid,
    };
    if (tool.spec.instruction) {
      intent.instruction = args[tool.spec.instruction];
      intent.areaGrant = this.opts.grant.areaGrant;
      if (this.handOffLimits !== undefined && !tool.spec.needsApproval) intent[HAND_OFF_LIMITS] = { ...this.handOffLimits };
    }
    let credential: VouchCredential;
    try {
      credential = await this.opts.robot.sign({
        intent: intent as never,
        parentCredential: this.opts.grant.toolGrant as never,
        validSeconds: ORDER_SECONDS,
        postQuantum: this.both,
      });
    } catch (e) {
      const text = e instanceof Error ? e.message : String(e);
      return [text.includes("'action'") ? 'tool_not_granted' : 'grant_not_verified', undefined];
    }
    const signed = credential as unknown as Obj;
    return (await this.signedCallHolds(signed)) ? [undefined, signed] : ['grant_not_verified', undefined];
  }

  /** The signed call verifies in the core, under the grant, at this moment. */
  private async signedCallHolds(credential: Obj): Promise<boolean> {
    // The robot signed the call itself, so its own key checks that signature
    // (any robot DID works, did:web included). Only `trust` starts the grant chain.
    const robotKey = await this.opts.robot.getPublicKeyMultikey();
    const result = await verify(credential as unknown as VouchCredential, robotKey as never, {
      trustedRoot: this.opts.trust as never,
      mldsaKeyResolver: mldsaLookup(this.trustMldsa, this.robotDid, this.ownMldsaKeys()[this.robotDid]),
      requirePostQuantum: this.both,
      allowDidResolution: false,
      replayStore: false,
      checkStatus: false,
      now: this.now(),
    });
    return result.valid === true;
  }

  private amount(value: RobotAmount | undefined, args: Obj): unknown {
    if (typeof value === 'string') return args[value];
    if (Array.isArray(value)) {
      const parts = value.map((n) => args[n]);
      // A size below zero is refused with the same words as one that is not
      // finite, in every language. NaN and Infinity cannot go to the core as
      // JSON, so this stands for them.
      const NO_SIZE = -1;
      if (!parts.every(finite)) return NO_SIZE;
      let sum = 0;
      // p * p, added in turn, as the core does: `**` may be the last digit off.
      for (const p of parts as number[]) sum += p * p;
      return Number.isFinite(sum) ? Math.sqrt(sum) : NO_SIZE;
    }
    return value;
  }

  /** The world values for a tool whose arguments are image points. */
  private async resolved(tool: Tool, checked: Checked, cid: string): Promise<Obj> {
    if (!this.opts.resolve) throw this.no(tool, cid, 'no_resolver');
    let world: unknown;
    try {
      world = await this.opts.resolve(tool.name, structuredClone(checked.args));
    } catch {
      world = undefined;
    }
    const point = isObj(world) ? world.point : undefined;
    if (!Array.isArray(point) || point.length !== 3 || !point.every(finite)) throw this.no(tool, cid, 'bad_resolution');
    const out: Obj = { point: [...point] };
    for (const key of ['forceN', 'speedMps']) {
      if (isObj(world) && world[key] !== undefined) {
        if (!finite(world[key])) throw this.no(tool, cid, 'bad_resolution');
        out[key] = world[key];
      }
    }
    checked.world = out;
    return out;
  }

  private async checkArea(tool: Tool, checked: Checked, cid: string): Promise<void> {
    const subject = verifyGeoscopedGrant(this.opts.grant.areaGrant as Obj, this.opts.trust as never, undefined, this.now(), {
      mldsaKeys: this.trustMldsa,
      requirePostQuantum: this.both,
    });
    if (!isObj(subject) || subject.id !== this.robotDid) throw this.no(tool, cid, 'area_not_verified');
    // A hand-off tool has no point here: the robot's own controller checks
    // each motor command against the signed order (checkMotorCommand).
    if (tool.spec.instruction) return;
    const args = checked.args;
    let world: Obj = {};
    let point: unknown[] | undefined;
    if (tool.spec.imagePoints) {
      // Resolved once: a check made again after a wait checks the same place.
      world = checked.world ?? (await this.resolved(tool, checked, cid));
      point = world.point as number[];
    } else if (tool.spec.position) {
      point = tool.spec.position.map((n) => args[n]);
    } else {
      try {
        point = this.opts.where ? [...this.opts.where()] : undefined;
      } catch {
        point = undefined;
      }
    }
    if (!point || point.length !== 3 || !point.every(finite) || !geoscopePermits(subject, point as [number, number, number])) {
      throw this.no(tool, cid, 'outside_area');
    }
    const scope = subject.physicalScope;
    if (scope === undefined || scope === null) return;
    const near = ask(this.opts.nearHumans); // undefined, or a failed read, counts as a person near
    let zone = tool.spec.zone ? args[tool.spec.zone] : undefined;
    if (zone === undefined) zone = ask(this.opts.zone); // no zone, when the limits list zones, is refused
    const action: Obj = {
      forceN: 'forceN' in world ? world.forceN : this.amount(tool.spec.force, args),
      speedMps: 'speedMps' in world ? world.speedMps : this.amount(tool.spec.speed, args),
      nearHumans: typeof near === 'boolean' ? near : undefined,
      zone,
      timeHm: hhmm(this.now()),
    };
    for (const k of Object.keys(action)) if (action[k] === undefined) delete action[k];
    const result = checkPhysicalAction(scope as Obj, action as never);
    if (!result.ok) {
      const reasons = [...result.reasons];
      throw new Refused(this.refuse(tool.name, cid, 'over_limits', reasons.join('; '), ['over_limits', ...reasons]));
    }
  }

  private rate(): unknown {
    const intent = ((this.opts.grant.toolGrant as Obj).credentialSubject as Obj | undefined)?.intent;
    return isObj(intent) ? intent.rate : undefined;
  }

  // -- "already done" -----------------------------------------------------------

  /** The same tool, the same arguments and the same place in the room. */
  private repeatKey(tool: Tool, checked: Checked): string {
    return sha256Jcs({ tool: tool.name, arguments: checked.args, ...(checked.world ? { world: checked.world } : {}) });
  }

  /** The last call that ran, when it is this same call, still running or done well within the window. */
  private sameAsLast(key: string): Run | undefined {
    const last = this.lastRun;
    if (this.repeatWindow <= 0 || !last || last.key !== key) return undefined;
    if (last.isDone && (!last.ok || this.seconds() - last.finished > this.repeatWindow)) return undefined;
    return last;
  }

  /** The run to answer from, when this call already ran (or is running), and whether it waited for it. */
  private async alreadyDone(tool: Tool, checked: Checked): Promise<[Run | undefined, boolean]> {
    const last = this.sameAsLast(this.repeatKey(tool, checked));
    if (!last) return [undefined, false];
    const waited = !last.isDone;
    await last.done;
    return [last.ok ? last : undefined, waited];
  }

  private async repeat(tool: Tool, cid: string, checked: Checked, earlier: Run): Promise<FunctionResponseBody> {
    await earlier.done;
    if (!earlier.ok) {
      const refused = this.refuse(tool.name, cid, 'superseded');
      this.tryRecord(refused, checked.args);
      return { error: refused.words };
    }
    this.tryRecord(
      { tool: tool.name, decision: 'already_done', reasons: [], words: '', approvers: [], callId: cid },
      checked.args,
    );
    const note = `already done at ${isoSeconds(new Date(earlier.finished * 1000))} for call ${earlier.callId}; not run again`;
    return { output: { repeat: note, firstResult: earlier.result } };
  }

  // -- the last check before the robot moves ---------------------------------

  /** The last check, made at once with marking the call as running. */
  private gate(tool: Tool, cid: string, checked: Checked, generation: number): [Run, Run | undefined] {
    if (this.replaced(generation, cid)) throw this.no(tool, cid, 'superseded');
    const key = this.repeatKey(tool, checked);
    const earlier = this.sameAsLast(key);
    if (earlier) return [earlier, earlier];
    const rate = this.rate();
    if (rate !== undefined && rate !== null) {
      // Counted in the core, the same in every SDK. A rate that cannot be read allows nothing.
      let allowed = false;
      let used = this.usedMs;
      try {
        [allowed, used] = takeRate(rate, this.usedMs, Math.floor(this.now().getTime()));
      } catch (e) {
        if (e instanceof RateNotCounted) throw this.no(tool, cid, 'rate_not_counted');
        allowed = false;
      }
      if (!allowed) throw this.no(tool, cid, 'rate_limited');
      this.usedMs = used;
    }
    let finish = () => {};
    const done = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const run: Run = { key, callId: cid, done, finish: () => {}, isDone: false, ok: false, finished: 0 };
    run.finish = () => {
      run.isDone = true;
      finish();
    };
    this.lastRun = run;
    return [run, undefined];
  }

  // -- a person's approval -------------------------------------------------------

  private actionId(tool: string, checked: Checked, cid: string, expires: string): string {
    const body: Obj = {
      robot: this.robotDid,
      tool,
      argumentsSha256: sha256Jcs(checked.args),
      grantSha256: this.grantDigest,
      callId: cid,
      nonce: crypto.randomBytes(16).toString('hex'),
      expires,
    };
    if (checked.world) body.worldSha256 = sha256Jcs(checked.world);
    return `urn:vouch:robot-call:${sha256Jcs(body)}`;
  }

  private async askApproval(tool: Tool, checked: Checked, cid: string, generation: number): Promise<string[]> {
    const expires = isoSeconds(new Date(this.now().getTime() + this.timeoutMs));
    // Copies: what the person is shown cannot change what the robot gets.
    const request: RobotApprovalRequest = {
      tool: tool.name,
      arguments: structuredClone(checked.args),
      actionId: this.actionId(tool.name, checked, cid, expires),
      robotDid: this.robotDid,
      callId: cid,
      expires,
      ...(checked.world ? { world: structuredClone(checked.world) } : {}),
    };
    const NONE = Symbol('none');
    let timer: NodeJS.Timeout | undefined;
    let wake: () => void = () => {};
    const stop = new Promise<typeof NONE>((resolve) => {
      timer = setTimeout(() => resolve(NONE), this.timeoutMs);
      wake = () => {
        if (this.replaced(generation, cid)) resolve(NONE);
      };
    });
    this.waiting.add(wake);
    let answer: unknown;
    try {
      answer = await Promise.race([Promise.resolve().then(() => this.opts.approve!(request)), stop]);
    } catch {
      answer = undefined;
    } finally {
      if (timer) clearTimeout(timer);
      this.waiting.delete(wake);
    }
    if (this.replaced(generation, cid)) throw this.no(tool, cid, 'superseded');
    if (answer === NONE || answer === undefined || answer === null) throw this.no(tool, cid, 'no_approval');
    const approvals = isObj(answer) ? [answer] : answer;
    if (!Array.isArray(approvals) || approvals.length === 0) throw this.no(tool, cid, 'no_approval');
    if (this.usedActions.has(request.actionId)) throw this.no(tool, cid, 'approval_not_valid');
    let ok = false;
    let who: string[] = [];
    try {
      [ok, who] = verifyActionAuthorization(approvals as Obj[], {
        actionId: request.actionId,
        robotDid: this.robotDid,
        approverKeys: this.opts.approvers as never,
        threshold: this.threshold,
        approverSet: Object.keys(this.opts.approvers ?? {}),
        now: this.now(),
        mldsaKeys: this.approversMldsa,
        requirePostQuantum: this.both,
      });
    } catch {
      ok = false;
    }
    if (!ok) throw this.no(tool, cid, 'approval_not_valid');
    this.usedActions.add(request.actionId);
    return [...who];
  }

  // -- the record ---------------------------------------------------------------

  private tryRecord(decision: RobotDecision, args: unknown): void {
    try {
      this.record(decision, args, undefined);
    } catch {
      // A refusal stands even when it is not written.
    }
  }

  private peerRecord(sender: unknown, decision: string, text: unknown): void {
    this.trail.append({
      action: 'peer_message',
      actor: this.robotDid,
      resource: typeof sender === 'string' ? sender : undefined,
      decision,
      metadata: { textSha256: sha256Jcs(typeof text === 'string' ? text : '') },
    });
  }

  private tryPeerRecord(sender: unknown, decision: string, text: unknown): void {
    try {
      this.peerRecord(sender, decision, text);
    } catch {
      // A dropped message stays dropped.
    }
  }

  private record(decision: RobotDecision, args: unknown, checked: Checked | undefined): void {
    let shown: string;
    try {
      shown = JSON.stringify(sortKeys(args) ?? null);
    } catch {
      shown = String(args);
    }
    const metadata: Obj = { callId: decision.callId, arguments: shown, reasons: decision.reasons };
    if (decision.words) metadata.why = decision.words;
    if (decision.approvers.length) metadata.approvers = decision.approvers;
    if (checked?.world) metadata.world = JSON.stringify(sortKeys(checked.world));
    if (checked?.order) metadata.orderId = checked.order.id;
    this.trail.append({
      action: decision.tool,
      actor: this.robotDid,
      resource: this.resource(),
      decision: decision.decision,
      metadata,
    });
  }
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (isObj(v)) {
    const out: Obj = {};
    for (const k of Object.keys(v).sort()) out[k] = sortKeys(v[k]);
    return out;
  }
  if (typeof v === 'number' && !Number.isFinite(v)) return String(v);
  return v;
}

/**
 * Guard a robot's tools for Gemini Robotics-ER 2.
 *
 * Each tool is its Gemini function declaration, the function that moves the
 * robot, and (optionally) how its arguments map to the physical checks.
 * Returns a {@link RobotTools}: `declarations` for ER 2, `call(name, args)`,
 * `respond(toolCall)` for the Live API, `supersede()` for new instructions,
 * `readPeerMessage(message)` and `signedRecord()`.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AgentIdentity, guardRobotTools, issueRobotGrant } from '@vouch-protocol-official/sdk';
 *
 * const operator = await AgentIdentity.create(undefined, { persist: false });
 * const robot = await AgentIdentity.create(undefined, { persist: false });
 * const grant = await issueRobotGrant(operator.signer, {
 *   robot: robot.did,
 *   tools: ['move_arm'],
 *   area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
 *   limits: { maxForceN: 20, maxSpeedMps: 0.5 },
 *   validSeconds: 3600,
 * });
 * const moveArm = {
 *   declaration: {
 *     name: 'move_arm',
 *     parameters: { type: 'OBJECT', properties: { x: { type: 'NUMBER' }, y: { type: 'NUMBER' }, z: { type: 'NUMBER' } } },
 *   },
 *   run: (args: Record<string, unknown>) => `moved to ${args.x}`,
 *   robotTool: { force: 0, speed: 0.2 },
 * };
 * const robotTools = guardRobotTools([moveArm], {
 *   robot: robot.signer,
 *   grant,
 *   trust: {
 *     [operator.did]: { ed25519: await operator.signer.getPublicKeyMultikey(), mldsa: operator.signer.publicKeyMLDSAMultikey() },
 *   },
 *   nearHumans: () => false,
 *   trail: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-')), 'robot-audit.jsonl'),
 * });
 * console.log(await robotTools.call('move_arm', { x: 0.4, y: 0.5, z: 0.2 }));
 * // { output: 'moved to 0.4' }
 * console.log(await robotTools.call('move_arm', { x: 3, y: 0.5, z: 0.2 }));
 * // { error: "Vouch Protocol refused move_arm: the point is outside the robot's allowed work area. ..." }
 * ```
 */
export function guardRobotTools(tools: RobotToolDefinition[], opts: GuardRobotToolsOptions): RobotTools {
  return new RobotTools(tools, opts);
}

export interface IssueRobotGrantOptions {
  /** The robot's DID. */
  robot: string;
  /** The tools the robot may call. */
  tools: string[];
  /** The work area: a box, sphere or altitude band in meters. */
  area: Obj;
  /** How long both grants hold, in seconds. */
  validSeconds: number;
  /** maxForceN, maxSpeedMps, maxSpeedNearHumansMps, allowedZones, shiftWindows. */
  limits?: Obj;
  /** The call rate, for example `{limit: 30, window: 'PT1M'}`: at most 30 calls a minute. */
  rate?: { limit: number; window: string };
  /**
   * The tools that need a person's approval, for example `['grip']`. Every
   * guard under the grant asks a person before they run, and a step it hands
   * to the robot's controller may do only what its other tools may do.
   */
  needsApproval?: string[];
  /** Default: `robot/<robot DID>`. */
  resource?: string;
  /** Default: a fresh UUID URN. */
  grantId?: string;
  /**
   * `false` signs both grants with the Ed25519 key alone. A robot then
   * accepts them only when its guard runs with `postQuantum: false` too.
   * Left out, both carry two signatures, so the operator needs an ML-DSA key.
   */
  postQuantum?: boolean;
}

/**
 * Issue a robot's grant for Gemini Robotics tools, signed by `operator`: a
 * delegation grant naming the tools and, when given, the call rate and the
 * tools that need a person's approval (`toolGrant`), and a geoscoped grant with the work area and limits
 * (`areaGrant`), both for the robot's DID. To revoke them early, add a status
 * entry to each with `attachCredentialStatus`.
 *
 * @example
 * ```ts
 * import { AgentIdentity, issueRobotGrant } from '@vouch-protocol-official/sdk';
 *
 * const operator = await AgentIdentity.create(undefined, { persist: false });
 * const robot = await AgentIdentity.create(undefined, { persist: false });
 * const grant = await issueRobotGrant(operator.signer, {
 *   robot: robot.did,
 *   tools: ['move_arm', 'grip'],
 *   area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 0.6] },
 *   limits: { maxForceN: 20, maxSpeedMps: 0.5 },
 *   rate: { limit: 30, window: 'PT1M' },
 *   validSeconds: 8 * 3600,
 * });
 * console.log(grant.type); // RobotToolGrant
 * ```
 */
export async function issueRobotGrant(operator: Signer, opts: IssueRobotGrantOptions): Promise<Obj> {
  const { buildGeoscopedGrant } = await import('../robotics/dtn');
  const names = opts.tools;
  if (!Array.isArray(names) || names.length === 0 || !names.every((n) => typeof n === 'string' && n)) {
    throw new Error('tools must name at least one tool');
  }
  if (!Number.isInteger(opts.validSeconds) || opts.validSeconds <= 0) {
    throw new Error('validSeconds must be a positive whole number of seconds');
  }
  if (opts.rate !== undefined) takeRate(opts.rate, [], 0);
  if (opts.postQuantum !== undefined && typeof opts.postQuantum !== 'boolean') {
    throw new TypeError('postQuantum must be true or false');
  }
  const intent: Obj = {
    action: names.length > 1 ? names : names[0],
    target: opts.robot,
    resource: opts.resource ?? `robot/${opts.robot}`,
    delegatee: opts.robot,
  };
  if (opts.rate !== undefined) intent.rate = { ...opts.rate };
  if (opts.needsApproval !== undefined) {
    if (!Array.isArray(opts.needsApproval)) {
      throw new Error("needsApproval must list the tools, for example ['grip']");
    }
    const gated: string[] = [];
    for (const n of opts.needsApproval) {
      if (typeof n !== 'string' || !names.includes(n) || gated.includes(n)) {
        throw new Error(`needsApproval must list tools the grant names, once each, got ${JSON.stringify(n)}`);
      }
      gated.push(n);
    }
    if (gated.length > 0) intent.needsApproval = gated;
  }
  const toolGrant = await operator.sign({ intent: intent as never, validSeconds: opts.validSeconds, postQuantum: opts.postQuantum });
  const areaGrant = await buildGeoscopedGrant(operator, {
    holderDid: opts.robot,
    grantId: opts.grantId ?? `urn:uuid:${crypto.randomUUID()}`,
    region: opts.area,
    validSeconds: opts.validSeconds,
    physicalScope: opts.limits,
    postQuantum: opts.postQuantum,
  });
  return { type: ROBOT_GRANT_TYPE, toolGrant, areaGrant };
}
