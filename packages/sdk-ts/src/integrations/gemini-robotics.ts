/**
 * Vouch Protocol for Gemini Robotics-ER 2: check every tool call before the
 * robot moves.
 *
 * Gemini Robotics-ER 2 plans a task and asks for robot tools through Gemini
 * API function calling. `guardRobotTools` sits between that function call and
 * the robot's hardware. Before a tool runs, the call is checked against the
 * robot's signed grant, in the Vouch Protocol core:
 *
 * 1. the tool is one the grant names, and the grant is signed by someone the
 *    robot trusts and has not ended;
 * 2. the point the call moves to (or the robot's own position) is inside the
 *    signed work area, and the force, speed, zone and time of day fit the
 *    physical limits the work area carries;
 * 3. a tool marked `needsApproval` waits for a person's signed approval of
 *    this exact call, and is refused when none comes in time.
 *
 * A refused call never reaches the hardware. The refusal goes back to the
 * model as the function response, in plain words (the same words as every
 * Vouch Protocol SDK), so ER 2 can plan another step. Every decision goes into
 * an audit trail file.
 *
 * ```ts
 * import { guardRobotTools } from '@vouch-protocol-official/sdk';
 *
 * const robotTools = guardRobotTools(
 *   [{ declaration: moveArmDeclaration, run: moveArm, robotTool: { force: 0 } }],
 *   { robot: robotSigner, grant, trust: { [operatorDid]: operatorKey }, trail: 'robot-audit.jsonl' },
 * );
 * // Plain calls: config.tools = [{ functionDeclarations: robotTools.declarations }]
 * // Live API: session.sendToolResponse({ functionResponses: await robotTools.respond(message.toolCall) })
 * ```
 *
 * The module never imports `@google/genai`: function calls and responses are
 * plain objects of the SDK's shape, so the SDK stays an optional peer
 * dependency.
 */

import * as crypto from 'crypto';

import { AuditTrail } from '../accountability';
import { checkPhysicalAction } from '../robotics/capability';
import { geoscopePermits, verifyGeoscopedGrant } from '../robotics/dtn';
import { verifyActionAuthorization } from '../robotics/physical_quorum';
import type { Signer } from '../signer';
import type { VouchCredential } from '../types';
import { verify } from '../verifier';

type Obj = Record<string, unknown>;

/** The `type` of the small JSON object that carries a robot's two signed grants. */
export const ROBOT_GRANT_TYPE = 'RobotToolGrant';

const NOT_MOVED = 'The robot did not move, so plan another step.';
const POSITION_NAMES: [string, string, string] = ['x', 'y', 'z'];
const MAX_EXACT = Number.MAX_SAFE_INTEGER;
const NUMBER_TEXT = /^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/;
const INT_TEXT = /^[+-]?\d+$/;

/** How one tool's arguments map to the physical checks. */
export interface RobotToolSpec {
  /** The three arguments that hold the point, in meters. Default: x, y, z when the tool has all three. */
  position?: [string, string, string];
  /** The argument with the force in newtons, or a fixed number. Default: `force_n` when the tool has it. */
  force?: string | number;
  /** The argument with the speed in m/s, or a fixed number. Default: `speed_mps` when the tool has it. */
  speed?: string | number;
  /** The argument with the zone name. Default: `zone` when the tool has it. */
  zone?: string;
  /** Wait for a person's signed approval of each call. */
  needsApproval?: boolean;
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
  robotTool?: RobotToolSpec;
}

/** One call waiting for a person's approval. The approver signs an approval for `actionId` and `robotDid`. */
export interface RobotApprovalRequest {
  tool: string;
  arguments: Obj;
  /** Names this one call: a new one for every call, so an approval never covers another call. */
  actionId: string;
  robotDid: string;
}

export interface GuardRobotToolsOptions {
  /** The robot's Signer: its DID is the grant's holder, and it signs each allowed call. */
  robot: Signer;
  /** The robot's grant: `{type: 'RobotToolGrant', toolGrant, areaGrant}`. */
  grant: Obj;
  /** `{did: key}` of the operators whose grants the robot accepts. */
  trust: Record<string, unknown>;
  /** The audit trail: a file path or an AuditTrail. Every decision is written to it. */
  trail: string | AuditTrail;
  /** The robot's position [x, y, z] in meters, for tools that name no point. */
  where?: () => number[];
  /** Whether a person is near. Left out or undefined, the slower near-people limit applies. */
  nearHumans?: () => boolean | undefined;
  /** The zone the robot is in, for limits that list zones. */
  zone?: () => string | undefined;
  /** Asks a person; returns their signed approval(s), or nothing. */
  approve?: (request: RobotApprovalRequest) => unknown | Promise<unknown>;
  /** `{did: key}` of the people who may approve. */
  approvers?: Record<string, unknown>;
  /** How many approvers must agree (default 1). */
  threshold?: number;
  /** How long to wait for an approval, in seconds (default 60). */
  approvalTimeoutSeconds?: number;
  /** The clock (default: now). */
  clock?: () => Date;
}

/** The answer for one call: `{output}` when the tool ran, `{error}` when it did not. */
export type FunctionResponseBody = { output: unknown } | { error: string };

/** What was decided for one call. */
export interface RobotDecision {
  tool: string;
  decision: 'allowed' | 'approved' | 'refused';
  reasons: string[];
  words: string;
  approvers: string[];
  callId: string;
}

const WHY: Record<string, string> = {
  unknown_tool: "it is not one of this robot's tools",
  tool_not_granted: "the robot's signed grant does not cover this tool",
  grant_not_verified:
    "the robot's signed grant does not hold now (it may have ended, or it is not signed by someone the robot trusts)",
  area_not_verified:
    "the robot's signed work area does not hold now (it may have ended, or it is not signed by someone the robot trusts)",
  outside_area: "the point is outside the robot's allowed work area",
  no_approval: 'no person approved it in time',
  approval_not_valid: 'the approval does not hold for this exact call',
  not_recorded: 'its record could not be written',
};

/** The plain sentence for a refusal code, the same in every Vouch Protocol SDK. */
export function robotRefusalWords(tool: string, code: string, detail = ''): string {
  let why: string;
  if (code === 'bad_arguments') why = detail;
  else if (code === 'over_limits') why = `it is past the robot's physical limits (${detail})`;
  else why = WHY[code];
  return `Vouch Protocol refused ${tool}: ${why}. ${NOT_MOVED}`;
}

class ArgumentProblem extends Error {}

function finite(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v);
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
  if (typeof value === 'number' && !Number.isFinite(value)) {
    throw new ArgumentProblem(`argument ${name} is not a finite number`);
  }
  return value;
}

interface Tool {
  name: string;
  run: (args: Obj) => unknown | Promise<unknown>;
  spec: Required<Pick<RobotToolSpec, 'needsApproval'>> & Omit<RobotToolSpec, 'needsApproval'>;
  kinds: Record<string, string | undefined>;
  required: Set<string>;
  defaults: Record<string, unknown>;
}

function specOf(def: RobotToolDefinition, params: string[]): Tool['spec'] {
  const said = def.robotTool ?? {};
  const has = (n: string) => params.includes(n);
  const spec = {
    position: said.position ?? (POSITION_NAMES.every(has) ? POSITION_NAMES : undefined),
    force: said.force ?? (has('force_n') ? 'force_n' : undefined),
    speed: said.speed ?? (has('speed_mps') ? 'speed_mps' : undefined),
    zone: said.zone ?? (has('zone') ? 'zone' : undefined),
    needsApproval: said.needsApproval === true,
  };
  for (const v of [spec.force, spec.speed]) {
    if (typeof v === 'string' && !has(v)) throw new Error(`${def.declaration.name} has no argument '${v}'`);
    if (v !== undefined && typeof v !== 'string' && !finite(v)) {
      throw new Error('a fixed force or speed must be a finite number');
    }
  }
  for (const n of [...(spec.position ?? []), ...(spec.zone ? [spec.zone] : [])]) {
    if (!has(n)) throw new Error(`${def.declaration.name} has no argument '${n}'`);
  }
  return spec;
}

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The guarded tools. Build them with {@link guardRobotTools}. */
export class RobotTools {
  /** The function declarations for ER 2, unchanged. */
  readonly declarations: FunctionDeclarationLike[];
  /** The robot's DID. */
  readonly robotDid: string;
  /** Where every decision is written. */
  readonly trail: AuditTrail;
  private readonly tools = new Map<string, Tool>();
  private readonly usedActions = new Set<string>();
  private readonly opts: GuardRobotToolsOptions;
  private readonly threshold: number;
  private readonly timeoutMs: number;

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
    if (opts.trail === undefined || opts.trail === null) throw new Error('trail must name the audit trail file');
    this.opts = opts;
    this.threshold = threshold;
    this.timeoutMs = timeout * 1000;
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
    const tools2 = [...this.tools.values()];
    if (tools2.some((t) => t.spec.needsApproval)) {
      if (!opts.approve || !opts.approvers || Object.keys(opts.approvers).length === 0) {
        throw new Error(
          'a tool needs approval: give approve (asks a person) and approvers (the DIDs and keys of the people who may approve)',
        );
      }
      if (threshold > Object.keys(opts.approvers).length) throw new Error('threshold is more than the number of approvers');
    }
    for (const t of tools2) {
      if (t.spec.position === undefined && !opts.where) {
        throw new Error(`${t.name} names no point to move to, so give where (the robot's position [x, y, z] in meters)`);
      }
    }
  }

  /**
   * Check one function call and run it when it is allowed. Resolves to
   * `{output}` when the tool ran, `{error}` when it was refused (the
   * hardware was not called) or failed.
   */
  async call(name: unknown, args?: unknown, callId?: string): Promise<FunctionResponseBody> {
    const cid = typeof callId === 'string' && callId ? callId : crypto.randomBytes(8).toString('hex');
    const tool = typeof name === 'string' ? this.tools.get(name) : undefined;
    let [decision, checked] = await this.decide(tool, name, args, cid);
    try {
      this.record(decision, checked ?? args);
    } catch {
      if (decision.decision !== 'refused') {
        decision = this.refuse(decision.tool, cid, 'not_recorded');
      }
      return { error: decision.words };
    }
    if (decision.decision === 'refused' || !tool || !checked) return { error: decision.words };
    try {
      return { output: await tool.run(checked) };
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
    }
  }

  /**
   * Answer one Live API tool call message (`LiveServerToolCall`, or a single
   * `FunctionCall`). Each call is checked and run in order; the answer is the
   * `functionResponses` list to send back.
   */
  async respond(toolCall: unknown): Promise<Array<{ id?: string; name?: string; response: FunctionResponseBody }>> {
    const calls = isObj(toolCall) && Array.isArray(toolCall.functionCalls) ? toolCall.functionCalls : [toolCall];
    const out = [];
    for (const fc of calls) {
      const call = isObj(fc) ? fc : {};
      const id = typeof call.id === 'string' ? call.id : undefined;
      const name = typeof call.name === 'string' ? call.name : undefined;
      const response = await this.call(name, call.args, id);
      out.push({ ...(id !== undefined ? { id } : {}), ...(name !== undefined ? { name } : {}), response });
    }
    return out;
  }

  /** The whole audit trail, signed by the robot (a `VouchAuditTrailExport`). */
  async signedRecord(): Promise<Obj> {
    const robot = this.opts.robot as unknown as { seed(): Promise<string>; verificationMethodId(): string };
    const answer = this.trail.signedExport({
      did: this.robotDid,
      verificationMethod: robot.verificationMethodId(),
      created: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      seed: await robot.seed(),
    });
    const doc = answer.document;
    return (typeof doc === 'string' ? JSON.parse(doc) : doc) as Obj;
  }

  // -- the checks ---------------------------------------------------------------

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

  private now(): Date {
    return this.opts.clock ? this.opts.clock() : new Date();
  }

  private async decide(tool: Tool | undefined, name: unknown, args: unknown, cid: string): Promise<[RobotDecision, Obj | undefined]> {
    const shown = typeof name === 'string' && name ? name : 'a tool';
    if (!tool) return [this.refuse(shown, cid, 'unknown_tool'), undefined];
    let checked: Obj;
    try {
      checked = this.readArguments(tool, args);
    } catch (e) {
      if (!(e instanceof ArgumentProblem)) throw e;
      return [this.refuse(tool.name, cid, 'bad_arguments', e.message), undefined];
    }
    const code = await this.checkToolGrant(tool.name, checked);
    if (code) return [this.refuse(tool.name, cid, code), checked];
    const refused = this.checkArea(tool, checked, cid);
    if (refused) return [refused, checked];
    if (tool.spec.needsApproval) return [await this.askApproval(tool, checked, cid), checked];
    return [{ tool: tool.name, decision: 'allowed', reasons: [], words: '', approvers: [], callId: cid }, checked];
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
      out[p] = tool.defaults[p];
    }
    return out;
  }

  private resource(): string | undefined {
    const intent = ((this.opts.grant.toolGrant as Obj).credentialSubject as Obj | undefined)?.intent;
    const res = isObj(intent) ? intent.resource : undefined;
    return typeof res === 'string' ? res : undefined;
  }

  /** Sign this call under the tool grant, then verify it in the core. */
  private async checkToolGrant(tool: string, args: Obj): Promise<string | undefined> {
    const resource = this.resource();
    if (resource === undefined) return 'grant_not_verified';
    let credential: VouchCredential;
    try {
      credential = await this.opts.robot.sign({
        intent: { action: tool, target: this.robotDid, resource, argumentsSha256: argumentsDigest(args) } as never,
        parentCredential: this.opts.grant.toolGrant as never,
      });
    } catch (e) {
      const text = e instanceof Error ? e.message : String(e);
      return text.includes("'action'") ? 'tool_not_granted' : 'grant_not_verified';
    }
    const result = await verify(credential, undefined, {
      trustedRoot: this.opts.trust as never,
      allowDidResolution: false,
      replayStore: false,
      checkStatus: false,
      now: this.now(),
    });
    return result.isValid === true ? undefined : 'grant_not_verified';
  }

  private point(tool: Tool, args: Obj): unknown[] | undefined {
    if (tool.spec.position) return tool.spec.position.map((n) => args[n]);
    if (!this.opts.where) return undefined;
    try {
      return [...this.opts.where()];
    } catch {
      return undefined;
    }
  }

  private physical(tool: Tool, args: Obj, key: 'force' | 'speed'): number | undefined {
    const v = tool.spec[key];
    const value = typeof v === 'string' ? args[v] : v;
    return value as number | undefined;
  }

  private checkArea(tool: Tool, args: Obj, cid: string): RobotDecision | undefined {
    const subject = verifyGeoscopedGrant(this.opts.grant.areaGrant as Obj, this.opts.trust as never, undefined, this.now());
    if (!isObj(subject) || subject.id !== this.robotDid) return this.refuse(tool.name, cid, 'area_not_verified');
    const point = this.point(tool, args);
    if (!point || point.length !== 3 || !point.every(finite) || !geoscopePermits(subject, point as [number, number, number])) {
      return this.refuse(tool.name, cid, 'outside_area');
    }
    const scope = subject.physicalScope;
    if (scope === undefined || scope === null) return undefined;
    const near = this.opts.nearHumans ? this.opts.nearHumans() : undefined;
    let zone = tool.spec.zone ? args[tool.spec.zone] : undefined;
    if (zone === undefined && this.opts.zone) zone = this.opts.zone();
    const now = this.now();
    const hm = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
    const action: Obj = {
      forceN: this.physical(tool, args, 'force'),
      speedMps: this.physical(tool, args, 'speed'),
      nearHumans: typeof near === 'boolean' ? near : undefined,
      zone,
      timeHm: hm,
    };
    for (const k of Object.keys(action)) if (action[k] === undefined) delete action[k];
    const result = checkPhysicalAction(scope as Obj, action as never);
    if (!result.ok) {
      const reasons = [...result.reasons];
      return this.refuse(tool.name, cid, 'over_limits', reasons.join('; '), ['over_limits', ...reasons]);
    }
    return undefined;
  }

  private async askApproval(tool: Tool, args: Obj, cid: string): Promise<RobotDecision> {
    const request: RobotApprovalRequest = {
      tool: tool.name,
      arguments: { ...args },
      actionId: `urn:vouch:robot-call:${crypto.randomBytes(32).toString('hex')}`,
      robotDid: this.robotDid,
    };
    let timer: NodeJS.Timeout | undefined;
    const late = new Promise<undefined>((resolve) => {
      timer = setTimeout(() => resolve(undefined), this.timeoutMs);
    });
    let answer: unknown;
    try {
      answer = await Promise.race([Promise.resolve().then(() => this.opts.approve!(request)), late]);
    } catch {
      answer = undefined;
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (answer === undefined || answer === null) return this.refuse(tool.name, cid, 'no_approval');
    const approvals = isObj(answer) ? [answer] : answer;
    if (!Array.isArray(approvals) || approvals.length === 0) return this.refuse(tool.name, cid, 'no_approval');
    if (this.usedActions.has(request.actionId)) return this.refuse(tool.name, cid, 'approval_not_valid');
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
      });
    } catch {
      ok = false;
    }
    if (!ok) return this.refuse(tool.name, cid, 'approval_not_valid');
    this.usedActions.add(request.actionId);
    return { tool: tool.name, decision: 'approved', reasons: [], words: '', approvers: [...who], callId: cid };
  }

  private record(decision: RobotDecision, args: unknown): void {
    let shown: string;
    try {
      shown = JSON.stringify(sortKeys(args) ?? null);
    } catch {
      shown = String(args);
    }
    const metadata: Obj = { callId: decision.callId, arguments: shown, reasons: decision.reasons };
    if (decision.words) metadata.why = decision.words;
    if (decision.approvers.length) metadata.approvers = decision.approvers;
    this.trail.append({
      action: decision.tool,
      actor: this.robotDid,
      resource: this.resource(),
      decision: decision.decision,
      metadata,
    });
  }
}

/**
 * The SHA-256 (hex) of the call's arguments as sorted JSON. The signed call
 * names its arguments by this digest, so any number the model sends can be
 * signed.
 */
function argumentsDigest(args: Obj): string {
  return crypto.createHash('sha256').update(JSON.stringify(sortKeys(args)), 'utf8').digest('hex');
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
 * `respond(toolCall)` for the Live API and `signedRecord()`.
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
  /** Default: `robot/<robot DID>`. */
  resource?: string;
  /** Default: a fresh UUID URN. */
  grantId?: string;
}

/**
 * Issue a robot's grant for Gemini Robotics tools, signed by `operator`: a
 * delegation grant naming the tools (`toolGrant`) and a geoscoped grant with
 * the work area and limits (`areaGrant`), both for the robot's DID.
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
  const toolGrant = await operator.sign({
    intent: {
      action: names.length > 1 ? names : names[0],
      target: opts.robot,
      resource: opts.resource ?? `robot/${opts.robot}`,
      delegatee: opts.robot,
    } as never,
    validSeconds: opts.validSeconds,
  });
  const areaGrant = await buildGeoscopedGrant(operator, {
    holderDid: opts.robot,
    grantId: opts.grantId ?? `urn:uuid:${crypto.randomUUID()}`,
    region: opts.area,
    validSeconds: opts.validSeconds,
    physicalScope: opts.limits,
  });
  return { type: ROBOT_GRANT_TYPE, toolGrant, areaGrant };
}
