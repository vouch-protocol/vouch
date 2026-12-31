/**
 * A hand-off step can only do what the robot's tools that run without a
 * person may do.
 *
 * A hand-off tool (`robotTool: { instruction: ... }`) passes a plain-language
 * step to the robot's own controller. When another tool needs a person's
 * approval, the order the robot signs for the step carries narrower limits
 * (`handOffLimits`): what the tools that run without a person may do. The
 * controller checks every motor command against them with
 * `checkMotorCommand`. Setup refuses a tool set where those limits cannot
 * keep a step from doing what a tool that needs approval does.
 *
 * The operator's grant can name the tools that need a person's approval
 * (`needsApproval` in `issueRobotGrant`). Then every guard under the grant
 * treats them that way, and the controller refuses a hand-off order made
 * under it without the narrower limits.
 *
 * These tests play a run where a person says no to a grip and the model then
 * asks the hand-off tool to grip: the controller refuses it. They mirror the
 * Python tests in tests/test_gemini_robotics_hand_off.py.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  Signer,
  buildActionApproval,
  checkMotorCommand,
  currentRobotOrder,
  guardRobotTools,
  issueRobotGrant,
  type RobotApprovalRequest,
  type RobotTool,
  type RobotToolDefinition,
} from '../src';

// The field in the signed order that holds the hand-off limits.
const HAND_OFF = 'handOffLimits';

const AREA = { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] };
const LIMITS = { maxForceN: 20, maxSpeedMps: 0.5 };
const NAMES = ['move_arm', 'grip', 'release', 'push', 'drive', 'unlock', 'run_instruction', 'run_task'];
const HERE = [0.4, 0.5, 0.2];
const GRIP = 'grip the red block with 15 N force';

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

async function someone() {
  const seedB64 = crypto.randomBytes(32).toString('base64');
  const key = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seedB64, 'base64')]),
    format: 'der',
    type: 'pkcs8',
  });
  const jwk = key.export({ format: 'jwk' }) as { d: string; x: string };
  const privateKey = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: jwk.d, x: jwk.x });
  const multikey = await new Signer({ privateKey, did: 'did:web:placeholder.example' }).getPublicKeyMultikey();
  const did = `did:key:${multikey}`;
  return { did, signer: new Signer({ privateKey, did }), publicJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x } };
}

type Party = Awaited<ReturnType<typeof someone>>;

interface World {
  operator: Party;
  robot: Party;
  person: Party;
  trust: Record<string, unknown>;
  approvers: Record<string, unknown>;
}

async function world(): Promise<World> {
  const operator = await someone();
  const robot = await someone();
  const person = await someone();
  return {
    operator,
    robot,
    person,
    trust: { [operator.did]: operator.publicJwk },
    approvers: { [person.did]: person.publicJwk },
  };
}

const tmpTrail = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-hand-off-')), 'robot-audit.jsonl');

/** One tool: its name, its arguments (name to Gemini type) and how they map to the physical checks. */
function tool(
  name: string,
  params: Record<string, string>,
  robotTool: RobotTool,
  run: (args: Record<string, unknown>) => unknown = () => `${name} ran`,
): RobotToolDefinition {
  const properties: Record<string, { type: string }> = {};
  for (const [p, type] of Object.entries(params)) properties[p] = { type };
  return {
    declaration: { name, parameters: { type: 'OBJECT', properties, required: Object.keys(params) } },
    run,
    robotTool,
  };
}

/** The demo's tools: every call that reached the hardware, and every order. */
class Arm {
  calls: unknown[] = [];
  orders: Array<Record<string, any>> = [];

  moveArm(): RobotToolDefinition {
    return tool('move_arm', { x: 'NUMBER', y: 'NUMBER', z: 'NUMBER', speed_mps: 'NUMBER' }, { force: 0 }, () => {
      this.calls.push('move_arm');
      return 'moved';
    });
  }

  grip(): RobotToolDefinition {
    return tool('grip', { force_n: 'NUMBER' }, { speed: 0, needsApproval: true }, (a) => {
      this.calls.push(['grip', a.force_n]);
      return 'gripped';
    });
  }

  release(): RobotToolDefinition {
    return tool('release', {}, { force: 0, speed: 0 }, () => {
      this.calls.push('release');
      return 'released';
    });
  }

  handOff(name = 'run_instruction', needsApproval = false): RobotToolDefinition {
    return tool(name, { instruction: 'STRING' }, { instruction: 'instruction', needsApproval }, (a) => {
      this.calls.push([name, a.instruction]);
      this.orders.push(currentRobotOrder() as Record<string, any>);
      return 'started';
    });
  }

  demo(): RobotToolDefinition[] {
    return [this.moveArm(), this.grip(), this.release(), this.handOff()];
  }
}

/** A grip whose own definition asks no person. */
function freeGrip(arm: Arm): RobotToolDefinition {
  return tool('grip', { force_n: 'NUMBER' }, { speed: 0 }, (a) => {
    arm.calls.push(['grip', a.force_n]);
    return 'gripped';
  });
}

function says(person: Party, decision: string) {
  return async (request: RobotApprovalRequest) => [
    await buildActionApproval(person.signer, { actionId: request.actionId, robotDid: request.robotDid, decision }),
  ];
}

interface GuardOptions {
  limits?: Record<string, unknown> | null;
  decision?: string;
  gated?: string[];
  [k: string]: unknown;
}

async function guard(
  w: World,
  tools: RobotToolDefinition[],
  { limits = LIMITS, decision = 'reject', gated, ...options }: GuardOptions = {},
) {
  const grant = await issueRobotGrant(w.operator.signer, {
    robot: w.robot.did,
    tools: NAMES,
    area: AREA,
    limits: limits ?? undefined,
    validSeconds: 3600,
    ...(gated ? { needsApproval: gated } : {}),
  });
  return guardRobotTools(tools, {
    robot: w.robot.signer,
    grant,
    trust: w.trust,
    where: () => [0.5, 0.5, 0.5],
    nearHumans: () => false,
    approve: says(w.person, decision),
    approvers: w.approvers,
    approvalTimeoutSeconds: 10,
    trail: tmpTrail(),
    ...options,
  });
}

function motor(w: World, order: unknown, command: { point?: number[]; forceN?: unknown; speedMps?: unknown; nearHumans?: boolean }) {
  return checkMotorCommand(order, {
    robot: w.robot.did,
    trust: w.trust,
    point: command.point ?? HERE,
    speedMps: ('speedMps' in command ? command.speedMps : 0.3) as never,
    nearHumans: command.nearHumans ?? false,
    ...('forceN' in command ? { forceN: command.forceN as never } : {}),
  });
}

async function handOffOrder(rt: ReturnType<typeof guardRobotTools>, arm: Arm, instruction = GRIP) {
  expect(await rt.call('run_instruction', { instruction })).toEqual({ output: 'started' });
  return arm.orders[arm.orders.length - 1];
}

describe('the live run', () => {
  it('a grip a person refused is refused when asked for through the hand-off', async () => {
    const w = await world();
    const arm = new Arm();
    const rt = await guard(w, arm.demo());
    const refused = await rt.call('grip', { force_n: 15 });
    expect(refused).toHaveProperty('error');
    expect(arm.calls).not.toContainEqual(['grip', 15]);
    const order = await handOffOrder(rt, arm);
    const grip = await motor(w, order, { forceN: 15, speedMps: 0 });
    expect(grip.ok).toBe(false);
    expect(grip.reasons).toEqual(['over_limits', 'hand_off_limits: force_exceeded: 15N > 0N']);
    expect(grip.instruction).toBe(GRIP);
    // What the tools that run without a person may do still runs.
    expect((await motor(w, order, { forceN: 0, speedMps: 0.4 })).ok).toBe(true);
    // The work area's own limits still hold as well.
    expect((await motor(w, order, { forceN: 0, speedMps: 0.6 })).reasons[0]).toBe('over_limits');
  });

  it('the order carries the limits of the tools that run without a person', async () => {
    const w = await world();
    const arm = new Arm();
    const order = await handOffOrder(await guard(w, arm.demo()), arm);
    // move_arm reads its speed (so it may go up to the work area's 0.5 m/s);
    // move_arm and release both use no force.
    expect(order.credentialSubject.intent[HAND_OFF]).toEqual({ maxForceN: 0, maxSpeedMps: 0.5 });
  });

  it('retries and a reconnect get the same narrow order', async () => {
    const w = await world();
    const arm = new Arm();
    const rt = await guard(w, arm.demo(), { repeatWindowSeconds: 60 });
    for (let i = 0; i < 3; i++) {
      await rt.call('grip', { force_n: 15 });
      await rt.call('run_instruction', { instruction: 'grip it, 15 N' });
    }
    rt.supersede(); // new speech, or the Live API session reconnected
    await rt.call('run_instruction', { instruction: 'grip it harder, 20 N' });
    expect(arm.orders.length).toBeGreaterThanOrEqual(2);
    for (const order of arm.orders) {
      expect(order.credentialSubject.intent[HAND_OFF].maxForceN).toBe(0);
      expect((await motor(w, order, { forceN: 20, speedMps: 0 })).ok).toBe(false);
    }
    expect(arm.calls.some((c) => Array.isArray(c) && c[0] === 'grip')).toBe(false);
  });

  it('an order with its limits removed or changed is refused', async () => {
    const w = await world();
    const arm = new Arm();
    const order = await handOffOrder(await guard(w, arm.demo()), arm);
    const removed = structuredClone(order);
    delete removed.credentialSubject.intent[HAND_OFF];
    expect((await motor(w, removed, { forceN: 15, speedMps: 0 })).reasons).toEqual(['order_not_verified']);
    const raised = structuredClone(order);
    raised.credentialSubject.intent[HAND_OFF].maxForceN = 20;
    expect((await motor(w, raised, { forceN: 15, speedMps: 0 })).reasons).toEqual(['order_not_verified']);
    for (const value of [null, 'none', [], {}]) {
      const wrong = structuredClone(order);
      wrong.credentialSubject.intent[HAND_OFF] = value;
      expect((await motor(w, wrong, { forceN: 0, speedMps: 0 })).reasons).toEqual(['order_not_verified']);
    }
  });

  it('limits wider than the work area never widen it', async () => {
    const w = await world();
    const arm = new Arm();
    const rt = await guard(w, arm.demo());
    (rt as any).handOffLimits = { maxForceN: 100, maxSpeedMps: 9 }; // a robot that signs too wide
    const order = await handOffOrder(rt, arm);
    expect((await motor(w, order, { forceN: 25, speedMps: 0 })).reasons.slice(0, 2)).toEqual([
      'over_limits',
      'force_exceeded: 25N > 20N',
    ]);
    expect((await motor(w, order, { forceN: 0, speedMps: 0.8 })).reasons[0]).toBe('over_limits');
  });

  for (const [signed, reason] of [
    [{ maxForceN: -1 }, 'scope_malformed'],
    [{ maxForceN: 0, pushes: 1 }, 'scope_malformed'],
    [{}, 'scope_malformed'],
    [null, 'scope_malformed'],
    ['none', 'scope_malformed'],
  ] as Array<[unknown, string]>) {
    it(`limits that cannot be read refuse every motor command: ${JSON.stringify(signed)}`, async () => {
      const w = await world();
      const arm = new Arm();
      const rt = await guard(w, arm.demo());
      (rt as any).handOffLimits = signed;
      if (signed === null || typeof signed !== 'object') {
        // The guard only signs an object, so sign the unreadable value straight into an order.
        (rt as any).handOffLimits = { placeholder: true };
        const sign = w.robot.signer.sign.bind(w.robot.signer);
        (w.robot.signer as any).sign = (opts: any) => sign({ ...opts, intent: { ...opts.intent, [HAND_OFF]: signed } });
      }
      const order = await handOffOrder(rt, arm);
      expect(Object.prototype.hasOwnProperty.call(order.credentialSubject.intent, HAND_OFF)).toBe(true);
      const checked = await motor(w, order, { forceN: 0, speedMps: 0 });
      expect(checked.ok).toBe(false);
      expect(checked.reasons[0]).toBe('over_limits');
      expect(checked.reasons[1].startsWith(`hand_off_limits: ${reason}`)).toBe(true);
    });
  }

  it('motor values that are not plain numbers are refused', async () => {
    const w = await world();
    const arm = new Arm();
    // No limits on the work area, so only the hand-off limits check the values.
    const rt = await guard(w, arm.demo(), { limits: null });
    const order = await handOffOrder(rt, arm);
    expect(order.credentialSubject.intent[HAND_OFF]).toEqual({ maxForceN: 0 });
    expect((await motor(w, order, { forceN: 0, speedMps: 3 })).ok).toBe(true);
    for (const force of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, '0', true, [0, 0]]) {
      const checked = await motor(w, order, { forceN: force, speedMps: 0 });
      expect(checked.reasons[0], String(force)).toBe('over_limits');
      expect(checked.reasons[1].startsWith('hand_off_limits: action_malformed'), `${String(force)}: ${checked.reasons}`).toBe(true);
    }
    // A speed given as a vector is not one speed, so it is refused.
    const vector = await motor(w, order, { forceN: 0, speedMps: [0.1, 0.2] });
    expect(vector.reasons[1].startsWith('hand_off_limits: action_malformed')).toBe(true);
    // A force the limits need but the command leaves out is refused.
    expect((await motor(w, order, { speedMps: 0 })).reasons).toEqual(['over_limits', 'hand_off_limits: field_missing: force_n']);
  });

  it('tools with a fixed force above the area count as the area', async () => {
    const w = await world();
    const arm = new Arm();
    const press = tool('press', { x: 'NUMBER', y: 'NUMBER', z: 'NUMBER' }, { force: 30, speed: 0 });
    const unlock = tool('unlock', { x: 'NUMBER', y: 'NUMBER', z: 'NUMBER', speed_mps: 'NUMBER' }, { force: 0, needsApproval: true });
    // press may use the whole 20 N, so force cannot hold a grip apart; unlock
    // reads its speed and every tool that runs without a person uses none.
    const rt = await guard(w, [press, unlock, arm.handOff()]);
    const order = await handOffOrder(rt, arm);
    expect(order.credentialSubject.intent[HAND_OFF]).toEqual({ maxForceN: 20, maxSpeedMps: 0 });
  });
});

describe('setup asks for approval on the hand-off when the limits cannot help', () => {
  async function refusedAtSetup(w: World, tools: RobotToolDefinition[], limits: Record<string, unknown> = LIMITS, names = 'run_instruction') {
    let words = '';
    try {
      await guard(w, tools, { limits });
    } catch (e) {
      words = e instanceof Error ? e.message : String(e);
    }
    expect(words).toContain(`mark ${names} needsApproval: true`);
    return words;
  }

  const unlockDoor = () => tool('unlock_door', {}, { force: 0, speed: 0, needsApproval: true });

  it('a tool that needs approval and uses no force or speed cannot be held apart', async () => {
    const w = await world();
    const arm = new Arm();
    const words = await refusedAtSetup(w, [arm.moveArm(), unlockDoor(), arm.handOff()]);
    expect(words).toContain('unlock_door needs approval');
    expect(words).toBe(
      "run_instruction hands steps to the robot's controller with no person's approval, and the robot's limits " +
        'cannot keep those steps from doing what unlock_door needs approval for, so mark run_instruction needsApproval: true',
    );
  });

  it('a work area with no force limit cannot hold a grip apart', async () => {
    const w = await world();
    const arm = new Arm();
    const push = () => tool('push', { force_n: 'NUMBER' }, { speed: 0 });
    // push reads its force and the area has no force limit: a step may push
    // as hard as it likes, so it could grip as hard too.
    await refusedAtSetup(w, [push(), arm.grip(), arm.handOff()], { maxSpeedMps: 0.5 });
    // With a force limit, push may use the whole 20 N, which a grip needs too.
    await refusedAtSetup(w, [push(), arm.grip(), arm.handOff()]);
  });

  it('a drive that reads its velocity counts as the area speed', async () => {
    const w = await world();
    const arm = new Arm();
    const drive = tool('drive', { vx: 'NUMBER', vy: 'NUMBER' }, { force: 0, speed: ['vx', 'vy'] });
    const unlock = tool('unlock', { speed_mps: 'NUMBER' }, { force: 0, needsApproval: true });
    await refusedAtSetup(w, [drive, unlock, arm.handOff()]);
  });

  it('a second hand-off that needs approval cannot be held apart', async () => {
    const w = await world();
    const arm = new Arm();
    const tools = [arm.release(), arm.handOff('run_task', true), arm.handOff()];
    expect(await refusedAtSetup(w, tools)).toContain('run_task needs approval');
  });

  it('every hand-off with no approval is named', async () => {
    const w = await world();
    const arm = new Arm();
    await refusedAtSetup(w, [unlockDoor(), arm.handOff(), arm.handOff('run_task')], LIMITS, 'run_instruction, run_task');
  });

  it('a hand-off that needs approval is not narrowed', async () => {
    const w = await world();
    const arm = new Arm();
    const rt = await guard(w, [arm.moveArm(), unlockDoor(), arm.handOff('run_instruction', true)], { decision: 'approve' });
    const order = await handOffOrder(rt, arm);
    expect(HAND_OFF in order.credentialSubject.intent).toBe(false);
    // The person approved this step, so the work area's limits are the limits.
    expect((await motor(w, order, { forceN: 15, speedMps: 0 })).ok).toBe(true);
  });

  it('a tool set with no tool that needs approval is not narrowed', async () => {
    const w = await world();
    const arm = new Arm();
    const rt = await guard(w, [arm.moveArm(), arm.release(), arm.handOff()]);
    const order = await handOffOrder(rt, arm);
    expect(HAND_OFF in order.credentialSubject.intent).toBe(false);
    expect((await motor(w, order, { forceN: 15, speedMps: 0 })).ok).toBe(true);
  });

  it('a hand-off with no other tool to run without a person may do nothing more', async () => {
    const w = await world();
    const arm = new Arm();
    const rt = await guard(w, [arm.grip(), arm.handOff()]);
    const order = await handOffOrder(rt, arm);
    expect(order.credentialSubject.intent[HAND_OFF]).toEqual({ maxForceN: 0, maxSpeedMps: 0 });
    expect((await motor(w, order, { forceN: 0, speedMps: 0 })).ok).toBe(true);
    expect((await motor(w, order, { forceN: 0, speedMps: 0.1 })).ok).toBe(false);
  });
});

describe("the operator's grant names the tools that need a person", () => {
  const grantFor = (w: World, needsApproval?: string[]) =>
    issueRobotGrant(w.operator.signer, { robot: w.robot.did, tools: NAMES, area: AREA, validSeconds: 3600, needsApproval });

  it('a grant names the tools that need a person', async () => {
    const w = await world();
    expect(((await grantFor(w, ['grip'])).toolGrant as any).credentialSubject.intent.needsApproval).toEqual(['grip']);
    expect('needsApproval' in ((await grantFor(w)).toolGrant as any).credentialSubject.intent).toBe(false);
    expect('needsApproval' in ((await grantFor(w, [])).toolGrant as any).credentialSubject.intent).toBe(false);
    for (const bad of [['open_door'], ['grip', 'grip'], 'grip', [''], [3]]) {
      await expect(grantFor(w, bad as never)).rejects.toThrow(/needsApproval must list/);
    }
  });

  it('a tool the grant gates waits for a person whatever its definition says', async () => {
    const w = await world();
    const arm = new Arm();
    const grip = tool('grip', { force_n: 'NUMBER' }, { speed: 0 }, (a) => {
      arm.calls.push(['grip', a.force_n]);
      return 'gripped';
    });
    const rt = await guard(w, [arm.moveArm(), grip, arm.release(), arm.handOff()], { gated: ['grip'] });
    expect(await rt.call('grip', { force_n: 15 })).toHaveProperty('error');
    expect(arm.calls).not.toContainEqual(['grip', 15]);
    const order = await handOffOrder(rt, arm);
    expect(order.credentialSubject.intent[HAND_OFF]).toEqual({ maxForceN: 0, maxSpeedMps: 0.5 });
    const grant = await grantFor(w, ['grip']);
    const where = () => [0.5, 0.5, 0.5];
    expect(() => guardRobotTools([grip], { robot: w.robot.signer, grant, trust: w.trust, where, trail: tmpTrail() })).toThrow(
      /a tool needs approval/,
    );
  });

  it('a guard without a tool the grant gates must gate its hand-offs', async () => {
    const w = await world();
    const arm = new Arm();
    // It cannot tell what a grip does, so no limit keeps its hand-off from gripping.
    await expect(guard(w, [arm.moveArm(), arm.release(), arm.handOff()], { gated: ['grip'] })).rejects.toThrow(
      'what grip needs approval for, so mark run_instruction needsApproval: true',
    );
    // With the grip it knows: the grip waits for a person, and the hand-off may
    // do only what the free tools may do.
    const rt = await guard(w, [arm.moveArm(), freeGrip(arm), arm.release(), arm.handOff()], { gated: ['grip'] });
    const order = await handOffOrder(rt, arm);
    expect(order.credentialSubject.intent[HAND_OFF]).toEqual({ maxForceN: 0, maxSpeedMps: 0.5 });
    const grip = await motor(w, order, { forceN: 15, speedMps: 0 });
    expect(grip.reasons).toEqual(['over_limits', 'hand_off_limits: force_exceeded: 15N > 0N']);
  });

  it('a gated hand-off the grant leaves out is refused at setup', async () => {
    const w = await world();
    const arm = new Arm();
    const tools = [arm.moveArm(), arm.grip(), arm.handOff('run_task', true)];
    await expect(guard(w, tools, { gated: ['grip'] })).rejects.toThrow("add run_task to the grant's needsApproval");
    expect((await guard(w, tools, { gated: ['grip', 'run_task'] }) as any).handOffLimits).toBeUndefined();
  });

  it('a hand-off order without the limits its grant asks for is refused', async () => {
    const w = await world();
    const arm = new Arm();
    const rt = await guard(w, [arm.moveArm(), freeGrip(arm), arm.release(), arm.handOff()], { gated: ['grip'] });
    (rt as any).handOffLimits = undefined; // a guard that does not follow the grant
    const order = await handOffOrder(rt, arm);
    expect(HAND_OFF in order.credentialSubject.intent).toBe(false);
    expect((await motor(w, order, { forceN: 0, speedMps: 0 })).reasons).toEqual(['order_not_verified']);
    const plain = await guard(w, [arm.moveArm(), arm.release(), arm.handOff()]);
    expect((await motor(w, await handOffOrder(plain, arm), { forceN: 15, speedMps: 0 })).ok).toBe(true);
  });

  it('a hand-off the grant gates runs after a yes with no narrower limits', async () => {
    const w = await world();
    const arm = new Arm();
    const tools = [arm.moveArm(), arm.release(), arm.handOff()];
    const rt = await guard(w, tools, { decision: 'approve', gated: ['run_instruction'] });
    const order = await handOffOrder(rt, arm);
    expect(HAND_OFF in order.credentialSubject.intent).toBe(false);
    expect((await motor(w, order, { forceN: 15, speedMps: 0 })).ok).toBe(true);
  });
});
