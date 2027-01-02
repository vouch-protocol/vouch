/**
 * Gemini Robotics-ER 2 tool calls: every call is checked before the robot
 * moves. Plays the shared vectors (test-vectors/gemini-robotics), which the
 * Python guard plays too, and tries the calls a robot must refuse.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  AuditTrail,
  MemoryReplayStore,
  Signer,
  buildActionApproval,
  buildRelease,
  buildKillswitchCredential,
  checkMotorCommand,
  currentRobotOrder,
  guardRobotTools,
  issueRobotGrant,
  robotPeerMessage,
  robotRefusalWords,
  verifyExport,
  type RobotApprovalRequest,
  type RobotToolDefinition,
} from '../src';
import { roboticsCall, ruleCall } from '../src/core';
import { canonicalizeToString } from '../src/jcs';
import { peerTime } from '../src/integrations/gemini-robotics';
import { withRealDefaults } from './pq-defaults-helper';

const VECTOR = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../../test-vectors/gemini-robotics/vector.json'), 'utf8'),
);

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function party(seedB64: string, did: string, mldsa?: { mldsaPublicKey: string; mldsaSecretKey: string }) {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seedB64, 'base64')]),
    format: 'der',
    type: 'pkcs8',
  });
  const jwk = key.export({ format: 'jwk' }) as { d: string; x: string };
  const mldsaKey = mldsa && {
    publicKey: new Uint8Array(Buffer.from(mldsa.mldsaPublicKey, 'base64')),
    secretKey: new Uint8Array(Buffer.from(mldsa.mldsaSecretKey, 'base64')),
  };
  const signer = new Signer({ privateKey: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: jwk.d, x: jwk.x }), did, mldsaKey });
  return {
    did,
    signer,
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
    /** Both public keys, as the vector's guard pins them. */
    pin: () => ({ ed25519: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, mldsa: signer.publicKeyMLDSAMultikey() }),
  };
}

const tmpTrail = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-')), 'robot-audit.jsonl');

/** The vector's tools as guarded tools. Each run is kept in `ran`, and the order it ran under (if any) in `orders`. */
function toolsFrom(specs: any[], ran: Array<[string, Record<string, unknown>]>, orders: unknown[] = []): RobotToolDefinition[] {
  return specs.map((spec) => {
    const defaults = spec.defaults ?? {};
    const properties: Record<string, any> = {};
    for (const [p, kind] of Object.entries(spec.parameters)) {
      properties[p] = { type: String(kind).toUpperCase(), ...(p in defaults ? { default: defaults[p] } : {}) };
    }
    const rt = spec.robotTool;
    return {
      declaration: {
        name: spec.name,
        parameters: {
          type: 'OBJECT',
          properties,
          required: Object.keys(spec.parameters).filter((p) => !(p in defaults)),
        },
      },
      run: (args: Record<string, unknown>) => {
        ran.push([spec.name, args]);
        orders.push(currentRobotOrder());
        return `${spec.name} ran`;
      },
      robotTool: {
        position: rt.position,
        force: rt.force,
        speed: rt.speed,
        needsApproval: rt.needsApproval ?? false,
        imagePoints: rt.imagePoints ?? false,
        instruction: rt.instruction,
      },
    };
  });
}

async function play(c: any) {
  const p = VECTOR.parties;
  const operator = party(p.operator.seed, p.operator.did, p.operator);
  const robot = party(p.robot.seed, p.robot.did, p.robot);
  const person = party(p.person.seed, p.person.did, p.person);
  const stranger = party(p.stranger.seed, p.stranger.did, p.stranger);
  const ran: Array<[string, Record<string, unknown>]> = [];
  const orders: unknown[] = [];
  let mode = '';
  let kept: unknown[] = [];
  const approve = async (request: RobotApprovalRequest) => {
    if (mode === 'none') return undefined;
    if (mode === 'supersede') rt.supersede(); // new text or speech came while the person was deciding
    if (mode === 'repeat') return [...kept];
    const who = mode === 'stranger' ? stranger : person;
    const made = [
      await buildActionApproval(who.signer, {
        actionId: request.actionId + (mode === 'otherCall' ? '-other' : ''),
        robotDid: mode === 'otherRobot' ? 'did:web:other-robot.example' : request.robotDid,
        decision: mode === 'reject' ? 'reject' : 'approve',
      }),
    ];
    kept = made;
    return made;
  };
  const near = 'nearHumans' in c ? c.nearHumans : false;
  const file = tmpTrail();
  // The vector's credentials carry both proofs, and the guard checks both.
  const trust = { [operator.did]: operator.pin() };
  const options: Record<string, unknown> = {};
  if ('stops' in c) {
    const stops = c.stops.map((n: string) => VECTOR.stops[n]);
    Object.assign(options, { stops: () => stops, stopAuthorities: trust, fleet: c.fleet });
  }
  if ('heartbeat' in c) options.heartbeat = () => VECTOR.heartbeats[c.heartbeat];
  if ('statusList' in c) options.statusLists = () => VECTOR.statusLists[c.statusList];
  if ('resolve' in c) {
    const said = c.resolve;
    options.resolve = () =>
      said === 'nan'
        ? { point: [Number.NaN, 0.5, 0.5] }
        : said;
  }
  if ('repeatWindow' in c) options.repeatWindowSeconds = c.repeatWindow;
  const rt = guardRobotTools(toolsFrom(VECTOR.tools, ran, orders), {
    robot: robot.signer,
    grant: VECTOR.grants[c.grant ?? 'main'],
    trust,
    where: () => c.where ?? [0.5, 0.5, 0.5],
    nearHumans: () => (near === null ? undefined : near),
    approve,
    approvers: { [person.did]: person.pin() },
    approvalTimeoutSeconds: 10,
    trail: file,
    ...options,
  });
  const out = [];
  for (const s of c.steps) {
    mode = s.approval ?? '';
    const before = ran.length;
    const response: any = await rt.call(s.call.name, structuredClone(s.call.args), s.call.id);
    const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
    const entry = JSON.parse(lines[lines.length - 1]);
    if (entry.decision === 'already_done') {
      // The time of the first run is the only part that changes from run to run.
      response.output.repeat = response.output.repeat.replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ/, '<time>');
    }
    const answer: Record<string, unknown> = {
      decision: entry.decision,
      reasons: entry.metadata.reasons,
      response,
      hardwareCalled: ran.length > before,
    };
    if ('motor' in s) {
      // The robot's controller checks each motor command against the order.
      const order = ran.length > before ? orders[orders.length - 1] : null;
      const motor = [];
      for (const m of s.motor) {
        const checked = await checkMotorCommand(order, {
          robot: robot.did,
          trust,
          robotKey: robot.pin(),
          point: m.point,
          forceN: m.forceN,
          speedMps: m.speedMps,
          nearHumans: m.nearHumans,
        });
        motor.push({ ok: checked.ok, reasons: checked.reasons });
      }
      const intent = (orders[orders.length - 1] as any)?.credentialSubject?.intent ?? {};
      answer.handOffLimits = intent.handOffLimits ?? null;
      answer.motor = motor;
    }
    out.push(answer);
  }
  return out;
}

/**
 * Whether the guard builds with the setup's tools, the hand-off tools the
 * refusal names (it says to mark them as needing approval), and the limits a
 * hand-off tool that needs no approval signs into its orders (null when
 * refused or not narrowed).
 */
function playSetup(setup: any) {
  const p = VECTOR.parties;
  const operator = party(p.operator.seed, p.operator.did, p.operator);
  const robot = party(p.robot.seed, p.robot.did, p.robot);
  const person = party(p.person.seed, p.person.did, p.person);
  const every = new Map<string, any>([...VECTOR.tools, ...VECTOR.setupTools].map((t: any) => [t.name, t]));
  let rt: ReturnType<typeof guardRobotTools>;
  try {
    rt = guardRobotTools(
      toolsFrom(
        setup.tools.map((n: string) => every.get(n)),
        [],
      ),
      {
        robot: robot.signer,
        grant: VECTOR.grants[setup.grant ?? 'main'],
        trust: { [operator.did]: operator.pin() },
        where: () => [0.5, 0.5, 0.5],
        approve: () => undefined,
        approvers: { [person.did]: person.pin() },
        trail: tmpTrail(),
      },
    );
  } catch (e) {
    const named = /so mark (.+?) needsApproval: true/.exec(e instanceof Error ? e.message : String(e));
    if (!named) throw e;
    return { refused: true, mark: named[1].split(', '), handOffLimits: null };
  }
  return { refused: false, mark: [], handOffLimits: (rt as any).handOffLimits ?? null };
}

/** What the robot's controller answers for each of a shared order's commands. */
async function playOrder(played: any) {
  const p = VECTOR.parties;
  const operator = party(p.operator.seed, p.operator.did, p.operator);
  const robot = party(p.robot.seed, p.robot.did, p.robot);
  const out = [];
  for (const c of played.commands) {
    const checked = await checkMotorCommand(played.order, {
      robot: p.robot.did,
      trust: { [operator.did]: operator.pin() },
      robotKey: robot.pin(),
      point: c.point,
      forceN: c.forceN,
      speedMps: c.speedMps,
      nearHumans: c.nearHumans,
    });
    out.push({ ok: checked.ok, reasons: checked.reasons });
  }
  return out;
}

describe('Gemini Robotics shared vectors', () => {
  for (const c of VECTOR.cases) {
    // The vector plays with the real defaults: both proofs, both checked.
    it(`plays: ${c.name}`, async () => {
      const got = await withRealDefaults(() => play(c));
      expect(got).toEqual(c.steps.map((s: any) => s.expect));
    });
  }
  for (const setup of VECTOR.setups) {
    it(`builds or refuses: ${setup.name}`, () => {
      expect(playSetup(setup)).toEqual(setup.expect);
    });
  }
  for (const played of VECTOR.orders) {
    it(`checks the order: ${played.name}`, async () => {
      expect(await playOrder(played)).toEqual(played.expect);
    });
  }

  it('the vector has motor commands and setups to play', () => {
    expect(VECTOR.version).toBe('3.1');
    expect(VECTOR.orders.length).toBeGreaterThan(0);
    expect(VECTOR.setups.length).toBeGreaterThan(0);
    expect(VECTOR.setups.some((s: any) => s.expect.refused)).toBe(true);
    expect(VECTOR.cases.some((c: any) => c.steps.some((s: any) => 'motor' in s))).toBe(true);
  });
});

describe('Gemini Robotics guard', () => {
  async function world() {
    const keys = async () => {
      const seed = crypto.randomBytes(32).toString('base64');
      const multikey = await party(seed, 'did:web:placeholder.example').signer.getPublicKeyMultikey();
      return party(seed, `did:key:${multikey}`);
    };
    const operator = await keys();
    const robot = await keys();
    const person = await keys();
    const grant = await issueRobotGrant(operator.signer, {
      robot: robot.did,
      tools: ['move_arm', 'grip'],
      area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
      limits: { maxForceN: 20, maxSpeedMps: 0.5 },
      validSeconds: 600,
    });
    return { operator, robot, person, grant };
  }

  function tools(ran: string[]): RobotToolDefinition[] {
    return [
      {
        declaration: {
          name: 'move_arm',
          description: 'Move the gripper to a point, in meters.',
          parameters: {
            type: 'OBJECT',
            properties: { x: { type: 'NUMBER' }, y: { type: 'NUMBER' }, z: { type: 'NUMBER' }, speed_mps: { type: 'NUMBER' } },
            required: ['x', 'y', 'z', 'speed_mps'],
          },
        },
        run: (a) => {
          ran.push(`move ${a.x}`);
          return 'moved';
        },
        robotTool: { force: 0 },
      },
      {
        declaration: {
          name: 'grip',
          parameters: { type: 'OBJECT', properties: { force_n: { type: 'NUMBER' } }, required: ['force_n'] },
        },
        run: () => {
          ran.push('grip');
          return 'gripped';
        },
        robotTool: { speed: 0, needsApproval: true },
      },
    ];
  }

  it('refuses outside the area, records each decision and signs the record', async () => {
    const w = await world();
    const ran: string[] = [];
    const file = tmpTrail();
    const rt = guardRobotTools(tools(ran), {
      robot: w.robot.signer,
      grant: w.grant,
      trust: { [w.operator.did]: w.operator.publicJwk },
      nearHumans: () => false,
      where: () => [0.5, 0.5, 0.5],
      approve: async (r) => [await buildActionApproval(w.person.signer, { actionId: r.actionId, robotDid: r.robotDid })],
      approvers: { [w.person.did]: w.person.publicJwk },
      trail: file,
    });
    expect(rt.declarations.map((d) => d.name)).toEqual(['move_arm', 'grip']);
    expect(await rt.call('move_arm', { x: 0.2, y: 0.3, z: 0.1, speed_mps: 0.2 })).toEqual({ output: 'moved' });
    expect(await rt.call('move_arm', { x: 1.4, y: 0.3, z: 0.1, speed_mps: 0.2 })).toEqual({
      error: robotRefusalWords('move_arm', 'outside_area'),
    });
    expect(await rt.call('grip', { force_n: 10 })).toEqual({ output: 'gripped' });
    expect(ran).toEqual(['move 0.2', 'grip']);
    const record = await rt.signedRecord();
    const answer = verifyExport({ document: JSON.stringify(record), publicKey: await w.robot.signer.getPublicKeyMultikey() });
    expect(answer.ok).toBe(true);
    expect((record.entries as any[]).map((e) => e.decision)).toEqual(['allowed', 'refused', 'approved']);
    expect(AuditTrail.read(file).ok).toBe(true);
  });

  it('answers a Live API tool call with one response per call, in order', async () => {
    const w = await world();
    const ran: string[] = [];
    const rt = guardRobotTools(tools(ran), {
      robot: w.robot.signer,
      grant: w.grant,
      trust: { [w.operator.did]: w.operator.publicJwk },
      nearHumans: () => false,
      where: () => [0.5, 0.5, 0.5],
      approve: () => undefined,
      approvers: { [w.person.did]: w.person.publicJwk },
      trail: tmpTrail(),
    });
    const responses = await rt.respond({
      functionCalls: [
        { id: 'c1', name: 'move_arm', args: { x: 0.2, y: 0.3, z: 0.1, speed_mps: 0.2 } },
        { id: 'c2', name: 'grip', args: { force_n: 10 } },
        { id: 'c3', name: 'launch', args: {} },
      ],
    });
    expect(responses.map((r) => r.id)).toEqual(['c1', 'c2', 'c3']);
    expect(responses[0].response).toEqual({ output: 'moved' });
    expect(responses[1].response).toEqual({ error: robotRefusalWords('grip', 'no_approval') });
    expect(responses[2].response).toEqual({ error: robotRefusalWords('launch', 'unknown_tool') });
    expect(ran).toEqual(['move 0.2']);
  });

  it('checks concurrent calls one by one and never moves on a refusal', async () => {
    const w = await world();
    const ran: string[] = [];
    const file = tmpTrail();
    const rt = guardRobotTools(tools(ran), {
      robot: w.robot.signer,
      grant: w.grant,
      trust: { [w.operator.did]: w.operator.publicJwk },
      nearHumans: () => false,
      where: () => [0.5, 0.5, 0.5],
      approve: () => undefined,
      approvers: { [w.person.did]: w.person.publicJwk },
      trail: file,
    });
    const answers = await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        rt.respond({ functionCalls: [{ id: `c${i}`, name: 'move_arm', args: { x: i % 2 ? 5 : 0.1, y: 0.5, z: 0.5, speed_mps: 0.1 } }] }),
      ),
    );
    expect(answers.filter((a) => 'output' in a[0].response)).toHaveLength(6);
    expect(ran).toHaveLength(6);
    expect(ran.every((r) => r === 'move 0.1')).toBe(true);
    expect(AuditTrail.read(file).ok).toBe(true);
    expect(fs.readFileSync(file, 'utf8').trim().split('\n')).toHaveLength(12);
  });

  it('refuses when nobody approves in time', async () => {
    const w = await world();
    const ran: string[] = [];
    const rt = guardRobotTools(tools(ran), {
      robot: w.robot.signer,
      grant: w.grant,
      trust: { [w.operator.did]: w.operator.publicJwk },
      nearHumans: () => false,
      where: () => [0.5, 0.5, 0.5],
      approve: () => new Promise((resolve) => setTimeout(() => resolve([]), 5000)),
      approvers: { [w.person.did]: w.person.publicJwk },
      approvalTimeoutSeconds: 0.2,
      trail: tmpTrail(),
    });
    const started = Date.now();
    expect(await rt.call('grip', { force_n: 10 })).toEqual({ error: robotRefusalWords('grip', 'no_approval') });
    expect(Date.now() - started).toBeLessThan(3000);
    expect(ran).toEqual([]);
  });

  it('catches setup mistakes before any call', async () => {
    const w = await world();
    const base = {
      robot: w.robot.signer,
      grant: w.grant,
      trust: { [w.operator.did]: w.operator.publicJwk },
      where: () => [0.5, 0.5, 0.5],
      trail: tmpTrail(),
    };
    expect(() => guardRobotTools(tools([]), base)).toThrow(/approve/);
    expect(() => guardRobotTools(tools([]), { ...base, grant: w.grant.toolGrant as any })).toThrow(/RobotToolGrant/);
    expect(() => guardRobotTools(tools([]), { ...base, trust: {} })).toThrow(/trust/);
    // The robot signs the call before it waits, so the wait must end while
    // that signed call still holds.
    const asks = { ...base, approve: async () => null, approvers: { [w.person.did]: w.person.publicJwk } };
    expect(() => guardRobotTools(tools([]), { ...asks, approvalTimeoutSeconds: 301 })).toThrow(/at most 300 seconds/);
    expect(() => guardRobotTools(tools([]), { ...asks, approvalTimeoutSeconds: 300 })).not.toThrow();
  });
});

describe('Gemini Robotics guard: Live sessions, image points, hand-offs, peers', () => {
  const MOVE = { x: 0.2, y: 0.3, z: 0.1, speed_mps: 0.2 };
  const AREA = { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] };
  const LIMITS = { maxForceN: 20, maxSpeedMps: 0.5 };

  async function someone() {
    const seed = crypto.randomBytes(32).toString('base64');
    const multikey = await party(seed, 'did:web:placeholder.example').signer.getPublicKeyMultikey();
    return party(seed, `did:key:${multikey}`);
  }

  async function setup() {
    const operator = await someone();
    const robot = await someone();
    const person = await someone();
    const stranger = await someone();
    const grant = await issueRobotGrant(operator.signer, {
      robot: robot.did,
      tools: ['move_arm', 'grip', 'pick_at', 'run_instruction'],
      area: AREA,
      limits: LIMITS,
      validSeconds: 600,
    });
    return { operator, robot, person, stranger, grant, trust: { [operator.did]: operator.publicJwk } };
  }

  function hardware(ran: string[], orders: unknown[]): RobotToolDefinition[] {
    const num = { type: 'NUMBER' };
    return [
      {
        declaration: {
          name: 'move_arm',
          parameters: { type: 'OBJECT', properties: { x: num, y: num, z: num, speed_mps: num }, required: ['x', 'y', 'z', 'speed_mps'] },
        },
        run: (a) => {
          ran.push(`move ${a.x}`);
          return `moved to ${a.x}`;
        },
        robotTool: { force: 0 },
      },
      {
        declaration: { name: 'grip', parameters: { type: 'OBJECT', properties: { force_n: num }, required: ['force_n'] } },
        run: (a) => {
          ran.push(`grip ${a.force_n}`);
          return 'gripped';
        },
        robotTool: { speed: 0, needsApproval: true },
      },
      {
        declaration: {
          name: 'pick_at',
          parameters: { type: 'OBJECT', properties: { point: { type: 'ARRAY' }, label: { type: 'STRING' } }, required: ['point', 'label'] },
        },
        run: () => {
          ran.push('pick');
          return 'picked';
        },
        robotTool: { imagePoints: true, force: 0, speed: 0.1 },
      },
      {
        declaration: {
          name: 'run_instruction',
          parameters: { type: 'OBJECT', properties: { instruction: { type: 'STRING' } }, required: ['instruction'] },
        },
        run: (a) => {
          ran.push(`instruction ${a.instruction}`);
          orders.push(currentRobotOrder());
          return 'started';
        },
        robotTool: { instruction: 'instruction' },
      },
    ];
  }

  async function guard(w: Awaited<ReturnType<typeof setup>>, ran: string[], opts: Record<string, unknown> = {}, orders: unknown[] = []) {
    return guardRobotTools(hardware(ran, orders), {
      robot: w.robot.signer,
      grant: w.grant,
      trust: w.trust,
      where: () => [0.5, 0.5, 0.5],
      nearHumans: () => false,
      approve: async (r) => [await buildActionApproval(w.person.signer, { actionId: r.actionId, robotDid: r.robotDid })],
      approvers: { [w.person.did]: w.person.publicJwk },
      trail: tmpTrail(),
      ...opts,
    });
  }

  function waitingApproval(w: Awaited<ReturnType<typeof setup>>) {
    let asked!: () => void;
    let answer!: () => void;
    const askedP = new Promise<void>((r) => (asked = r));
    const answerP = new Promise<void>((r) => (answer = r));
    const approve = async (r: RobotApprovalRequest) => {
      asked();
      await answerP;
      return [await buildActionApproval(w.person.signer, { actionId: r.actionId, robotDid: r.robotDid })];
    };
    return { approve, askedP, answer };
  }

  it('an approval replayed for different arguments is refused', async () => {
    const w = await setup();
    const ran: string[] = [];
    let kept: unknown[] = [];
    const seen: RobotApprovalRequest[] = [];
    const rt = await guard(w, ran, {
      approve: async (r: RobotApprovalRequest) => {
        seen.push(r);
        if (!kept.length) kept = [await buildActionApproval(w.person.signer, { actionId: r.actionId, robotDid: r.robotDid })];
        return kept;
      },
    });
    expect(await rt.call('grip', { force_n: 5 }, 'c-1')).toEqual({ output: 'gripped' });
    expect(await rt.call('grip', { force_n: 19 })).toEqual({ error: robotRefusalWords('grip', 'approval_not_valid') });
    expect(ran).toEqual(['grip 5']);
    expect(seen[0].callId).toBe('c-1');
    expect(Date.parse(seen[0].expires) - Date.now()).toBeLessThanOrEqual(61_000);
    expect(seen[0].actionId).not.toBe(seen[1].actionId);
  });

  it('new speech while a grip waits means it never runs, even when the approval comes', async () => {
    const w = await setup();
    const ran: string[] = [];
    const waiting = waitingApproval(w);
    const rt = await guard(w, ran, { approve: waiting.approve });
    const pending = rt.call('grip', { force_n: 10 }, 'grip-1');
    await waiting.askedP;
    rt.supersede(); // the app sent new text or speech
    waiting.answer(); // the approval arrives late
    expect(await pending).toEqual({ error: robotRefusalWords('grip', 'superseded') });
    expect(ran).toEqual([]);
  });

  it('a reconnect drops the waiting call at once but not the next one', async () => {
    const w = await setup();
    const ran: string[] = [];
    const waiting = waitingApproval(w);
    const rt = await guard(w, ran, { approve: waiting.approve });
    const pending = rt.call('grip', { force_n: 10 });
    await waiting.askedP;
    rt.supersede(); // reconnected
    expect(await pending).toEqual({ error: robotRefusalWords('grip', 'superseded') });
    waiting.answer();
    expect(await rt.call('move_arm', MOVE)).toEqual({ output: 'moved to 0.2' });
    expect(ran).toEqual(['move 0.2']);
  });

  it('a cancel message drops only the calls it names', async () => {
    const w = await setup();
    const ran: string[] = [];
    const waiting = waitingApproval(w);
    const rt = await guard(w, ran, { approve: waiting.approve });
    const pending = rt.respond({ functionCalls: [{ id: 'grip-1', name: 'grip', args: { force_n: 10 } }] });
    await waiting.askedP;
    expect(await rt.respond({ ids: ['other'] })).toEqual([]);
    expect(await rt.respond({ ids: ['grip-1'] })).toEqual([]);
    waiting.answer();
    expect((await pending)[0].response).toEqual({ error: robotRefusalWords('grip', 'superseded') });
    expect(ran).toEqual([]);
  });

  it('the same call sent again does not move twice', async () => {
    const w = await setup();
    const ran: string[] = [];
    const rt = await guard(w, ran, { repeatWindowSeconds: 30 });
    expect(await rt.call('move_arm', MOVE)).toEqual({ output: 'moved to 0.2' });
    const again = await rt.call('move_arm', { ...MOVE });
    expect(again).toEqual({
      output: {
        repeat: expect.stringMatching(/^already done at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ for call [0-9a-f]+; not run again$/),
        firstResult: 'moved to 0.2',
      },
    });
    const both = await Promise.all([rt.call('move_arm', { ...MOVE, x: 0.6 }), rt.call('move_arm', { ...MOVE, x: 0.6 })]);
    expect(both[0]).toEqual({ output: 'moved to 0.6' });
    expect((both[1] as { output: { firstResult: string } }).output.firstResult).toBe('moved to 0.6');
    expect(ran).toEqual(['move 0.2', 'move 0.6']);
  });

  it('image points need a resolver, and only its answer is checked', async () => {
    const w = await setup();
    const ran: string[] = [];
    const pick = { point: [500, 2000], label: 'red cup' };
    expect(await (await guard(w, ran)).call('pick_at', pick)).toEqual({ error: robotRefusalWords('pick_at', 'no_resolver') });
    for (const resolved of [
      { point: [Number.NaN, 0.5, 0.5] },
      { point: [0.5, 0.5] },
      { point: ['0.5', 0.5, 0.5] },
      { point: [0.5, 0.5, 0.5], speedMps: Number.POSITIVE_INFINITY },
      undefined,
    ]) {
      const rt = await guard(w, ran, { resolve: () => resolved });
      expect(await rt.call('pick_at', pick)).toEqual({ error: robotRefusalWords('pick_at', 'bad_resolution') });
    }
    const throws = await guard(w, ran, {
      resolve: () => {
        throw new Error('no depth at that pixel');
      },
    });
    expect(await throws.call('pick_at', pick)).toEqual({ error: robotRefusalWords('pick_at', 'bad_resolution') });
    const good = await guard(w, ran, { resolve: () => ({ point: [0.4, 0.5, 0.1] }) });
    expect(await good.call('pick_at', pick)).toEqual({ output: 'picked' });
    expect(ran).toEqual(['pick']);
  });

  it('a did:web robot moves under a did:web operator grant, and its controller checks with its key', async () => {
    const seed = () => crypto.randomBytes(32).toString('base64');
    const operator = party(seed(), 'did:web:operator.example');
    const robot = party(seed(), 'did:web:robot.example');
    const stranger = party(seed(), 'did:web:stranger.example');
    const robotKey = await robot.signer.getPublicKeyMultikey();
    const make = (by: typeof operator) =>
      issueRobotGrant(by.signer, { robot: robot.did, tools: ['move_arm', 'run_instruction'], area: AREA, limits: LIMITS, validSeconds: 600 });
    const w = { operator, robot, person: (await setup()).person, stranger, grant: await make(operator), trust: { [operator.did]: operator.publicJwk } };
    const ran: string[] = [];
    const orders: unknown[] = [];
    const rt = await guard(w as never, ran, {}, orders);
    expect(await rt.call('move_arm', { x: 0.5, y: 0.5, z: 0.5, speed_mps: 0.2 })).toEqual({ output: 'moved to 0.5' });
    expect(await rt.call('run_instruction', { instruction: 'wipe the table' })).toEqual({ output: 'started' });
    // grip needs a person, so the order holds a hand-off step at no force.
    const base = { robot: robot.did, trust: w.trust, point: [0.4, 0.5, 0.2], forceN: 0, speedMps: 0.3, nearHumans: false };
    expect((await checkMotorCommand(orders[0], { ...base, robotKey })).ok).toBe(true);
    expect((await checkMotorCommand(orders[0], base)).reasons).toEqual(['robot_key_needed']);
    for (const wrong of [await stranger.signer.getPublicKeyMultikey(), await operator.signer.getPublicKeyMultikey()]) {
      expect((await checkMotorCommand(orders[0], { ...base, robotKey: wrong })).reasons).toEqual(['order_not_verified']);
    }
    expect((await checkMotorCommand(orders[0], { ...base, robotKey, trust: { [robot.did]: robot.publicJwk } })).ok).toBe(false);
    const fromStranger = await guard({ ...w, grant: await make(stranger) } as never, ran);
    expect(await fromStranger.call('move_arm', { x: 0.5, y: 0.5, z: 0.5, speed_mps: 0.2 })).toEqual({
      error: robotRefusalWords('move_arm', 'grant_not_verified'),
    });
    expect(ran.filter((r) => r.startsWith('move'))).toEqual(['move 0.5']);
  });

  it('a hand-off tool gets a signed order the controller checks on each motor command', async () => {
    const w = await setup();
    const ran: string[] = [];
    const orders: unknown[] = [];
    const rt = await guard(w, ran, {}, orders);
    expect(await rt.call('run_instruction', { instruction: 'pick up the red cup' })).toEqual({ output: 'started' });
    const order = orders[0] as Record<string, any>;
    // grip needs a person, so the order holds a hand-off step at no force.
    const base = { robot: w.robot.did, trust: w.trust, forceN: 0, speedMps: 0.3, nearHumans: false };
    const ok = await checkMotorCommand(order, { ...base, point: [0.4, 0.5, 0.2] });
    expect(ok).toEqual({ ok: true, reasons: [], instruction: 'pick up the red cup' });
    expect((await checkMotorCommand(order, { ...base, point: [0.4, 0.5, 1.5] })).reasons).toEqual(['outside_area']);
    expect((await checkMotorCommand(order, { ...base, forceN: 50, point: [0.4, 0.5, 0.2] })).reasons[0]).toBe('over_limits');
    const changed = structuredClone(order);
    changed.credentialSubject.intent.instruction = 'throw the cup';
    expect((await checkMotorCommand(changed, { ...base, point: [0.4, 0.5, 0.2] })).reasons).toEqual(['order_not_verified']);
    expect((await checkMotorCommand(order, { ...base, robot: w.stranger.did, point: [0.4, 0.5, 0.2] })).ok).toBe(false);
    const own = await w.robot.signer.getPublicKeyMultikey();
    const other = await w.stranger.signer.getPublicKeyMultikey();
    expect((await checkMotorCommand(order, { ...base, robotKey: own, point: [0.4, 0.5, 0.2] })).ok).toBe(true);
    expect((await checkMotorCommand(order, { ...base, robotKey: other, point: [0.4, 0.5, 0.2] })).ok).toBe(false);
    const later = new Date(Date.now() + 10 * 60_000);
    expect((await checkMotorCommand(order, { ...base, now: later, point: [0.4, 0.5, 0.2] })).reasons).toEqual([
      'order_not_verified',
    ]);
    expect(currentRobotOrder()).toBeUndefined();
  });

  it('an emergency stop from a trusted authority refuses; one from a stranger is ignored', async () => {
    const w = await setup();
    const ran: string[] = [];
    const stop = await buildKillswitchCredential(w.operator.signer, { target: w.robot.did, reason: 'person in cell' });
    const fake = await buildKillswitchCredential(w.stranger.signer, { target: w.robot.did, reason: 'prank' });
    const stopped = await guard(w, ran, { stops: () => [stop], stopAuthorities: w.trust });
    expect(await stopped.call('move_arm', MOVE)).toEqual({ error: robotRefusalWords('move_arm', 'stopped') });
    const ignored = await guard(w, ran, { stops: () => [fake], stopAuthorities: w.trust });
    expect(await ignored.call('move_arm', MOVE)).toEqual({ output: 'moved to 0.2' });
    const broken = await guard(w, ran, {
      stops: () => {
        throw new Error('stop channel down');
      },
      stopAuthorities: w.trust,
    });
    expect(await broken.call('move_arm', MOVE)).toEqual({ error: robotRefusalWords('move_arm', 'stopped') });
    await expect(guard(w, ran, { stops: () => [] })).rejects.toThrow(/stopAuthorities/);
    expect(ran).toEqual(['move 0.2']);
  });

  it('a stop that cannot be read refuses; a target matches only as exact text', async () => {
    const w = await setup();
    const ran: string[] = [];
    const sign = (target: string) => buildKillswitchCredential(w.operator.signer, { target, reason: 'x' });
    const stop = await sign(w.robot.did);
    const { proof: _proof, ...cut } = stop as Record<string, unknown>;
    const unreadable: unknown[] = [stop, null, undefined, 'stop', {}, [null], ['stop'], [JSON.stringify(stop)], [[stop]], [{}], [{ junk: 1 }], [cut], new Array(1)];
    for (const got of unreadable) {
      const rt = await guard(w, ran, { stops: () => got as never, stopAuthorities: w.trust });
      expect(await rt.call('move_arm', MOVE)).toEqual({ error: robotRefusalWords('move_arm', 'stopped') });
    }
    expect(ran).toEqual([]);
    const did = w.robot.did;
    const others = await Promise.all([did.toUpperCase(), `${did} `, ` ${did}`, `${did}#key-1`, did.slice(0, -1)].map(sign));
    const rt = await guard(w, ran, { stops: () => others, stopAuthorities: w.trust });
    expect(await rt.call('move_arm', MOVE)).toEqual({ output: 'moved to 0.2' });
    await expect(guard(w, ran, { stops: () => [], stopAuthorities: w.trust, fleet: 'fleet:cell-1' as never })).rejects.toThrow(/fleet/);
  });

  it('a signed message from a known robot is read once; others are dropped', async () => {
    const w = await setup();
    const peer = await someone();
    const rt = await guard(w, [], { peers: { [peer.did]: peer.publicJwk } });
    const message = await robotPeerMessage(peer.signer, { to: w.robot.did, text: 'the shelf is clear' });
    expect(await rt.readPeerMessage(message)).toBe('the shelf is clear');
    expect(await rt.readPeerMessage(structuredClone(message))).toBeUndefined();
    const changed = { ...(await robotPeerMessage(peer.signer, { to: w.robot.did, text: 'hand me the cup' })), text: 'throw the cup' };
    const stranger = await robotPeerMessage(w.stranger.signer, { to: w.robot.did, text: 'hi' });
    const elsewhere = await robotPeerMessage(peer.signer, { to: w.stranger.did, text: 'go' });
    for (const m of [changed, stranger, elsewhere, { text: 'plain post' }, 'text', null]) {
      expect(await rt.readPeerMessage(m)).toBeUndefined();
    }
    await expect((await guard(w, [])).readPeerMessage({})).rejects.toThrow(/peers/);
  });

  /** A peer message as robotPeerMessage makes it, signed at `at` on the sender's clock. */
  async function messageAt(sender: Signer, to: string, text: string, at: Date) {
    const nonce = crypto.randomBytes(16).toString('hex');
    const digest = crypto.createHash('sha256').update(canonicalizeToString({ text, nonce }), 'utf8').digest('hex');
    const release = await buildRelease(sender, { taskId: `urn:vouch:robot-message:${digest}`, toActor: to, releasedAt: at });
    return { type: 'RobotPeerMessage', text, nonce, release };
  }

  it('a peer message from a sender whose clock is a little ahead is read once', async () => {
    const w = await setup();
    const peer = await someone();
    // A fixed clock 0.3 s before a whole second; the sender is 0.8 s ahead,
    // so it signs in the next second.
    const second = Math.floor(Date.now() / 1000) * 1000;
    const reader = new Date(second - 300);
    const rt = await guard(w, [], { peers: { [peer.did]: peer.publicJwk }, clock: () => reader });
    const message = await messageAt(peer.signer, w.robot.did, 'the shelf is clear', new Date(reader.getTime() + 800));
    expect(message.release.validFrom).toBe(new Date(second).toISOString().replace('.000Z', 'Z'));
    expect(await rt.readPeerMessage(message)).toBe('the shelf is clear');
    expect(await rt.readPeerMessage(structuredClone(message))).toBeUndefined();
    // Six seconds ahead, or signed more than two minutes ago: dropped.
    const early = await messageAt(peer.signer, w.robot.did, 'go', new Date(reader.getTime() + 6_000));
    const old = await messageAt(peer.signer, w.robot.did, 'go', new Date(reader.getTime() - 121_000));
    expect(await rt.readPeerMessage(early)).toBeUndefined();
    expect(await rt.readPeerMessage(old)).toBeUndefined();
  });

  /**
   * A peer message whose release is signed with `validFrom` as its text, as a
   * sender could build it by hand (a Signer writes whole milliseconds only, so
   * the core signs with the sender's seed).
   */
  function messageWithTime(seed: string, did: string, to: string, text: string, validFrom: string) {
    const nonce = crypto.randomBytes(16).toString('hex');
    const digest = crypto.createHash('sha256').update(canonicalizeToString({ text, nonce }), 'utf8').digest('hex');
    const release = roboticsCall<Record<string, unknown>>('build_release', {
      releaserSeed: seed,
      params: { releaserDid: did, taskId: `urn:vouch:robot-message:${digest}`, toActor: to, releasedAt: validFrom, postQuantum: false },
    });
    expect(release.validFrom).toBe(validFrom);
    return { type: 'RobotPeerMessage', text, nonce, release };
  }

  it('a peer message time with a fraction reads the same in every SDK', async () => {
    const w = await setup();
    const seed = crypto.randomBytes(32).toString('base64');
    const peer = party(seed, `did:key:${await party(seed, 'did:web:placeholder.example').signer.getPublicKeyMultikey()}`);
    const second = Math.floor(Date.now() / 1000) * 1000;
    const reader = new Date(second - 300);
    const rt = await guard(w, [], { peers: { [peer.did]: peer.publicJwk }, clock: () => reader });
    const base = new Date(second).toISOString().slice(0, 19);
    // Up to three fraction digits, ahead of the reader: read.
    for (const fraction of ['.500', '.5']) {
      expect(await rt.readPeerMessage(messageWithTime(seed, peer.did, w.robot.did, 'go', `${base}${fraction}Z`))).toBe('go');
    }
    // More fraction digits than every SDK reads exactly: refused.
    expect(await rt.readPeerMessage(messageWithTime(seed, peer.did, w.robot.did, 'go', `${base}.000000001Z`))).toBeUndefined();
  });

  it('peer message times match the shared vector', () => {
    const vector = JSON.parse(fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/peer-times.json'), 'utf-8')) as {
      accept: Array<{ time: string; ms: number }>;
      refuse: string[];
    };
    for (const { time, ms } of vector.accept) expect(peerTime(time), time).toBe(ms);
    for (const time of vector.refuse) expect(peerTime(time), JSON.stringify(time)).toBeNaN();
  });

  it('a peer message a little ahead is refused once it is too old', async () => {
    const w = await setup();
    const peer = await someone();
    const second = Math.floor(Date.now() / 1000) * 1000;
    let at = new Date(second - 300);
    const rt = await guard(w, [], { peers: { [peer.did]: peer.publicJwk }, clock: () => at });
    const message = await messageAt(peer.signer, w.robot.did, 'go', new Date(second));
    at = new Date(second + 120_001);
    expect(await rt.readPeerMessage(message)).toBeUndefined();
  });

  it('a peer message whose record is not written is refused', async () => {
    const w = await setup();
    const peer = await someone();
    const rt = await guard(w, [], { peers: { [peer.did]: peer.publicJwk } });
    const message = await robotPeerMessage(peer.signer, { to: w.robot.did, text: 'the shelf is clear' });
    rt.trail.append = () => {
      throw new Error('the disk is full');
    };
    expect(await rt.readPeerMessage(message)).toBeUndefined();
  });

  // The vector's grants, stops and lists carry both proofs: this runs with the real defaults.
  it('a stop or a revoked grant halts the motor commands of an order already signed', () => withRealDefaults(async () => {
    const p = VECTOR.parties;
    const operator = party(p.operator.seed, p.operator.did, p.operator);
    const robot = party(p.robot.seed, p.robot.did, p.robot);
    const trust = { [operator.did]: operator.pin() };
    const orders: unknown[] = [];
    const handOff: RobotToolDefinition = {
      declaration: {
        name: 'run_instruction',
        parameters: { type: 'OBJECT', properties: { instruction: { type: 'STRING' } }, required: ['instruction'] },
      },
      run: () => {
        orders.push(currentRobotOrder());
        return 'started';
      },
      robotTool: { instruction: 'instruction' },
    };
    const clear = () => VECTOR.statusLists.clear;
    const rt = guardRobotTools([handOff], { robot: robot.signer, grant: VECTOR.grants.revocable, trust, statusLists: clear, trail: tmpTrail() });
    expect(await rt.call('run_instruction', { instruction: 'wipe the table' })).toEqual({ output: 'started' });
    const order = orders[0];
    const base = { robot: robot.did, robotKey: robot.pin(), trust, point: [0.4, 0.5, 0.2], forceN: 5, speedMps: 0.3, nearHumans: false, statusLists: clear };
    expect((await checkMotorCommand(order, base)).ok).toBe(true);
    // Stops: one for the robot or its fleet halts it, one from a stranger does not, unreadable ones halt it.
    const stops = (list: unknown) => ({ ...base, stops: () => list as never, stopAuthorities: trust, fleet: ['fleet:cell-1'] });
    expect((await checkMotorCommand(order, stops([VECTOR.stops.forRobot]))).reasons).toEqual(['stopped']);
    expect((await checkMotorCommand(order, stops([VECTOR.stops.forFleet]))).reasons).toEqual(['stopped']);
    expect((await checkMotorCommand(order, stops([VECTOR.stops.byStranger]))).ok).toBe(true);
    expect((await checkMotorCommand(order, stops(VECTOR.stops.forRobot))).reasons).toEqual(['stopped']);
    const down = {
      ...stops([]),
      stops: () => {
        throw new Error('stop channel down');
      },
    };
    expect((await checkMotorCommand(order, down)).reasons).toEqual(['stopped']);
    await expect(checkMotorCommand(order, { ...base, stops: () => [] })).rejects.toThrow(/stopAuthorities/);
    // Revocation: a revoked grant halts it, and so does a status that cannot be read.
    const revoked = { ...base, statusLists: () => VECTOR.statusLists.revoked };
    expect((await checkMotorCommand(order, revoked)).reasons).toEqual(['revoked']);
    for (const statusLists of [undefined, () => VECTOR.statusLists.byStranger, () => Promise.reject(new Error('offline'))]) {
      expect((await checkMotorCommand(order, { ...base, statusLists })).reasons).toEqual(['status_unknown']);
    }
    const stripped = structuredClone(order) as any;
    for (const link of stripped.credentialSubject.delegationChain) delete link.parentCredential;
    expect((await checkMotorCommand(stripped, base)).reasons).toEqual(['order_not_verified']);
  }));

  it('a message sent again after a restart is dropped when the store outlives the process', async () => {
    const w = await setup();
    const peer = await someone();
    const store = new MemoryReplayStore(); // stands in for a store on disk or in Redis
    const peers = { [peer.did]: peer.publicJwk };
    const message = await robotPeerMessage(peer.signer, { to: w.robot.did, text: 'the shelf is clear' });
    const before = await guard(w, [], { peers, peerReplayStore: store });
    expect(await before.readPeerMessage(message)).toBe('the shelf is clear');
    const after = await guard(w, [], { peers, peerReplayStore: store }); // the robot restarted
    expect(await after.readPeerMessage(structuredClone(message))).toBeUndefined();
    const again = await robotPeerMessage(peer.signer, { to: w.robot.did, text: 'go' });
    const asked: number[] = [];
    const recording = {
      checkAndMark: (key: string, until: number) => {
        asked.push(until);
        const task = `urn:vouch:robot-message:${crypto.createHash('sha256').update(JSON.stringify({ nonce: again.nonce, text: 'go' })).digest('hex')}`;
        const said = `robot-message:${w.robot.did}:${peer.did}:${task}`;
        return key === crypto.createHash('sha256').update(said).digest('hex');
      },
    };
    expect(await (await guard(w, [], { peers, peerReplayStore: recording })).readPeerMessage(again)).toBe('go');
    expect(asked).toEqual([Date.parse((again.release as any).validFrom) + 240_000]);
    const down = { checkAndMark: () => Promise.reject(new Error('disk full')) };
    expect(await (await guard(w, [], { peers, peerReplayStore: down })).readPeerMessage(again)).toBeUndefined();
    await expect(guard(w, [], { peerReplayStore: {} })).rejects.toThrow(/peerReplayStore/);
  });

  it('a call that waited for a person is checked again: a stop that came meanwhile refuses it', async () => {
    const w = await setup();
    const ran: string[] = [];
    const stops: unknown[] = [];
    const stop = await buildKillswitchCredential(w.operator.signer, { target: w.robot.did, reason: 'person in cell' });
    const rt = await guard(w, ran, {
      stops: () => stops,
      stopAuthorities: w.trust,
      approve: async (r: RobotApprovalRequest) => {
        stops.push(stop);
        return [await buildActionApproval(w.person.signer, { actionId: r.actionId, robotDid: r.robotDid })];
      },
    });
    expect(await rt.call('grip', { force_n: 5 })).toEqual({ error: robotRefusalWords('grip', 'stopped') });
    expect(ran).toEqual([]);
  });

  it('readings that fail count against the call', async () => {
    const w = await setup();
    const grant = await issueRobotGrant(w.operator.signer, {
      robot: w.robot.did,
      tools: ['move_arm'],
      area: AREA,
      limits: { ...LIMITS, maxSpeedNearHumansMps: 0.1, allowedZones: ['cell-1'] },
      validSeconds: 600,
    });
    const ran: string[] = [];
    const broken = () => {
      throw new Error('sensor offline');
    };
    const a = await guard({ ...w, grant }, ran, { nearHumans: broken, zone: () => 'cell-1' });
    expect((await a.call('move_arm', MOVE)) as any).toHaveProperty('error');
    const b = await guard({ ...w, grant }, ran, { zone: broken });
    expect((await b.call('move_arm', MOVE)) as any).toHaveProperty('error');
    expect(ran).toEqual([]);
    expect(((await b.signedRecord()).entries as any[]).at(-1).decision).toBe('refused');
  });

  it('the resolver and the person get copies, and the person sees the place', async () => {
    const w = await setup();
    const ran: unknown[] = [];
    const seen: RobotApprovalRequest[] = [];
    const rt = guardRobotTools(
      [
        {
          declaration: { name: 'pick_at', parameters: { type: 'OBJECT', properties: { point: { type: 'ARRAY' } }, required: ['point'] } },
          run: (a) => {
            ran.push(a.point);
            return 'picked';
          },
          robotTool: { imagePoints: true, needsApproval: true, force: 0, speed: 0.1 },
        },
      ],
      {
        robot: w.robot.signer,
        grant: w.grant,
        trust: w.trust,
        nearHumans: () => false,
        resolve: (_tool, args) => {
          (args.point as number[])[0] = 999;
          return { point: [0.4, 0.5, 0.1] };
        },
        approve: async (r) => {
          seen.push(r);
          (r.arguments.point as number[])[0] = 1;
          (r.world!.point as number[])[0] = 0.9;
          return [await buildActionApproval(w.person.signer, { actionId: r.actionId, robotDid: r.robotDid })];
        },
        approvers: { [w.person.did]: w.person.publicJwk },
        trail: tmpTrail(),
      },
    );
    expect(await rt.call('pick_at', { point: [500, 500] })).toEqual({ output: 'picked' });
    expect(ran).toEqual([[500, 500]]);
    expect(seen[0].world).toEqual({ point: [0.9, 0.5, 0.1] });
  });

  it('the same pixels at another place run again inside the repeat window', async () => {
    const w = await setup();
    const ran: string[] = [];
    const places = [
      [0.4, 0.5, 0.1],
      [0.6, 0.5, 0.1],
    ];
    const rt = await guard(w, ran, { repeatWindowSeconds: 30, resolve: () => ({ point: places.shift() }) });
    for (let i = 0; i < 2; i++) expect(await rt.call('pick_at', { point: [500, 500], label: 'cup' })).toEqual({ output: 'picked' });
    expect(ran).toEqual(['pick', 'pick']);
  });

  it('the call rate is counted in the core, also for calls sent at once', async () => {
    const w = await setup();
    const grant = await issueRobotGrant(w.operator.signer, {
      robot: w.robot.did,
      tools: ['move_arm'],
      area: AREA,
      limits: LIMITS,
      rate: { limit: 3, window: 'PT1H' },
      validSeconds: 600,
    });
    const ran: string[] = [];
    const rt = await guard({ ...w, grant }, ran);
    const answers = await Promise.all(Array.from({ length: 12 }, (_, i) => rt.call('move_arm', { ...MOVE, x: 0.1 + i / 100 })));
    expect(answers.filter((a) => 'output' in a)).toHaveLength(3);
    expect(ran).toHaveLength(3);
    await expect(
      issueRobotGrant(w.operator.signer, { robot: w.robot.did, tools: ['move_arm'], area: AREA, rate: { limit: 1.5, window: 'PT1M' }, validSeconds: 60 }),
    ).rejects.toThrow(/rate/);
  });
});

describe('Call rate shared vectors (test-vectors/call-rate)', () => {
  const RATE = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../test-vectors/call-rate/vector.json'), 'utf8'));
  for (const c of RATE.cases) {
    it(`gives: ${c.name}`, () => {
      expect(ruleCall('limitsRules', { fn: 'rate.take', ...c.request })).toEqual(c.answer);
    });
  }
  for (const c of RATE.errors) {
    it(`refuses: ${c.name}`, () => {
      expect(() => ruleCall('limitsRules', { fn: 'rate.take', ...c.request })).toThrow();
    });
  }
});
