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
  Signer,
  buildActionApproval,
  guardRobotTools,
  issueRobotGrant,
  robotRefusalWords,
  verifyExport,
  type RobotApprovalRequest,
  type RobotToolDefinition,
} from '../src';

const VECTOR = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../../test-vectors/gemini-robotics/vector.json'), 'utf8'),
);

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function party(seedB64: string, did: string) {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seedB64, 'base64')]),
    format: 'der',
    type: 'pkcs8',
  });
  const jwk = key.export({ format: 'jwk' }) as { d: string; x: string };
  return {
    did,
    signer: new Signer({ privateKey: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: jwk.d, x: jwk.x }), did }),
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
  };
}

const tmpTrail = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-')), 'robot-audit.jsonl');

function toolsFrom(specs: any[], ran: Array<[string, Record<string, unknown>]>): RobotToolDefinition[] {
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
        return `${spec.name} ran`;
      },
      robotTool: {
        position: rt.position,
        force: rt.force,
        speed: rt.speed,
        needsApproval: rt.needsApproval ?? false,
      },
    };
  });
}

async function play(c: any) {
  const p = VECTOR.parties;
  const operator = party(p.operator.seed, p.operator.did);
  const robot = party(p.robot.seed, p.robot.did);
  const person = party(p.person.seed, p.person.did);
  const stranger = party(p.stranger.seed, p.stranger.did);
  const ran: Array<[string, Record<string, unknown>]> = [];
  let mode = '';
  let kept: unknown[] = [];
  const approve = async (request: RobotApprovalRequest) => {
    if (mode === 'none') return undefined;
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
  const rt = guardRobotTools(toolsFrom(VECTOR.tools, ran), {
    robot: robot.signer,
    grant: VECTOR.grants[c.grant ?? 'main'],
    trust: { [operator.did]: operator.publicJwk },
    where: () => c.where ?? [0.5, 0.5, 0.5],
    nearHumans: () => (near === null ? undefined : near),
    approve,
    approvers: { [person.did]: person.publicJwk },
    approvalTimeoutSeconds: 10,
    trail: file,
  });
  const out = [];
  for (const s of c.steps) {
    mode = s.approval ?? '';
    const before = ran.length;
    const response = await rt.call(s.call.name, structuredClone(s.call.args));
    const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
    const entry = JSON.parse(lines[lines.length - 1]);
    out.push({
      decision: entry.decision,
      reasons: entry.metadata.reasons,
      response,
      hardwareCalled: ran.length > before,
    });
  }
  return out;
}

describe('Gemini Robotics shared vectors', () => {
  for (const c of VECTOR.cases) {
    it(`plays: ${c.name}`, async () => {
      const got = await play(c);
      expect(got).toEqual(c.steps.map((s: any) => s.expect));
    });
  }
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
  });
});
