/**
 * Until a core-wasm with the call rate rule (`rate.take`) is released, a grant
 * with a rate refuses every call in TypeScript. The refusal says exactly that.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { describe, expect, it, vi } from 'vitest';

vi.mock('../src/core', async (importOriginal) => {
  const real = await importOriginal<typeof import('../src/core')>();
  return {
    ...real,
    // An installed core from before rate.take: it does not know the rule.
    ruleCall: (entry: string, request: { fn?: string }) => {
      if (entry === 'limitsRules' && request?.fn === 'rate.take') {
        throw new Error('"fn" must be one of: budget.spend, budget.check, budget.record');
      }
      return real.ruleCall(entry as never, request);
    },
  };
});

import * as crypto from 'node:crypto';

import { Signer, guardRobotTools, issueRobotGrant, robotRefusalWords } from '../src';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

const VECTOR = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../../test-vectors/gemini-robotics/vector.json'), 'utf8'),
);

function party(name: string) {
  const { seed, did, mldsaPublicKey, mldsaSecretKey } = VECTOR.parties[name];
  const prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const key = crypto.createPrivateKey({ key: Buffer.concat([prefix, Buffer.from(seed, 'base64')]), format: 'der', type: 'pkcs8' });
  const jwk = key.export({ format: 'jwk' }) as { d: string; x: string };
  const mldsaKey = {
    publicKey: new Uint8Array(Buffer.from(mldsaPublicKey, 'base64')),
    secretKey: new Uint8Array(Buffer.from(mldsaSecretKey, 'base64')),
  };
  const signer = new Signer({ privateKey: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: jwk.d, x: jwk.x }), did, mldsaKey });
  // The vector's grants carry both proofs, so the guard pins both keys.
  return { did, signer, pin: { ed25519: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, mldsa: signer.publicKeyMLDSAMultikey() } };
}

describe('a call rate on a core that cannot count it', () => {
  it('refuses every call with words that say why, and never moves', async () => {
    const operator = party('operator');
    const robot = party('robot');
    const ran: unknown[] = [];
    const rt = guardRobotTools(
      [
        {
          declaration: {
            name: 'move_arm',
            parameters: { type: 'OBJECT', properties: { x: { type: 'NUMBER' }, y: { type: 'NUMBER' }, z: { type: 'NUMBER' } } },
          },
          run: (a) => ran.push(a),
          robotTool: { force: 0, speed: 0 },
        },
      ],
      {
        robot: robot.signer,
        grant: VECTOR.grants.rateTwoAnHour,
        trust: { [operator.did]: operator.pin },
        nearHumans: () => false,
        trail: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'er2-')), 'robot-audit.jsonl'),
      },
    );
    const words = robotRefusalWords('move_arm', 'rate_not_counted');
    for (let i = 0; i < 3; i++) {
      expect(await rt.call('move_arm', { x: 0.4, y: 0.5, z: 0.2 })).toEqual({ error: words });
    }
    expect(words).toContain('cannot count call rates yet, so every call under this grant is refused');
    expect(ran).toEqual([]);
    await expect(
      issueRobotGrant(operator.signer, {
        robot: robot.did,
        tools: ['move_arm'],
        area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
        rate: { limit: 30, window: 'PT1M' },
        validSeconds: 60,
      }),
    ).rejects.toThrow(/cannot count call rates yet\. Install a newer core/);
  });
});
