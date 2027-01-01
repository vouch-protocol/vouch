/**
 * Printing an AgentIdentity or a Signer shows its DID and no secret key:
 * console.log, util.inspect, string templates and JSON.stringify alike.
 */

import { inspect } from 'util';

import { describe, expect, it } from 'vitest';

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { AgentIdentity, Signer, generateIdentity, generateMLDSAKeyPair } from '../src';
import { generateSLHDSA128KeyPair } from '../src/data-integrity-hybrid';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

type Secret = string | RegExp;

/**
 * A byte array as inspect may print it: eight of its bytes, with any spacing.
 * An ML-DSA secret key starts with bytes its public key holds too, so for a
 * long key they are taken from the middle.
 */
function bytesForm(bytes: Uint8Array): RegExp {
  const from = bytes.length > 256 ? 128 : 0;
  return new RegExp(`\\b${Array.from(bytes.subarray(from, from + 8)).join('[,\\s]+')}\\b`);
}

function bytesSecrets(bytes: Uint8Array): Secret[] {
  return [Buffer.from(bytes).toString('base64'), Buffer.from(bytes).toString('base64url'), bytesForm(bytes)];
}

function secretsOf(agent: AgentIdentity): Secret[] {
  const identity = (agent as unknown as { identity: { privateKeyJwk: string; additionalKeys?: { privateKey: Uint8Array }[] } })
    .identity;
  const secrets: Secret[] = [identity.privateKeyJwk, JSON.parse(identity.privateKeyJwk).d as string];
  for (const key of identity.additionalKeys ?? []) secrets.push(...bytesSecrets(key.privateKey));
  const signer = agent.signer as unknown as { mldsaSecretKey?: Uint8Array };
  if (signer.mldsaSecretKey) secrets.push(...bytesSecrets(signer.mldsaSecretKey));
  return secrets;
}

function assertHidden(text: string, secrets: Secret[]): void {
  for (const secret of secrets) {
    if (typeof secret === 'string') expect(text).not.toContain(secret);
    else expect(text).not.toMatch(secret);
  }
}

describe('printing a value that holds a private key', () => {
  it('shows no secret key', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const secrets = secretsOf(agent);
    expect(secrets.length).toBeGreaterThan(5);
    for (const value of [agent, agent.signer, { held: agent }, [agent.signer]]) {
      const texts = [
        inspect(value),
        inspect(value, { showHidden: true, depth: 10 }),
        `${JSON.stringify(value)}`,
      ];
      for (const text of texts) {
        assertHidden(text, secrets);
        expect(text).toContain(agent.did);
      }
    }
    expect(JSON.parse(JSON.stringify(agent))).toEqual({ did: agent.did, publicKeyJwk: agent.publicKeyJwk });
  });

  it('copies no secret key', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const secrets = secretsOf(agent);
    expect(Object.keys(agent)).not.toContain('identity');
    expect(Object.keys(agent)).not.toContain('signerInstance');
    const names: string[] = [];
    for (const name in agent.signer) names.push(name);
    expect(names).not.toContain('mldsaSecretKey');
    expect(names).not.toContain('rawPrivateKeyPromise');
    const copies = [
      inspect({ ...agent }, { depth: 10 }),
      inspect({ ...agent.signer }, { depth: 10 }),
      JSON.stringify(Object.assign({}, agent)),
      JSON.stringify(Object.assign({}, agent.signer)),
      inspect(Object.entries(agent), { depth: 10 }),
      inspect(Object.entries(agent.signer), { depth: 10 }),
    ];
    for (const text of copies) assertHidden(text, secrets);
    // Saving the identity keeps the store hidden too.
    const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-printed-'));
    await agent.save(undefined, { keyDir, password: 'pw-for-a-test' });
    fs.rmSync(keyDir, { recursive: true, force: true });
    expect(Object.keys(agent)).not.toContain('store');
    assertHidden(inspect({ ...agent }, { depth: 10 }), secrets);
  });

  it('copies no secret key of a signer with an SLH-DSA key or a backend', async () => {
    const keys = await generateIdentity('agent.example.com');
    const ml = generateMLDSAKeyPair();
    const slh = generateSLHDSA128KeyPair();
    const signer = new Signer({
      privateKey: keys.privateKeyJwk,
      did: keys.did!,
      mldsaKey: { publicKey: ml.publicKey, secretKey: ml.secretKey },
      slhdsa128SecretKey: slh.secretKey,
    });
    const secrets: Secret[] = [
      keys.privateKeyJwk,
      JSON.parse(keys.privateKeyJwk).d as string,
      ...bytesSecrets(ml.secretKey),
      ...bytesSecrets(slh.secretKey),
    ];
    for (const text of [inspect({ ...signer }, { depth: 10 }), JSON.stringify(Object.assign({}, signer))]) {
      assertHidden(text, secrets);
    }
    const backend = Signer.fromBackend(keys.did!, keys.publicKeyJwk, () => new Uint8Array(64));
    expect(Object.keys(backend)).not.toContain('signFunc');
  });
});
