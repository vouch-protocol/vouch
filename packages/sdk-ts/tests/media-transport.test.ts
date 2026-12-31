/** The media, transport and tool vectors (mt-vec1, mt-vec2), and the SDK's functions. */
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { core, ruleCall } from '../src/core';
import { encodeEd25519Public } from '../src/multikey';
import * as media from '../src/media';
import * as tools from '../src/tools';
import * as transport from '../src/transport';

const ENTRY = {
  media: 'mediaRules',
  transport: 'transportRules',
  tool: 'toolRules',
} as const;

const cases = ['media/mt-vec1', 'transport/mt-vec2'].flatMap(
  (name) => JSON.parse(readFileSync(join(__dirname, `../../../test-vectors/${name}.json`), 'utf8')).cases,
);

/** The sound the vectors name by its number of samples. */
function testSound(samples: number): Uint8Array {
  const out = new Uint8Array(samples * 2);
  const view = new DataView(out.buffer);
  for (let i = 0; i < samples; i++) view.setInt16(i * 2, ((i * 7919) % 20001) - 10000, true);
  return out;
}

function agent() {
  const pair = generateKeyPairSync('ed25519');
  const seed = pair.privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32);
  const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const did = encodeEd25519Public(new Uint8Array(publicKey));
  return {
    seed: new Uint8Array(seed),
    seedB64: seed.toString('base64'),
    did: `did:key:${did}`,
  };
}

// The vectors hold records with one signature.
const SIGNS = ['recordSign', 'recordFinish', 'provenanceSign', 'attributionRecord', 'attributionFinalize', 'toolSign'];
const CHECKS = ['recordStep', 'provenanceVerify', 'replayCheck', 'attributionVerify', 'attributionBlame', 'toolCheck'];
function oneSignature(request: any) {
  if (SIGNS.includes(request.fn)) return { postQuantum: false, ...request };
  if (CHECKS.includes(request.fn)) return { requirePostQuantum: false, ...request };
  return request;
}

describe('shared vectors', () => {
  it.each(cases.map((c) => [c.name, c]))('%s', (_name, c: any) => {
    const run = () => {
      if (c.rules !== 'bytes')
        return {
          answer: ruleCall<any>(ENTRY[c.rules as keyof typeof ENTRY], oneSignature(c.request)),
        };
      const data = c.dataB64 ? new Uint8Array(Buffer.from(c.dataB64, 'base64')) : testSound(c.sound);
      const answer = JSON.parse(core().mediaBytes(JSON.stringify(c.request), data));
      return { answer, data };
    };
    if (c.error) {
      expect(run).toThrow();
      return;
    }
    const { answer, data } = run();
    // The vectors are older than the member that names who was checked on one signature.
    delete answer.oneSignature;
    expect(answer).toEqual(c.expect);
    if (c.markFound) {
      const found = media.detectWatermark(data!, {
        sampleRate: c.request.sampleRate,
      });
      expect(found.payloadHash).toBe((answer as { payloadHash: string }).payloadHash);
      // The very same samples on every platform.
      expect(media.computeFileDigest(data!)).toBe(c.markedDigest);
    }
  });
});

describe('media', () => {
  it('signs a record, and refuses tamper, another key and another file', () => {
    const me = agent();
    const other = agent();
    const file = new TextEncoder().encode('picture');
    const { record } = media.signImageNative(file, me.seed, {
      did: me.did,
      displayName: 'Ana',
    });
    expect(media.verifyImageNative(file, record).valid).toBe(true);
    expect(media.verifyImageNative(new TextEncoder().encode('picture!'), record).valid).toBe(false);
    expect(media.verifyImageNative(file, record, { publicKey: other.did }).valid).toBe(false);
    expect(media.verifyImageNative(file, record.replace('Ana', 'Eve')).valid).toBe(false);
    expect(media.verifyImageNative(file, 'not a record').valid).toBe(false);
    expect(() =>
      media.signImageNative(file, me.seed, {
        did: other.did,
        displayName: 'Ana',
      }),
    ).toThrow();
  });

  it('marks a sound and finds the mark, leaving the input as it was', () => {
    const sound = testSound(220_500);
    const before = sound.slice();
    const marked = media.embedWatermark(sound, {
      sampleRate: 44100,
      did: agent().did,
    }).sound;
    expect(sound).toEqual(before);
    expect(media.detectWatermark(marked, { sampleRate: 44100 }).valid).toBe(true);
    expect(media.detectWatermark(sound, { sampleRate: 44100 }).valid).toBe(false);
  });
});

describe('transport', () => {
  const build = () =>
    transport.buildEnvelope({
      from: 'did:web:a.example',
      to: 'did:web:b.example',
      payload: '{"issuer":"did:web:a.example"}',
    }).wire as string;
  const fixed = (name: string, to: string | null): transport.Transport => ({
    name,
    canRoute: () => true,
    resolve: () => to,
    send: (_wire, where) => {
      if (where === 'down') throw new transport.TransportUnavailable('it is down');
      return {};
    },
  });

  it('falls back in order and never routes an altered envelope', async () => {
    const wire = build();
    const manager = new transport.TransportManager([
      fixed('udna', null),
      fixed('relay', 'down'),
      fixed('http', 'https://b.example/inbox'),
    ]);
    const delivered = await manager.dispatch(wire);
    expect(delivered.transport).toBe('http');
    expect(delivered.attempts).toEqual(['udna', 'relay', 'http']);
    const altered = wire.replace('did:web:a.example"}', 'did:web:evil.example"}');
    await expect(manager.dispatch(altered)).rejects.toThrow(transport.PayloadIntegrityError);
    await expect(new transport.TransportManager([fixed('relay', 'down')]).dispatch(wire)).rejects.toThrow(
      'no transport could deliver to did:web:b.example (tried: relay): it is down',
    );
    expect(() => new transport.TransportManager([])).toThrow();
  });

  it('refuses a changed or replayed route and a changed tool', () => {
    const me = agent();
    const built = transport.buildRouteRecord({
      seedB64: me.seedB64,
      did: me.did,
      endpoint: 'https://a.example/inbox',
    });
    expect(transport.verifyRouteRecord({ record: built.record }).valid).toBe(true);
    const moved = built.record.replace('a.example', 'evil.example');
    expect(transport.verifyRouteRecord({ record: moved }).valid).toBe(false);
    const replay = transport.acceptRouteRecord({
      record: built.record,
      did: me.did,
      highestSeq: built.seq + 1,
    });
    expect(replay.refused).toBeTruthy();
    expect(transport.parseUdnaAddress(transport.udnaAddress(me.did)).did).toBe(me.did);
    expect(transport.inboxUrl(me.did).inbox).toBeNull();

    const tool = JSON.stringify({ name: 'read', description: 'Reads.' });
    const signed = tools.signTool({ seedB64: me.seedB64, did: me.did, tool }).tool as string;
    const ask = (text: string) => tools.checkTool({ tool: text, publishers: { [me.did]: me.did } }).allowed;
    expect(ask(signed)).toBe(true);
    expect(ask(signed.replace('Reads.', 'Sends.'))).toBe(false);
    expect(ask(tool)).toBe(false);
    expect(tools.scanText('nothing').findings).toEqual([]);
  });
});
