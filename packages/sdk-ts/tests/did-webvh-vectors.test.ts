/**
 * did:webvh v1.0 (src/did-webvh.ts) against the shared vector at
 * test-vectors/did-webvh/vector.json, which every language runs: the same
 * parts and URL for every DID, and for every log the same resolution or the
 * same error code, text and entry number.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import {
  createDidWebvhLog,
  DEFAULT_WEBVH_LIMITS,
  DID_WEBVH_MAX_DEPTH,
  DID_WEBVH_MAX_FUTURE_SECONDS,
  DidWebvhError,
  didWebvhToUrl,
  parseDidWebvh,
  verifyDidWebvhLog,
  type VerifyDidWebvhLogOptions,
} from '../src/did-webvh';
import { privateKey } from './did-webvh-helpers';

const VECTOR = path.join(__dirname, '..', '..', '..', 'test-vectors', 'did-webvh', 'vector.json');
const v = JSON.parse(fs.readFileSync(VECTOR, 'utf8'));

function outcome(run: () => unknown): unknown {
  try {
    return { ok: run() };
  } catch (e) {
    if (!(e instanceof DidWebvhError)) throw e;
    return { error: { code: e.code, text: e.text, entry: e.entry } };
  }
}

describe('did:webvh vector: defaults', () => {
  it('has the same default limits', () => {
    expect(v.defaults).toEqual({
      ...DEFAULT_WEBVH_LIMITS,
      maxDepth: DID_WEBVH_MAX_DEPTH,
      maxFutureSeconds: DID_WEBVH_MAX_FUTURE_SECONDS,
    });
  });
  it('holds every case the reference wrote', () => {
    expect(v.parse.length).toBe(86);
    expect(v.logs.length).toBe(185);
    expect(v.create.length).toBe(3);
  });
});

describe('did:webvh vector: parse', () => {
  for (const c of v.parse) {
    it(`${c.name} (${c.intent})`, () => {
      if (c.expected.error) {
        const got = outcome(() => parseDidWebvh(c.did));
        expect(got).toEqual({ error: { ...c.expected.error, entry: null } });
        expect(outcome(() => didWebvhToUrl(c.did))).toEqual(got);
        return;
      }
      const parts = parseDidWebvh(c.did);
      expect(parts).toEqual({
        did: c.did,
        scid: c.expected.scid,
        host: c.expected.host,
        port: c.expected.port,
        path: c.expected.path,
      });
      expect(didWebvhToUrl(c.did)).toBe(c.expected.url);
      expect(c.intent).toBe('ok');
    });
  }
});

describe('did:webvh vector: logs', () => {
  for (const c of v.logs) {
    it(`${c.name} (${c.intent})`, () => {
      const bytes =
        c.log_b64 !== undefined
          ? new Uint8Array(Buffer.from(c.log_b64, 'base64'))
          : new TextEncoder().encode(c.log);
      const options: VerifyDidWebvhLogOptions = { now: c.now };
      const given = c.options ?? {};
      for (const name of ['versionId', 'versionTime', 'versionNumber', 'seenVersionId', 'limits']) {
        if (given[name] !== undefined) (options as Record<string, unknown>)[name] = given[name];
      }
      const got = outcome(() => verifyDidWebvhLog(c.did, bytes, options));
      if (c.expected.error) {
        expect(got).toEqual({ error: c.expected.error });
        expect(c.intent).toBe(c.expected.error.code);
        return;
      }
      expect(got).toEqual({
        ok: {
          document: c.expected.document,
          metadata: c.expected.metadata,
          versionNumber: c.expected.versionNumber,
          latestVersionId: c.expected.latestVersionId,
        },
      });
      expect(c.intent).toBe('ok');
    });
  }
});

describe('did:webvh vector: create', () => {
  for (const c of v.create) {
    it(`${c.name}`, () => {
      const { did, log } = createDidWebvhLog(privateKey(c.seed), c.domain, c.path, c.now);
      expect({ did, url: didWebvhToUrl(did), log: new TextDecoder().decode(log) }).toEqual(c.expected);
    });
  }

  it('the example log is the first case', () => {
    const example = fs.readFileSync(path.join(path.dirname(VECTOR), 'example.jsonl'), 'utf8');
    expect(example).toBe(v.create[0].expected.log);
  });
});
