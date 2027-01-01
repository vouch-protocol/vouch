/**
 * did:webvh v1.0 resolution (src/did-webvh.ts): the DID, the log, the fetch.
 *
 * Adversarial by default, rule for rule with the Python reference's tests:
 * every refusal, every limit, pre-rotation, rotation signed by the previous
 * keys, logs chained to the "{SCID}" placeholder, truncation and forks, the
 * version queries, and the fetch's error codes. The shared vectors are run by
 * did-webvh-vectors.test.ts; this file checks the rules directly and the
 * reference values that come from the spec and the did:webvh test suite.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as https from 'https';
import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { legacyProofDigest, verifyProof } from '../src/data-integrity';
import {
  createDidWebvhLog,
  DEFAULT_WEBVH_LIMITS,
  DEFAULT_WEBVH_RECORD,
  DID_WEBVH_ACCEPT,
  DidWebvhError,
  didWebvhToUrl,
  isDidWebvh,
  MemoryVersionRecord,
  parseDidWebvh,
  resolveDidWebvh,
  resolveDidWebvhDocument,
  verifyDidWebvhLog,
  webvhLimits,
  type VerifyDidWebvhLogOptions,
} from '../src/did-webvh';
import { isWeakEd25519Point } from '../src/ed25519-strict';
import { canonicalize } from '../src/jcs';
import { b58decode, b58encode, ED25519_PUB_PREFIX } from '../src/multikey';
import { connectAndRead, SafeFetchError } from '../src/safe-fetch';
import { ProtocolTimeError } from '../src/timefmt';
import {
  at,
  basic,
  deactivated,
  didKeyVm,
  documentFor,
  genesis,
  keyHash,
  Log,
  makeProof,
  mk,
  mldsaMultikey,
  multi,
  multihash,
  NOW,
  preRotated,
  privateKey,
  S,
  serialize,
  suite,
  suiteEntries,
  TEMPLATE,
} from './did-webvh-helpers';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;

const enc = (text: string) => new TextEncoder().encode(text);

function caught(run: () => unknown): DidWebvhError {
  try {
    run();
  } catch (e) {
    if (e instanceof DidWebvhError) return e;
    throw e;
  }
  throw new Error('expected a DidWebvhError');
}

function refused(
  code: string,
  text: string,
  did: string,
  log: Uint8Array,
  entry: number | null = null,
  options: VerifyDidWebvhLogOptions = {}
): DidWebvhError {
  const e = caught(() => verifyDidWebvhLog(did, log, { now: NOW, ...options }));
  expect([e.code, e.message, e.entry]).toEqual([code, text, entry]);
  return e;
}

function ok(did: string, log: Uint8Array, options: VerifyDidWebvhLogOptions = {}) {
  return verifyDidWebvhLog(did, log, { now: NOW, ...options });
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value));
}

// =============================================================================
// The DID
// =============================================================================

describe('the DID', () => {
  const good: Array<[string, string, number | null, string[], string]> = [
    [`did:webvh:${S}:example.com`, 'example.com', null, [], 'https://example.com/.well-known/did.jsonl'],
    [`did:webvh:${S}:issuer.example.com`, 'issuer.example.com', null, [], 'https://issuer.example.com/.well-known/did.jsonl'],
    [`did:webvh:${S}:example.com:dids:issuer`, 'example.com', null, ['dids', 'issuer'], 'https://example.com/dids/issuer/did.jsonl'],
    [`did:webvh:${S}:example.com%3A3000:dids:issuer`, 'example.com', 3000, ['dids', 'issuer'], 'https://example.com:3000/dids/issuer/did.jsonl'],
    [`did:webvh:${S}:example.com%3a3000`, 'example.com', 3000, [], 'https://example.com:3000/.well-known/did.jsonl'],
    [
      `did:webvh:${S}:xn--jp-cd2fp15c.xn--fsq.jp:%e7%94%a8%e6%88%b7`,
      'xn--jp-cd2fp15c.xn--fsq.jp',
      null,
      ['用户'],
      'https://xn--jp-cd2fp15c.xn--fsq.jp/%E7%94%A8%E6%88%B7/did.jsonl',
    ],
    [`did:webvh:${S}:example.com:%41b%2Dc%5Fd%2Ee:a%7eb`, 'example.com', null, ['Ab-c_d.e', 'a~b'], 'https://example.com/Ab-c_d.e/a~b/did.jsonl'],
    [`did:webvh:${S}:EXAMPLE.COM`, 'example.com', null, [], 'https://example.com/.well-known/did.jsonl'],
    [`did:webvh:${S}:ex%61mple.com`, 'example.com', null, [], 'https://example.com/.well-known/did.jsonl'],
  ];
  for (const [did, host, port, segments, url] of good) {
    it(`splits ${did} into its parts and its log URL`, () => {
      expect(parseDidWebvh(did)).toEqual({ did, scid: S, host, port, path: segments });
      expect(didWebvhToUrl(did)).toBe(url);
    });
  }

  it('encodes path segments again with uppercase hex', () => {
    const did = `did:webvh:${S}:example.com:a%20b:a%3fb%23c`;
    expect(parseDidWebvh(did).path).toEqual(['a b', 'a?b#c']);
    expect(didWebvhToUrl(did)).toBe('https://example.com/a%20b/a%3Fb%23c/did.jsonl');
  });

  it('keeps a leading U+FEFF in a decoded segment, as the reference does', () => {
    expect(parseDidWebvh(`did:webvh:${S}:example.com:%EF%BB%BFa`).path).toEqual(['﻿a']);
  });

  const malformed: Array<[string, string]> = [
    ['did:web:example.com', 'not a did:webvh DID'],
    [`DID:WEBVH:${S}:example.com`, 'not a did:webvh DID'],
    ['did:webvh:{SCID}:example.com', 'the SCID is not 46 base58btc characters'],
    [`did:webvh:${S.slice(0, -1)}l:example.com`, 'the SCID is not 46 base58btc characters'],
    [`did:webvh:${S}`, 'a did:webvh DID needs a domain after the SCID'],
    [`did:webvh:${S}:example`, 'a did:webvh domain needs at least two labels'],
    [`did:webvh:${S}:localhost`, 'a did:webvh domain needs at least two labels'],
    [`did:webvh:${S}:app.localhost`, 'localhost is not a did:webvh domain'],
    [`did:webvh:${S}:127.0.0.1`, 'the domain is an IP address, not a domain name'],
    [`did:webvh:${S}:127%2E0%2E0%2E1`, 'a did:webvh domain needs at least two labels'],
    [`did:webvh:${S}:127.0%2E0%2E1`, 'the domain is an IP address, not a domain name'],
    [`did:webvh:${S}:127.1`, 'the domain is an IP address, not a domain name'],
    [`did:webvh:${S}:0x7f.1`, 'the domain is an IP address, not a domain name'],
    [`did:webvh:${S}:a.0X7F`, 'the domain is an IP address, not a domain name'],
    [`did:webvh:${S}:127.0.0.1%3a8080`, 'the domain is an IP address, not a domain name'],
    [`did:webvh:${S}:[::1]`, 'the domain holds a character a did:webvh domain cannot'],
    [`did:webvh:${S}:example.com%3A0`, 'the port must be 1 to 65535, with no leading zero'],
    [`did:webvh:${S}:example.com%3A080`, 'the port must be 1 to 65535, with no leading zero'],
    [`did:webvh:${S}:example.com%3A65536`, 'the port must be 1 to 65535, with no leading zero'],
    [`did:webvh:${S}:example.com%3A`, 'a percent-encoded colon may only come before the port'],
    [`did:webvh:${S}:exa%3Ample.com`, 'a percent-encoded colon may only come before the port'],
    [`did:webvh:${S}:example.com%3A1%3a2`, 'the domain has more than one port separator'],
    [`did:webvh:${S}:example.com.`, 'a did:webvh domain label is empty'],
    [`did:webvh:${S}:a%2E.example.com`, 'a did:webvh domain label is empty'],
    [
      `did:webvh:${S}:${'a'.repeat(64)}.example.com`,
      'a domain label must be 1 to 63 letters, digits or hyphens, not starting or ending with a hyphen',
    ],
    [`did:webvh:${S}:bücher.example.com`, 'the domain holds a character a did:webvh domain cannot'],
    [`did:webvh:${S}:b%FFcher.example.com`, 'the domain does not decode to UTF-8 text'],
    [`did:webvh:${S}:example.com::x`, 'a did:webvh path segment is empty'],
    [`did:webvh:${S}:example.com:..:admin`, 'a did:webvh path segment is . or ..'],
    [`did:webvh:${S}:example.com:%2e%2E`, 'a did:webvh path segment is . or ..'],
    [`did:webvh:${S}:example.com:a%2Fb`, 'a did:webvh path segment holds /, \\ or a control character'],
    [`did:webvh:${S}:example.com:a%5cb`, 'a did:webvh path segment holds /, \\ or a control character'],
    [`did:webvh:${S}:example.com:a%00`, 'a did:webvh path segment holds /, \\ or a control character'],
    [`did:webvh:${S}:example.com:%E3%80%80a`, 'a did:webvh path segment begins or ends with whitespace'],
    [`did:webvh:${S}:example.com:%C3`, 'a did:webvh path segment does not decode to UTF-8 text'],
    [`did:webvh:${S}:example.com:a~b`, 'a did:webvh path segment holds a character it cannot'],
    [`did:webvh:${S}:127.0.0.1#x`, 'the domain is an IP address, not a domain name'],
  ];
  for (const [did, text] of malformed) {
    it(`refuses ${JSON.stringify(did.slice(0, 80))} as invalid`, () => {
      const e = caught(() => parseDidWebvh(did));
      expect([e.code, e.message, e.entry]).toEqual(['invalidDid', text, null]);
      expect(() => didWebvhToUrl(did)).toThrow(DidWebvhError);
    });
  }

  const unsupported: Array<[string, string]> = [
    [`did:webvh:${S}:b%C3%BCcher.example.com`, 'internationalized domains must be written in their A-label (xn--) form'],
    [`did:webvh:${S}:example.com/whois`, 'did:webvh DID URLs (a path, query or fragment) are not supported'],
    [`did:webvh:${S}:example.com?versionId=1`, 'did:webvh DID URLs (a path, query or fragment) are not supported'],
    [`did:webvh:${S}:example.com#key-1`, 'did:webvh DID URLs (a path, query or fragment) are not supported'],
  ];
  for (const [did, text] of unsupported) {
    it(`refuses ${did} as unsupported`, () => {
      const e = caught(() => parseDidWebvh(did));
      expect([e.code, e.message]).toEqual(['unsupported', text]);
    });
  }

  it('refuses a DID that is not text', () => {
    for (const value of [null, undefined, 7, enc('did:webvh:x'), {}]) {
      const e = caught(() => parseDidWebvh(value));
      expect([e.code, e.message]).toEqual(['invalidDid', 'not a did:webvh DID']);
    }
  });

  it('keeps the trailing colon on each prefix', () => {
    expect(isDidWebvh(`did:webvh:${S}:example.com`)).toBe(true);
    expect(isDidWebvh('did:web:example.com')).toBe(false);
    expect(isDidWebvh('did:webvhx:example.com')).toBe(false);
    expect(isDidWebvh(7)).toBe(false);
    expect(`did:webvh:${S}:example.com`.startsWith('did:web:')).toBe(false);
  });

  it('has an error with a stable code, a fixed text and an entry', () => {
    const error = new DidWebvhError('invalidDid', 'a text', 3);
    expect(error).toBeInstanceOf(Error);
    expect([error.code, error.text, error.entry, error.message, error.name]).toEqual([
      'invalidDid',
      'a text',
      3,
      'a text',
      'DidWebvhError',
    ]);
    expect(new DidWebvhError('notFound', 'x').entry).toBeNull();
  });
});

// =============================================================================
// Reference values from the spec and the did:webvh test suite
// =============================================================================

describe('reference values', () => {
  it('reproduces the spec entry hash example', () => {
    // specification.md, "Generate Entry Hash": the example entry and its hash.
    const example =
      '{"versionId": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE", "versionTime": ' +
      '"2025-04-01T17:39:50Z", "parameters": {"witness": {"threshold": 2, "witnesses": ' +
      '[{"id": "did:key:z6Mkkc51mg2vpQzKWAbWQZupeGYhowaBjYkmvcKMTqteqHB4", "weight": 1}, ' +
      '{"id": "did:key:z6MkuDdJdKLCgwZuQuEi9xG6LVgJJ9Tebr74CXPYPSumqgJs", "weight": 1}, ' +
      '{"id": "did:key:z6MkoSWmQyp4fTk4ZQy4KUsss9dFX51XfEUzKKKj1J1JUsrF", "weight": 1}]}, ' +
      '"updateKeys": ["z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr"], "nextKeyHashes": ' +
      '["QmZreDcjvWEpyRFznQeExWNCsvMLk5i59AcRJJuQC8UodJ"], "method": "did:webvh:0.5", ' +
      '"scid": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE"}, "state": {"@context": ' +
      '["https://www.w3.org/ns/did/v1"], "id": ' +
      '"did:webvh:QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE:domain.example"}}';
    expect(multihash(JSON.parse(example))).toBe('QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ');
  });

  it('rebuilds the suite basic-create log byte for byte from seed 1', () => {
    const entry = suiteEntries('basic-create/python')[0];
    const params = entry.parameters as Obj;
    const scid = params.scid as string;
    expect(mk(1)).toBe((params.updateKeys as string[])[0]);
    const body: Obj = { ...entry };
    delete body.proof;
    const prelim = JSON.parse(JSON.stringify(body).split(scid).join('{SCID}'));
    prelim.versionId = '{SCID}';
    expect(multihash(prelim)).toBe(scid);
    expect(entry.versionId).toBe('1-' + multihash({ ...body, versionId: scid }));
    const proof = (entry.proof as Obj[])[0];
    expect(makeProof(body, 1, { created: proof.created as string })).toEqual(proof);
  });

  it('matches the suite pre-rotation hashes', () => {
    const entries = suiteEntries('pre-rotation-consume/python');
    expect(entries.map((e) => (e.parameters as Obj).nextKeyHashes)).toEqual([[keyHash(2)], [keyHash(3)], [keyHash(4)]]);
    expect(entries.map((e) => (e.parameters as Obj).updateKeys)).toEqual([[mk(1)], [mk(2)], [mk(3)]]);
  });

  it('resolves the suite logs to their states', () => {
    for (const name of ['basic-update/rust', 'key-rotation/python', 'pre-rotation-consume/dart', 'multi-update/java']) {
      const entries = suiteEntries(name);
      const result = ok((entries[0].state as Obj).id as string, suite(name));
      expect(result.document).toEqual(entries[entries.length - 1].state);
      expect(result.versionNumber).toBe(entries.length);
    }
  });
});

// =============================================================================
// The log: accepted logs and what a resolution holds
// =============================================================================

describe('a resolution', () => {
  it('is the latest state with metadata', () => {
    const log = multi();
    const result = ok(log.did, log.bytes());
    expect(result.document.id).toBe(log.did);
    expect(result.document).toEqual(log.entries[2].state);
    expect(result.versionNumber).toBe(3);
    expect(result.latestVersionId).toBe(log.entries[2].versionId);
    expect(result.metadata).toEqual({
      versionId: log.entries[2].versionId,
      versionTime: at(2),
      created: at(0),
      updated: at(2),
      scid: log.scid,
      portable: false,
      deactivated: false,
      ttl: '3600',
      witness: {},
      watchers: [],
    });
    expect(result.document.assertionMethod).toEqual([log.did + '#key-1']);
  });

  it('is a fresh copy every time', () => {
    const log = basic();
    const raw = log.bytes();
    const first = ok(log.did, raw);
    first.document.id = 'changed';
    first.metadata.watchers.push('x');
    const again = ok(log.did, raw);
    expect(again.document.id).toBe(log.did);
    expect(again.metadata.watchers).toEqual([]);
  });

  it('uses the current time when now is left out', () => {
    const log = basic();
    expect(verifyDidWebvhLog(log.did, log.bytes()).versionNumber).toBe(1);
  });

  it('refuses a now that is not a time', () => {
    const log = basic();
    expect(() => verifyDidWebvhLog(log.did, log.bytes(), { now: '2026-11-30T00:00:00' })).toThrow(ProtocolTimeError);
    expect(() => verifyDidWebvhLog(log.did, log.bytes(), { now: new Date(NaN) })).toThrow(ProtocolTimeError);
  });

  it('takes any Uint8Array, a Buffer too, and refuses text', () => {
    const log = basic();
    expect(ok(log.did, Buffer.from(log.bytes())).versionNumber).toBe(1);
    expect(() => ok(log.did, log.text() as unknown as Uint8Array)).toThrow(TypeError);
  });
});

// =============================================================================
// Bytes and JSON
// =============================================================================

describe('bytes and JSON', () => {
  it('refuses at the byte level', () => {
    const log = multi();
    const text = log.text();
    const lines = log.lines();
    const did = log.did;
    refused('invalidDid', 'the DID log is empty', did, new Uint8Array());
    refused('invalidDid', 'the DID log has a blank line', did, enc('\n'), 1);
    refused('invalidDid', 'the DID log starts with a byte order mark', did, Uint8Array.from([0xef, 0xbb, 0xbf, ...enc(text)]));
    refused('invalidDid', 'the DID log is not UTF-8 text', did, Uint8Array.from([...enc(text), 0xc0, 0xaf, 0x0a]));
    refused('invalidDid', 'the DID log is not UTF-8 text', did, Uint8Array.from([...enc(text), 0xed, 0xa0, 0x80, 0x0a]));
    refused('invalidDid', 'the DID log uses CRLF line endings', did, enc(text.split('\n').join('\r\n')), 1);
    refused('invalidDid', 'the DID log has a blank line', did, enc(lines[0] + '\n\n' + lines[1] + '\n'), 2);
    refused('invalidDid', 'the DID log has a blank line', did, enc(text + '\n'), 4);
    refused('invalidDid', 'a DID log line is not one JSON object', did, enc(lines[0] + ' \n'), 1);
    refused('invalidDid', 'a DID log line is not one JSON object', did, enc('7\n'), 1);
    expect(ok(did, enc(text.slice(0, -1))).versionNumber).toBe(3); // no final newline
  });

  it('refuses at the JSON level', () => {
    const log = basic();
    const line = log.lines()[0];
    const did = log.did;
    const one = (t: string) => enc(t + '\n');
    const inject = (member: string) => line.replace('"authentication":', `${member},"authentication":`);
    refused('invalidDid', 'a DID log line repeats a member name', did, one('{"proof":[],' + line.slice(1)), 1);
    refused('invalidDid', 'a DID log line repeats a member name', did, one(inject('"authentication":[]')), 1);
    for (const value of ['"\\ud800"', '"\\udfff"', '"a\\ud83d"', '"\\ude00b"']) {
      refused('invalidDid', 'a DID log line holds text that is not valid Unicode', did, one(inject(`"note":${value}`)), 1);
    }
    refused('invalidDid', 'a DID log line holds text that is not valid Unicode', did, one(inject('"\\ud800":1')), 1);
    // A pair written as two escapes is one character, not a lone surrogate.
    const emoji = new Log().create([1], at(0), genesis([1]), documentFor(TEMPLATE, { extra: { note: '\u{1f600}' } }));
    const escapedPair = emoji.lines()[0].replace('\u{1f600}', '\\ud83d\\ude00');
    expect(escapedPair).toContain('\\ud83d\\ude00');
    expect(ok(emoji.did, one(escapedPair)).document.note).toBe('\u{1f600}');
    const numberText = 'a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly';
    for (const value of ['9007199254740992', '-9007199254740992', '1e16', '1e400', '123456789012345678901234567890']) {
      refused('invalidDid', numberText, did, one(inject(`"n":${value}`)), 1);
    }
    for (const value of ['NaN', 'Infinity', '-Infinity', '01', '1.', '+1', "'x'"]) {
      refused('invalidDid', 'a DID log line is not valid JSON', did, one(inject(`"n":${value}`)), 1);
    }
    refused('invalidDid', 'a DID log line is not valid JSON', did, one(line.slice(0, -2) + '}'), 1);
    refused('invalidDid', 'a DID log line is not valid JSON', did, one(line + ' {}'), 1);
  });

  it('accepts the largest safe numbers and keeps a member named __proto__ as data', () => {
    const log = new Log().create([1], at(0), genesis([1]), documentFor(TEMPLATE, {
      extra: { n: [9007199254740991, -9007199254740991, 1.5, 1e15] },
    }));
    expect(ok(log.did, log.bytes()).document.n).toEqual([9007199254740991, -9007199254740991, 1.5, 1e15]);
    const line = basic().lines()[0];
    const withProto = line.replace('"authentication":', '"__proto__":{"polluted":true},"authentication":');
    // The SCID no longer matches, but the member is read as data first.
    const e = caught(() => verifyDidWebvhLog(basic().did, enc(withProto + '\n'), { now: NOW }));
    expect(e.message).toBe('the SCID is not the hash of the first entry');
    expect(({} as Obj).polluted).toBeUndefined();
  });

  it('limits nesting to 64 levels, counted on the raw line', () => {
    const inner = JSON.parse('['.repeat(62) + ']'.repeat(62));
    const fine = new Log().create([1], at(0), genesis([1]), documentFor(TEMPLATE, { extra: { deep: inner } }));
    expect(ok(fine.did, fine.bytes()).versionNumber).toBe(1);
    const deeper = fine.lines()[0].replace('"deep":', '"deep":[').replace(']]]', ']]]]');
    refused('invalidDid', 'a DID log line is nested too deeply', fine.did, enc(deeper + '\n'), 1);
    // Brackets inside strings are not nesting.
    const text = new Log().create([1], at(0), genesis([1]), documentFor(TEMPLATE, { extra: { t: '['.repeat(500) } }));
    expect(ok(text.did, text.bytes()).versionNumber).toBe(1);
  });

  it('refuses entries of the wrong shape', () => {
    const log = basic();
    const did = log.did;
    const entry = log.entries[0];
    const withChange = (change: (e: Obj) => void) => {
      const changed = clone(entry);
      change(changed);
      return serialize([changed]);
    };
    refused('invalidDid', 'a DID log entry has a member did:webvh does not define', did, withChange((e) => (e['@context'] = [])), 1);
    refused('invalidDid', 'a DID log entry is missing a member', did, withChange((e) => delete e.parameters), 1);
    for (const [member, value] of [
      ['versionId', 1],
      ['versionTime', null],
      ['parameters', []],
      ['state', 'x'],
    ] as Array<[string, unknown]>) {
      refused('invalidDid', 'a DID log entry member has the wrong type', did, withChange((e) => (e[member] = value)), 1);
    }
    for (const value of [{}, [], 'x', null]) {
      refused('invalidDid', "a DID log entry's proof is not a non-empty list", did, withChange((e) => (e.proof = value)), 1);
    }
    refused(
      'invalidDid',
      "a DID log entry's proof is not a JSON object",
      did,
      withChange((e) => (e.proof = [(e.proof as unknown[])[0], 1])),
      1
    );
  });

  it('reads every line before verifying any entry', () => {
    const log = multi();
    const lines = log.lines();
    const brokenFirst = clone(log.entries[0]);
    (brokenFirst.state as Obj).service = []; // the SCID no longer matches
    const text = JSON.stringify(brokenFirst) + '\n' + lines[1] + '\n' + lines[2].slice(0, -1) + '\n';
    refused('invalidDid', 'a DID log line is not one JSON object', log.did, enc(text), 3);
  });
});

// =============================================================================
// Limits
// =============================================================================

describe('limits', () => {
  it('checks the default byte limit of one mebibyte first', () => {
    const did = basic().did;
    refused('tooLarge', 'the DID log is larger than the limit', did, new Uint8Array(1024 * 1024 + 1).fill(0xff));
    expect(DEFAULT_WEBVH_LIMITS.maxBytes).toBe(1024 * 1024);
    refused('invalidDid', 'the DID log is not UTF-8 text', did, new Uint8Array(1024 * 1024).fill(0xff));
  });

  it('lets the byte limit rise to five mebibytes and no further', () => {
    const log = basic();
    expect(ok(log.did, log.bytes(), { limits: { maxBytes: 5 * 1024 * 1024 } }).versionNumber).toBe(1);
    expect(() => webvhLimits({ maxBytes: 5 * 1024 * 1024 + 1 })).toThrow(/5 MiB/);
  });

  for (const field of Object.keys(DEFAULT_WEBVH_LIMITS)) {
    it(`needs ${field} to be a positive whole number`, () => {
      for (const value of [0, -1, true, 1.5, '4', null, NaN, Infinity]) {
        expect(() => webvhLimits({ [field]: value } as never)).toThrow(RangeError);
      }
    });
  }

  it('needs the limits to be an object of known limits', () => {
    const log = basic();
    expect(() => ok(log.did, log.bytes(), { limits: 7 as never })).toThrow(TypeError);
    expect(() => ok(log.did, log.bytes(), { limits: { max_bytes: 10 } as never })).toThrow(TypeError);
    expect(webvhLimits()).toEqual(DEFAULT_WEBVH_LIMITS);
  });

  it('counts the entries before any line is read', () => {
    const did = basic().did;
    refused('tooLarge', 'the DID log has more entries than the limit', did, enc('{}\n'.repeat(1001)));
    refused('tooLarge', 'the DID log has more entries than the limit', did, enc('{}\n'.repeat(5000)));
    // 1000 lines pass the count and fail on the first line instead.
    refused('invalidDid', 'a DID log entry is missing a member', did, enc('{}\n'.repeat(1000)), 1);
    refused('invalidDid', 'a DID log entry is missing a member', did, enc('{}\n'.repeat(999) + '{}'), 1);
  });

  it('allows a line of 128 KiB', () => {
    const did = basic().did;
    refused('invalidDid', 'a DID log entry is missing a member', did, enc('{' + ' '.repeat(128 * 1024 - 2) + '}\n'), 1);
    refused('tooLarge', 'a DID log line is longer than the limit', did, enc('{' + ' '.repeat(128 * 1024 - 1) + '}\n'), 1);
  });

  it('allows at most four proofs, each by an authorized key', () => {
    let log = new Log().create([1, 2, 3, 4], at(0), genesis([1, 2, 3, 4]));
    expect(ok(log.did, log.bytes()).versionNumber).toBe(1);
    log = new Log().create([1, 2, 3, 4, 5], at(0), genesis([1, 2, 3, 4, 5]));
    refused('tooLarge', 'a DID log entry has more proofs than the limit', log.did, log.bytes(), 1);
    const two = new Log().create([1, 2], at(0), genesis([1, 2]));
    refused('tooLarge', 'a DID log entry has more proofs than the limit', two.did, two.bytes(), 1, {
      limits: { maxProofs: 1 },
    });
  });

  it('allows at most 32 updateKeys and 32 nextKeyHashes', () => {
    const keys = Array.from({ length: 33 }, (_, i) => i + 1);
    let log = new Log().create([1], at(0), genesis(keys));
    refused('tooLarge', 'updateKeys holds more keys than the limit', log.did, log.bytes(), 1);
    const hashes = Array.from({ length: 33 }, (_, i) => keyHash(i + 2));
    log = new Log().create([1], at(0), genesis([1], { nextKeyHashes: hashes }));
    refused('tooLarge', 'nextKeyHashes holds more hashes than the limit', log.did, log.bytes(), 1);
    log = new Log().create([1], at(0), genesis([1, 2]));
    refused('tooLarge', 'updateKeys holds more keys than the limit', log.did, log.bytes(), 1, {
      limits: { maxUpdateKeys: 1 },
    });
  });

  for (const [field, most] of [
    ['maxEntries', 1000],
    ['maxProofs', 4],
    ['maxUpdateKeys', 32],
    ['maxNextKeyHashes', 32],
  ] as const) {
    it(`lets ${field} be lowered but never raised past ${most}`, () => {
      expect(webvhLimits({ [field]: most })[field]).toBe(most);
      expect(webvhLimits({ [field]: 1 })[field]).toBe(1);
      expect(() => webvhLimits({ [field]: most + 1 })).toThrow(new RangeError(`${field} may be at most ${most}`));
      expect(webvhLimits()[field]).toBe(most);
      expect(DEFAULT_WEBVH_LIMITS[field]).toBe(most);
    });
  }

  it('lets maxBytes go up to 5 MiB', () => {
    expect(webvhLimits({ maxBytes: 5 * 1024 * 1024 }).maxBytes).toBe(5 * 1024 * 1024);
    expect(() => webvhLimits({ maxBytes: 5 * 1024 * 1024 + 1 })).toThrow(RangeError);
  });
});

// =============================================================================
// versionId and versionTime
// =============================================================================

describe('versionId and versionTime', () => {
  it('needs canonical, consecutive version numbers', () => {
    const log = basic();
    log.update([1], at(1), {});
    const entryHash = (log.entries[1].versionId as string).split('-')[1];
    for (const [bad, text] of [
      ['02-' + entryHash, 'a versionId number must be written without leading zeros'],
      ['+2-' + entryHash, 'a versionId number must be written without leading zeros'],
      ['٢-' + entryHash, 'a versionId number must be written without leading zeros'],
      ['2--' + entryHash, 'a versionId must be its number, one dash and the entry hash'],
      ['2' + entryHash, 'a versionId must be its number, one dash and the entry hash'],
      ['3-' + entryHash, 'the versionId numbers must run 1, 2, 3 and so on'],
      ['1-' + entryHash, 'the versionId numbers must run 1, 2, 3 and so on'],
      ['2000000000-' + entryHash, 'the versionId numbers must run 1, 2, 3 and so on'],
      ['2-' + entryHash.slice(0, -1), 'the entry hash is not a SHA-256 multihash'],
      ['2-1' + entryHash, 'the entry hash is not a SHA-256 multihash'],
      ['2-z' + entryHash.slice(1), 'the entry hash is not a SHA-256 multihash'],
    ]) {
      const entries = clone(log.entries);
      entries[1].versionId = bad;
      refused('invalidDid', text, log.did, serialize(entries), 2);
    }
  });

  it('refuses an entry hash of another algorithm', () => {
    const sha512 = (entry: Obj) => {
      const digest = crypto.createHash('sha512').update(canonicalize(entry)).digest();
      entry.versionId = '1-' + b58encode(Uint8Array.from([0x13, 0x40, ...digest]));
    };
    const log = new Log().create([1], at(0), genesis([1]), undefined, { beforeSign: sha512 });
    refused('invalidDid', 'the entry hash is not a SHA-256 multihash', log.did, log.bytes(), 1);
  });

  const rules: Array<[string, string]> = [
    ['2026-01-02T00:00:00', 'a versionTime is not a valid time'],
    ['2026-01-02 00:00:00Z', 'a versionTime is not a valid time'],
    ['2026-01-02T00:00:00z', 'a versionTime is not a valid time'],
    ['2026-01-02T00:00:60Z', 'a versionTime is not a valid time'],
    ['2026-01-02T00:00:00Z\n', 'a versionTime is not a valid time'],
    ['2026-01-02T01:00:00+01:00', 'a versionTime must be in UTC (Z or +00:00)'],
    ['2026-01-02T00:00:00-00:00', 'a versionTime must be in UTC (Z or +00:00)'],
    ['2026-01-01T00:00:00Z', 'each versionTime must be later than the one before'],
    ['2026-01-01T00:00:00+00:00', 'each versionTime must be later than the one before'],
    ['2025-12-31T23:59:59.999999999Z', 'each versionTime must be later than the one before'],
    ['2026-11-30T00:05:01Z', 'a versionTime is more than five minutes in the future'],
    ['2026-11-30T00:05:00.000000001Z', 'a versionTime is more than five minutes in the future'],
  ];
  for (const [value, text] of rules) {
    it(`refuses the versionTime ${JSON.stringify(value)}`, () => {
      const log = basic();
      log.update([1], value, {});
      refused('invalidDid', text, log.did, log.bytes(), 2);
    });
  }

  it('compares versionTimes at full precision', () => {
    const log = new Log().create([1], '2026-01-01T00:00:00.000000001Z', genesis([1]));
    log.update([1], '2026-01-01T00:00:00.000000002Z', {});
    log.update([1], '2026-11-30T00:05:00Z', {});
    expect(ok(log.did, log.bytes()).versionNumber).toBe(3);
  });

  it('refuses a first entry in the future too', () => {
    const log = new Log().create([1], '2026-11-30T00:05:01Z', genesis([1]));
    refused('invalidDid', 'a versionTime is more than five minutes in the future', log.did, log.bytes(), 1);
  });
});

// =============================================================================
// Parameters
// =============================================================================

describe('parameters', () => {
  it('refuses unknown and null parameters before the rest', () => {
    let log = basic();
    log.update([1], at(1), { colour: null, ttl: null });
    refused('invalidDid', 'the parameters hold a member did:webvh v1.0 does not define', log.did, log.bytes(), 2);
    for (const name of ['updateKeys', 'nextKeyHashes', 'witness', 'watchers', 'portable', 'deactivated', 'ttl', 'method']) {
      log = basic();
      log.update([1], at(1), { [name]: null });
      refused('invalidDid', 'a did:webvh parameter is null', log.did, log.bytes(), 2);
    }
  });

  it('needs the first entry to set method, scid and updateKeys', () => {
    for (const missing of ['method', 'scid', 'updateKeys']) {
      const params = genesis([1]);
      delete params[missing];
      const log = new Log().create([1], at(0), params);
      refused('invalidDid', `the first entry does not set ${missing}`, log.did, log.bytes(), 1);
    }
  });

  const methods: Array<[unknown, string, string]> = [
    ['did:webvh:0.5', 'unsupported', 'only did:webvh:1.0 logs are supported'],
    ['did:webvh:2.0', 'unsupported', 'only did:webvh:1.0 logs are supported'],
    ['did:webvh:99.0', 'unsupported', 'only did:webvh:1.0 logs are supported'],
    ['did:webvh:1.0-rc1', 'invalidDid', 'method is not a did:webvh method version'],
    ['did:webvh:01.0', 'invalidDid', 'method is not a did:webvh method version'],
    ['did:webvh:1', 'invalidDid', 'method is not a did:webvh method version'],
    ['didwebvh:1.0', 'invalidDid', 'method is not a did:webvh method version'],
    ['DID:WEBVH:1.0', 'invalidDid', 'method is not a did:webvh method version'],
    [1.5, 'invalidDid', 'method is not a did:webvh method version'],
  ];
  for (const [value, code, text] of methods) {
    it(`answers ${JSON.stringify(value)} as the method with ${code}`, () => {
      const log = new Log().create([1], at(0), genesis([1], { method: value }));
      refused(code, text, log.did, log.bytes(), 1);
    });
  }

  it('lets a later entry repeat the method but not lower or raise it', () => {
    let log = basic();
    log.update([1], at(1), { method: 'did:webvh:1.0' });
    expect(ok(log.did, log.bytes()).versionNumber).toBe(2);
    for (const [value, code, text] of [
      ['did:webvh:0.5', 'invalidDid', 'a did:webvh log cannot move to a lower method version'],
      ['did:webvh:0.9', 'invalidDid', 'a did:webvh log cannot move to a lower method version'],
      ['did:webvh:1.1', 'unsupported', 'only did:webvh:1.0 logs are supported'],
    ]) {
      log = basic();
      log.update([1], at(1), { method: value });
      refused(code, text, log.did, log.bytes(), 2);
    }
  });

  it('keeps scid and portable: true to the first entry', () => {
    let log = basic();
    log.update([1], at(1), { scid: log.scid });
    refused('invalidDid', 'only the first entry may set scid', log.did, log.bytes(), 2);
    log = basic('example.com', { portable: true });
    log.update([1], at(1), { portable: true });
    refused('invalidDid', 'only the first entry may set portable to true', log.did, log.bytes(), 2);
    log = basic('example.com', { portable: true });
    log.update([1], at(1), { portable: false });
    expect(ok(log.did, log.bytes()).metadata.portable).toBe(false);
    expect(ok(log.did, log.bytes(), { versionNumber: 1 }).metadata.portable).toBe(false);
  });

  it('refuses a scid that is not a SCID before any replacement', () => {
    for (const value of ['', 'x', 7, S + '1']) {
      const log = new Log().create([1], at(0), genesis([1], { scid: value }));
      refused('invalidDid', 'scid is not 46 base58btc characters', log.did, log.bytes(), 1);
    }
  });

  const updateKeys: Array<[unknown, string]> = [
    ['z6Mk', 'updateKeys must be a list of Multikey strings'],
    [[1], 'updateKeys must be a list of Multikey strings'],
    [['z6Mk'], 'an updateKeys entry is not an Ed25519 Multikey'],
    [['did:key:' + mk(1)], 'an updateKeys entry is not an Ed25519 Multikey'],
    [['z' + mk(1)], 'an updateKeys entry is not an Ed25519 Multikey'],
  ];
  for (const [keys, text] of updateKeys) {
    it(`refuses updateKeys ${JSON.stringify(keys).slice(0, 40)}`, () => {
      const log = new Log().create([1], at(0), genesis([1], { updateKeys: keys }));
      refused('invalidDid', text, log.did, log.bytes(), 1);
    });
  }

  it('refuses ML-DSA-44 and weak update keys', () => {
    const identity = new Uint8Array(32);
    identity[0] = 1; // the identity point: small order
    expect(isWeakEd25519Point(identity)).toBe(true);
    const weak = 'z' + b58encode(Uint8Array.from([...ED25519_PUB_PREFIX, ...identity]));
    for (const key of [mldsaMultikey(), weak]) {
      const log = new Log().create([1], at(0), genesis([1], { updateKeys: [mk(1), key] }));
      refused('invalidDid', 'an updateKeys entry is not an Ed25519 Multikey', log.did, log.bytes(), 1);
    }
  });

  it('checks every parameter value', () => {
    const cases: Array<[Obj, string]> = [
      [{ updateKeys: [mk(1), mk(1)] }, 'updateKeys lists a key twice'],
      [{ nextKeyHashes: 'h' }, 'nextKeyHashes must be a list of strings'],
      [{ nextKeyHashes: ['h', 'h'] }, 'nextKeyHashes lists a hash twice'],
      [{ witness: [] }, 'witness must be a JSON object'],
      [{ watchers: [1] }, 'watchers must be a list of strings'],
      [{ watchers: ['https://w/', 'https://w/'] }, 'watchers lists a URL twice'],
      [{ portable: 1 }, 'portable must be true or false'],
      [{ deactivated: 0 }, 'deactivated must be true or false'],
      [{ ttl: -1 }, 'ttl must be a whole number of seconds from 0 to 2^31'],
      [{ ttl: 2 ** 31 + 1 }, 'ttl must be a whole number of seconds from 0 to 2^31'],
      [{ ttl: 0.5 }, 'ttl must be a whole number of seconds from 0 to 2^31'],
      [{ ttl: '60' }, 'ttl must be a whole number of seconds from 0 to 2^31'],
      [{ ttl: false }, 'ttl must be a whole number of seconds from 0 to 2^31'],
    ];
    for (const [extra, text] of cases) {
      const log = new Log().create([1], at(0), genesis([1], extra));
      refused('invalidDid', text, log.did, log.bytes(), 1);
    }
  });

  it('reports ttl as text, whatever whole-number form the log uses', () => {
    for (const [value, shown] of [
      [0, '0'],
      [60, '60'],
      [2 ** 31, '2147483648'],
    ] as Array<[number, string]>) {
      const log = basic('example.com', { ttl: value });
      expect(ok(log.did, log.bytes()).metadata.ttl).toBe(shown);
    }
    // 60.0 written with a fraction counts as a whole number too.
    const log = basic('example.com', { ttl: 60 });
    const line = log.lines()[0];
    expect(line).toContain('"ttl":60');
  });

  it('refuses witnesses, even malformed ones, as unsupported', () => {
    for (const witness of [
      { threshold: 1, witnesses: [{ id: 'did:key:' + mk(10) }] },
      { threshold: 0, witnesses: [] },
      { anything: true },
    ]) {
      const log = new Log().create([1], at(0), genesis([1], { witness }));
      refused('unsupported', 'did:webvh witnesses are not supported', log.did, log.bytes(), 1);
    }
    const log = basic();
    log.update([1], at(1), { witness: { threshold: 1, witnesses: [{ id: 'did:key:' + mk(10) }] } });
    refused('unsupported', 'did:webvh witnesses are not supported', log.did, log.bytes(), 2);
  });

  it('reports watchers and never contacts them', async () => {
    const log = basic('example.com', { watchers: ['https://watcher.example.org/'] });
    log.update([1], at(1), { watchers: ['https://other.example.org/'] });
    expect(ok(log.did, log.bytes()).metadata.watchers).toEqual(['https://other.example.org/']);
    const fetched: string[] = [];
    const result = await resolveDidWebvh(log.did, {
      now: NOW,
      fetch: async (url) => {
        fetched.push(url);
        return log.bytes();
      },
    });
    expect(result.metadata.watchers).toEqual(['https://other.example.org/']);
    expect(fetched).toEqual(['https://example.com/.well-known/did.jsonl']);
  });
});

// =============================================================================
// Authorized keys, rotation and pre-rotation
// =============================================================================

describe('authorized keys', () => {
  it('signs a rotation with the keys before it', () => {
    const log = basic();
    log.update([1], at(1), { updateKeys: [mk(2)] });
    log.update([2], at(2), {});
    expect(ok(log.did, log.bytes()).versionNumber).toBe(3);

    const signedByNew = basic();
    signedByNew.update([2], at(1), { updateKeys: [mk(2)] });
    refused('invalidDid', 'a log entry proof is not made by an authorized update key', signedByNew.did, signedByNew.bytes(), 2);

    const oldKeyAfter = basic();
    oldKeyAfter.update([1], at(1), { updateKeys: [mk(2)] });
    oldKeyAfter.update([1], at(2), {});
    refused('invalidDid', 'a log entry proof is not made by an authorized update key', oldKeyAfter.did, oldKeyAfter.bytes(), 3);
  });

  it('neither needs nor uses an update key in the state', () => {
    const log = basic();
    expect((log.entries[0].parameters as Obj).updateKeys).toEqual([mk(1)]);
    expect(JSON.stringify(log.entries[0].state)).not.toContain(mk(1));
    expect(ok(log.did, log.bytes()).versionNumber).toBe(1);
  });

  it('signs each pre-rotated entry with its own committed keys', () => {
    const log = preRotated();
    expect(ok(log.did, log.bytes()).versionNumber).toBe(3);
  });

  it('refuses broken pre-rotation', () => {
    const start = () => new Log().create([1], at(0), genesis([1], { nextKeyHashes: [keyHash(2)] }));
    let log = start().update([1], at(1), { nextKeyHashes: [keyHash(3)] });
    refused('invalidDid', 'under pre-rotation every entry must set updateKeys', log.did, log.bytes(), 2);
    log = start().update([1], at(1), { updateKeys: [mk(1)], nextKeyHashes: [keyHash(3)] });
    refused('invalidDid', 'an updateKeys key is not committed in the previous nextKeyHashes', log.did, log.bytes(), 2);
    log = start().update([2], at(1), { updateKeys: [mk(2), mk(1)], nextKeyHashes: [] });
    refused('invalidDid', 'an updateKeys key is not committed in the previous nextKeyHashes', log.did, log.bytes(), 2);
    log = start().update([2], at(1), { updateKeys: [mk(2)] });
    refused('invalidDid', 'under pre-rotation every entry must set nextKeyHashes', log.did, log.bytes(), 2);
    log = start().update([1], at(1), { updateKeys: [mk(2)], nextKeyHashes: [keyHash(3)] });
    refused('invalidDid', 'a log entry proof is not made by an authorized update key', log.did, log.bytes(), 2);
  });

  it('does not count a key committed two entries back', () => {
    const log = new Log().create([1], at(0), genesis([1], { nextKeyHashes: [keyHash(2), keyHash(3)] }));
    log.update([2], at(1), { updateKeys: [mk(2)], nextKeyHashes: [keyHash(4)] });
    log.update([3], at(2), { updateKeys: [mk(3)], nextKeyHashes: [keyHash(5)] });
    refused('invalidDid', 'an updateKeys key is not committed in the previous nextKeyHashes', log.did, log.bytes(), 3);
  });

  it('switches pre-rotation on and off and ignores extra hashes', () => {
    const log = basic();
    log.update([1], at(1), { nextKeyHashes: [keyHash(2), 'not a key hash at all'] });
    log.update([2], at(2), { updateKeys: [mk(2)], nextKeyHashes: [] });
    log.update([2], at(3), {});
    log.update([2], at(4), { updateKeys: [mk(3)] });
    log.update([3], at(5), {});
    expect(ok(log.did, log.bytes()).versionNumber).toBe(6);
  });
});

// =============================================================================
// SCID, entry hash, chaining
// =============================================================================

describe('SCID and entry hashes', () => {
  it('refuses a wrong SCID', () => {
    let log = new Log().create([1], at(0), genesis([1]), undefined, {
      beforeHash: (entry) => ((entry.state as Obj).service = []),
    });
    refused('invalidDid', 'the SCID is not the hash of the first entry', log.did, log.bytes(), 1);
    log = new Log().create([1], at(0), genesis([1]), undefined, {
      beforeHash: (entry) => ((entry.parameters as Obj).watchers = ['https://w.example.org/{SCID}']),
    });
    refused('invalidDid', 'the first entry holds the literal {SCID}', log.did, log.bytes(), 1);
    log = new Log().create([1], at(0), genesis([1]), documentFor(TEMPLATE, { extra: { '{SCID}': 1 } }));
    refused('invalidDid', 'the first entry uses the SCID in a member name', log.did, log.bytes(), 1);
  });

  it('replaces the SCID in escaped spellings too', () => {
    const log = basic();
    const line = log.lines()[0];
    const escaped = line.replace(log.did, log.did.replace('Qm', 'Q\\u006d'));
    expect(escaped).not.toBe(line);
    expect(ok(log.did, enc(escaped + '\n')).versionNumber).toBe(1);
  });

  it('lets a later entry hold the literal placeholder', () => {
    const log = basic();
    const state = clone(log.entries[0].state) as Obj;
    state.note = '{SCID}';
    log.update([1], at(1), {}, state);
    expect(ok(log.did, log.bytes()).document.note).toBe('{SCID}');
  });

  it('chains every entry to the one before', () => {
    const log = multi();
    let entries = clone(log.entries);
    [entries[1], entries[2]] = [entries[2], entries[1]];
    refused('invalidDid', 'the versionId numbers must run 1, 2, 3 and so on', log.did, serialize(entries), 2);
    const spliced = multi();
    const other = basic('example.org');
    other.update([1], at(1), {});
    entries = clone(spliced.entries);
    entries[1] = clone(other.entries[1]);
    refused('invalidDid', 'the entry hash does not match the entry', spliced.did, serialize(entries), 2);
  });

  it('refuses logs chained to the placeholder', () => {
    let log = new Log().create([1], at(0), genesis([1]), undefined, { predecessor: '{SCID}' });
    refused('invalidDid', 'the entry hash does not match the entry', log.did, log.bytes(), 1);
    log = basic();
    log.update([1], at(1), {}, undefined, { predecessor: '{SCID}' });
    log.update([1], at(2), {}, undefined, { predecessor: '{SCID}' });
    refused('invalidDid', 'the entry hash does not match the entry', log.did, log.bytes(), 2);
  });
});

// =============================================================================
// Proofs
// =============================================================================

describe('proofs', () => {
  const proofLog = (opts: Parameters<typeof makeProof>[2]) =>
    new Log().create([1], at(0), genesis([1]), undefined, { proofs: (e) => [makeProof(e, 1, opts)] });

  const cases: Array<[Parameters<typeof makeProof>[2], string]> = [
    [{ fields: { cryptosuite: 'eddsa-rdfc-2022' } }, 'a log entry proof must use eddsa-jcs-2022'],
    [{ fields: { cryptosuite: 'mldsa44-jcs-2024' } }, 'a log entry proof must use eddsa-jcs-2022'],
    [{ fields: { cryptosuite: 'EDDSA-JCS-2022' } }, 'a log entry proof must use eddsa-jcs-2022'],
    [{ fields: { cryptosuite: null } }, 'a log entry proof is missing a member'],
    [{ fields: { type: 'Ed25519Signature2020' } }, 'a log entry proof is not a DataIntegrityProof'],
    [{ fields: { proofPurpose: 'authentication' } }, "a log entry proof's proofPurpose must be assertionMethod"],
    [{ fields: { proofPurpose: null } }, 'a log entry proof is missing a member'],
    [{ fields: { challenge: 'x' } }, 'a log entry proof has a member it may not have'],
    [{ fields: { id: 'urn:x' } }, 'a log entry proof has a member it may not have'],
    [{ fields: { '@context': [] } }, 'a log entry proof has a member it may not have'],
    [{ created: '2026-01-01' }, "a log entry proof's created is not a valid time"],
    [{ vm: `did:key:${mk(1)}#${mk(2)}` }, "a log entry proof's verificationMethod must be did:key:<key>#<key>"],
    [{ vm: `did:key:${mk(1)}` }, "a log entry proof's verificationMethod must be did:key:<key>#<key>"],
    [{ vm: `did:key:${mk(1)}#` }, "a log entry proof's verificationMethod must be did:key:<key>#<key>"],
    [{ vm: `did:key:${mk(1)}#${mk(1)}#x` }, "a log entry proof's verificationMethod must be did:key:<key>#<key>"],
    [{ vm: mk(1) }, "a log entry proof's verificationMethod must be did:key:<key>#<key>"],
    [{ vm: 'did:key:z6Mk#z6Mk' }, "a log entry proof's key is not an Ed25519 Multikey"],
    [{ vm: `did:key:${mldsaMultikey()}#${mldsaMultikey()}` }, "a log entry proof's key is not an Ed25519 Multikey"],
    [{ vm: didKeyVm(2), signWith: 2 }, 'a log entry proof is not made by an authorized update key'],
    [{ signWith: 2 }, 'a log entry proof does not verify'],
  ];
  cases.forEach(([opts, text], i) => {
    it(`refuses proof case ${i + 1}: ${text}`, () => {
      const log = proofLog(opts);
      refused('invalidDid', text, log.did, log.bytes(), 1);
    });
  });

  it('accepts a proof without created', () => {
    const log = proofLog({ created: null });
    expect('created' in (log.entries[0].proof as Obj[])[0]).toBe(false);
    expect(ok(log.did, log.bytes()).versionNumber).toBe(1);
  });

  it('needs proofValues to be strict Ed25519 signatures', () => {
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    const log = basic();
    const good = b58decode(((log.entries[0].proof as Obj[])[0].proofValue as string).slice(1));
    let s = 0n;
    for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(good[32 + i]);
    let big = s + L;
    const malleable = Uint8Array.from(good);
    for (let i = 0; i < 32; i++) {
      malleable[32 + i] = Number(big & 0xffn);
      big >>= 8n;
    }
    for (const value of ['z' + b58encode(malleable), 'u' + 'A'.repeat(86), 'z111', 7]) {
      const entries = clone(log.entries);
      (entries[0].proof as Obj[])[0].proofValue = value;
      refused('invalidDid', "a log entry proof's proofValue is not an Ed25519 signature", log.did, serialize(entries), 1);
    }
  });

  it('reads an R off the curve as a signature that does not verify, as the reference does', () => {
    const log = basic();
    const good = b58decode(((log.entries[0].proof as Obj[])[0].proofValue as string).slice(1));
    const withR = (r: Uint8Array) => {
      const sig = Uint8Array.from(good);
      sig.set(r, 0);
      const entries = clone(log.entries);
      (entries[0].proof as Obj[])[0].proofValue = 'z' + b58encode(sig);
      return serialize(entries);
    };
    // A reduced y with no point on the curve.
    let offCurve: Uint8Array | null = null;
    for (let y = 2; offCurve === null; y++) {
      const r = new Uint8Array(32);
      r[0] = y;
      if (isWeakEd25519Point(r)) offCurve = r;
    }
    refused('invalidDid', 'a log entry proof does not verify', log.did, withR(offCurve), 1);
    // A y that is not reduced, and a small-order R, are malformed.
    const unreduced = new Uint8Array(32).fill(0xff);
    unreduced[0] = 0xf2;
    unreduced[31] = 0x7f;
    refused('invalidDid', "a log entry proof's proofValue is not an Ed25519 signature", log.did, withR(unreduced), 1);
    const identity = new Uint8Array(32);
    identity[0] = 1;
    refused('invalidDid', "a log entry proof's proofValue is not an Ed25519 signature", log.did, withR(identity), 1);
  });

  it('refuses the older signing input that verifyProof still accepts', () => {
    const log = basic();
    const body: Obj = { ...log.entries[0] };
    delete body.proof;
    const unsigned: Obj = { ...(log.entries[0].proof as Obj[])[0] };
    delete unsigned.proofValue;
    const signature = crypto.sign(null, legacyProofDigest(body, unsigned), privateKey(1));
    const legacy = { ...unsigned, proofValue: 'z' + b58encode(new Uint8Array(signature)) };
    expect(verifyProof({ ...body, proof: legacy }, crypto.createPublicKey(privateKey(1)))).toBe(true);
    refused('invalidDid', 'a log entry proof does not verify', log.did, serialize([{ ...body, proof: [legacy] }]), 1);
  });

  it('needs every proof to verify', () => {
    const log = new Log().create([1, 2], at(0), genesis([1, 2]));
    expect(ok(log.did, log.bytes()).versionNumber).toBe(1);
    const entries = clone(log.entries);
    (entries[0].proof as Obj[])[1].created = at(0, 5);
    refused('invalidDid', 'a log entry proof does not verify', log.did, serialize(entries), 1);
  });

  it('refuses a proof by a key that left updateKeys', () => {
    const log = new Log().create([1, 2], at(0), genesis([1, 2]));
    log.update([1], at(1), { updateKeys: [mk(1)] });
    log.update([2], at(2), {});
    refused('invalidDid', 'a log entry proof is not made by an authorized update key', log.did, log.bytes(), 3);
  });
});

// =============================================================================
// The state's id
// =============================================================================

describe("the state's id", () => {
  const updated = (change: (state: Obj) => void, portable = false) => {
    const log = portable ? basic('example.com', { portable: true }) : basic();
    const state = clone(log.entries[0].state) as Obj;
    change(state);
    log.update([1], at(1), {}, state);
    return log;
  };

  it('follows the rules', () => {
    const cases: Array<[(s: Obj) => void, string]> = [
      [(s) => delete s.id, 'the state has no id'],
      [(s) => (s.id = ['x']), 'the state has no id'],
      [(s) => (s.id = 'did:web:example.com'), 'the state id is not a bare did:webvh DID'],
      [(s) => (s.id = s.id + '?versionId=1'), 'the state id is not a bare did:webvh DID'],
      [(s) => (s.id = (s.id as string).replace('example.com', '127.0.0.1')), 'the state id is not a bare did:webvh DID'],
      [(s) => (s.id = (s.id as string).replace((s.id as string).split(':')[2], S)), "the state id's SCID is not the DID's SCID"],
      [(s) => (s.id = (s.id as string).replace('example.com', 'example.org')), 'the state id changed, but the DID is not portable'],
    ];
    for (const [change, text] of cases) {
      const log = updated(change);
      refused('invalidDid', text, log.did, log.bytes(), 2);
    }
    const moved = updated((s) => (s.id = (s.id as string).replace('example.com', 'example.org')), true);
    refused('unsupported', 'did:webvh DIDs that move (portability) are not supported', moved.did, moved.bytes(), 2);
  });

  it('needs the DID to be some entry state id exactly', () => {
    const log = basic();
    for (const did of [
      log.did.replace('example.com', 'example.net'),
      log.did.replace('example.com', 'EXAMPLE.COM'),
      log.did.replace('example.com', 'ex%61mple.com'),
      log.did + ':path',
    ]) {
      refused('invalidDid', "no entry's state id is the DID being resolved", did, log.bytes());
    }
    const otherScid = basic('example.org').scid;
    refused('invalidDid', "the log's scid is not the DID's SCID", log.did.replace(log.scid, otherScid), log.bytes(), 1);
  });

  it('refuses a log for a DID URL before reading it', () => {
    const log = basic();
    refused('unsupported', 'did:webvh DID URLs (a path, query or fragment) are not supported', log.did + '#key-1', new Uint8Array());
  });
});

// =============================================================================
// Deactivation, freezing, truncation and forks
// =============================================================================

describe('deactivation, truncation and forks', () => {
  it('gives a deactivated DID no document', () => {
    const log = deactivated();
    refused('deactivated', 'the DID is deactivated', log.did, log.bytes());
    refused('deactivated', 'the DID is deactivated', log.did, log.bytes(), null, { versionNumber: 2 });
    const earlier = ok(log.did, log.bytes(), { versionNumber: 1 });
    expect(earlier.document).toEqual(log.entries[0].state);
    expect(earlier.metadata.deactivated).toBe(true);
    expect(earlier.metadata.versionId).toBe(log.entries[0].versionId);
    expect(earlier.metadata.updated).toBe(at(1));
  });

  it('gives no document when deactivation keeps the keys', () => {
    const log = basic();
    log.update([1], at(1), { deactivated: true });
    refused('deactivated', 'the DID is deactivated', log.did, log.bytes());
  });

  it('lets nothing follow a deactivation or an emptied updateKeys', () => {
    let log = deactivated();
    log.update([1], at(2), { deactivated: false });
    refused('invalidDid', 'the DID log has an entry after the DID was deactivated', log.did, log.bytes(), 3);
    log = basic();
    log.update([1], at(1), { updateKeys: [] });
    expect(ok(log.did, log.bytes()).versionNumber).toBe(2);
    log.update([1], at(2), { updateKeys: [mk(1)] });
    refused('invalidDid', 'the DID log has an entry after updateKeys was emptied', log.did, log.bytes(), 3);
  });

  it('hands over to the committed key when updateKeys is emptied under pre-rotation', () => {
    const log = basic();
    log.update([1], at(1), { updateKeys: [], nextKeyHashes: [keyHash(2)] });
    log.update([2], at(2), { updateKeys: [mk(2)], nextKeyHashes: [] });
    expect(ok(log.did, log.bytes()).versionNumber).toBe(3);
  });

  it('verifies a truncated log to the older state', () => {
    const log = multi();
    const result = ok(log.did, log.truncated(2));
    expect(result.versionNumber).toBe(2);
    expect(result.latestVersionId).toBe(log.entries[1].versionId);
  });

  it('needs a version seen before to still be in the log', () => {
    const log = multi();
    const seen = log.entries[2].versionId as string;
    expect(ok(log.did, log.bytes(), { seenVersionId: seen }).versionNumber).toBe(3);
    expect(ok(log.did, log.bytes(), { seenVersionId: log.entries[0].versionId as string }).versionNumber).toBe(3);
    refused('invalidDid', 'the DID log is older than a version seen before', log.did, log.truncated(2), null, {
      seenVersionId: seen,
    });
    const fork = log.copy();
    fork.entries.pop();
    fork.update([1], at(2, 1), {});
    refused('invalidDid', 'the DID log does not include a version seen before', fork.did, fork.bytes(), null, {
      seenVersionId: seen,
    });
    expect(() => ok(log.did, log.bytes(), { seenVersionId: '3' })).toThrow(/not a did:webvh versionId/);
    expect(() => ok(log.did, log.bytes(), { seenVersionId: 3 as never })).toThrow(TypeError);
  });

  it('refuses a bad log whatever the query', () => {
    const log = multi();
    const entries = clone(log.entries);
    (entries[2].proof as Obj[])[0].created = at(2, 1);
    refused('invalidDid', 'a log entry proof does not verify', log.did, serialize(entries), 3, { versionNumber: 1 });
  });

  it('keeps the highest version in the version record', () => {
    const record = new MemoryVersionRecord(2);
    expect(record.get('a')).toBeNull();
    record.put('a', '2-x');
    record.put('a', '1-y');
    expect(record.get('a')).toBe('2-x');
    record.put('a', '3-z');
    record.put('b', '1-b');
    record.put('c', '1-c');
    expect(record.get('a')).toBeNull();
    expect(record.get('c')).toBe('1-c');
    expect(() => record.put('a', 'x')).toThrow(RangeError);
    expect(() => new MemoryVersionRecord(0)).toThrow(RangeError);
  });

  it('forgets the DID used least recently', () => {
    const record = new MemoryVersionRecord(2);
    record.put('did:a', '1-x');
    record.put('did:b', '1-x');
    expect(record.get('did:a')).toBe('1-x'); // a is now the most recently used
    record.put('did:c', '1-x');
    expect([record.get('did:a'), record.get('did:b'), record.get('did:c')]).toEqual(['1-x', null, '1-x']);
  });

  it('never forgets a pinned DID', () => {
    const record = new MemoryVersionRecord(1);
    record.put('did:root', '2-x');
    record.pin('did:root');
    record.pin('did:later');
    for (let n = 0; n < 50; n++) record.put(`did:other${n}`, '1-x');
    expect(record.get('did:root')).toBe('2-x');
    expect(record.get('did:later')).toBeNull();
    record.put('did:later', '3-x');
    record.put('did:later', '2-y'); // a lower version is ignored
    for (let n = 0; n < 50; n++) record.put(`did:more${n}`, '1-x');
    expect(record.get('did:later')).toBe('3-x');
    expect([record.get('did:more49'), record.get('did:more48')]).toEqual(['1-x', null]);
    expect(() => record.pin(null as never)).toThrow(TypeError);
  });

  it('keeps the highest version, and holds 65 536 DIDs by default', () => {
    const record = new MemoryVersionRecord();
    record.put('did:a', '3-x');
    record.put('did:a', '2-y');
    expect(record.get('did:a')).toBe('3-x');
    record.put('did:a', '4-z');
    expect(record.get('did:a')).toBe('4-z');
    expect(() => record.put('did:a', 'not-a-version')).toThrow(RangeError);
    expect((record as unknown as { max: number }).max).toBe(65536);
    expect(DEFAULT_WEBVH_RECORD).toBeInstanceOf(MemoryVersionRecord);
    for (const bad of [0, -1, true, 1.5, '10']) {
      expect(() => new MemoryVersionRecord(bad as never)).toThrow(RangeError);
    }
    record.pin('did:a');
    record.clear();
    expect(record.get('did:a')).toBeNull();
  });

  it('reads a very wide line without overflowing the stack', () => {
    // A state with 300 000 list items, under raised byte limits: the
    // Unicode and SCID walks go one item at a time.
    const log = basic();
    const entry = clone(log.entries[0]);
    (entry.state as Obj).wide = new Array(300_000).fill(0);
    (entry.state as Obj).strings = new Array(300_000).fill('a');
    const limits = { maxBytes: 5 * 1024 * 1024, maxLineBytes: 5 * 1024 * 1024 };
    refused('invalidDid', 'the SCID is not the hash of the first entry', log.did, serialize([entry]), 1, { limits });
  });
});

// =============================================================================
// Version queries
// =============================================================================

describe('version queries', () => {
  it('select one entry, or say none matches', () => {
    const log = multi();
    const raw = log.bytes();
    const ids = log.entries.map((e) => e.versionId as string);
    expect(ok(log.did, raw, { versionId: ids[0] }).versionNumber).toBe(1);
    expect(ok(log.did, raw, { versionNumber: 2 }).document).toEqual(log.entries[1].state);
    expect(ok(log.did, raw, { versionTime: at(0) }).versionNumber).toBe(1);
    expect(ok(log.did, raw, { versionTime: at(1, -1) }).versionNumber).toBe(1);
    expect(ok(log.did, raw, { versionTime: at(2) }).versionNumber).toBe(3);
    expect(ok(log.did, raw, { versionTime: NOW }).versionNumber).toBe(3);
    expect(ok(log.did, raw, { versionTime: '2026-01-02T05:30:00+05:30' }).versionNumber).toBe(2);
    expect(ok(log.did, raw, { versionTime: new Date('2026-01-02T00:00:00Z') }).versionNumber).toBe(2);
    const selected = ok(log.did, raw, { versionNumber: 1 });
    expect(selected.metadata.versionId).toBe(ids[0]);
    expect(selected.metadata.updated).toBe(at(2));
    expect(selected.latestVersionId).toBe(ids[2]);
    refused('notFound', 'no entry has that versionId', log.did, raw, null, { versionId: ids[0].slice(0, -1) });
    refused('notFound', 'no entry has that versionId', log.did, raw, null, { versionId: '1' });
    for (const n of [0, -1, 4]) {
      refused('notFound', 'no entry has that version number', log.did, raw, null, { versionNumber: n });
    }
    refused('notFound', 'the DID did not exist at that time', log.did, raw, null, { versionTime: at(0, -1) });
    refused('invalidDid', 'the versionTime query is not a valid time', log.did, raw, null, { versionTime: '2026-01-01' });
  });

  it('check their arguments', () => {
    const log = multi();
    const raw = log.bytes();
    expect(() => ok(log.did, raw, { versionNumber: 1, versionId: log.entries[0].versionId as string })).toThrow(
      /at most one/
    );
    for (const bad of [
      { versionNumber: true },
      { versionNumber: '1' },
      { versionNumber: 1.5 },
      { versionId: 1 },
      { versionTime: 5 },
    ]) {
      expect(() => ok(log.did, raw, bad as never)).toThrow(TypeError);
    }
    expect(() => ok(log.did, raw, { versionTime: new Date(NaN) })).toThrow(ProtocolTimeError);
    // null and undefined mean "no query".
    expect(ok(log.did, raw, { versionId: null as never, versionNumber: undefined }).versionNumber).toBe(3);
  });
});

// =============================================================================
// Fetching
// =============================================================================

describe('fetching', () => {
  afterEach(() => vi.restoreAllMocks());

  it('fetches the log once from its URL', async () => {
    const log = basic('example.com%3A8443:dids:issuer');
    const seen: string[] = [];
    const result = await resolveDidWebvh(log.did, {
      now: NOW,
      fetch: async (url) => {
        seen.push(url);
        return log.bytes();
      },
    });
    expect(result.document.id).toBe(log.did);
    expect(seen).toEqual(['https://example.com:8443/dids/issuer/did.jsonl']);
    const doc = await resolveDidWebvhDocument(log.did, { now: NOW, fetch: async () => log.bytes() });
    expect(doc).toEqual(log.entries[0].state);
  });

  it('refuses a bad DID before anything is fetched', async () => {
    const seen: string[] = [];
    for (const did of [`did:webvh:${S}:127.0.0.1`, `did:webvh:${S}:localhost`, `did:webvh:${S}:example.com#x`]) {
      await expect(
        resolveDidWebvh(did, {
          fetch: async (url) => {
            seen.push(url);
            return new Uint8Array();
          },
        })
      ).rejects.toBeInstanceOf(DidWebvhError);
    }
    expect(seen).toEqual([]);
  });

  const failures: Array<[unknown, string, string]> = [
    [new SafeFetchError('the server did not answer 200', 404), 'notFound', 'the DID log was not found'],
    [new SafeFetchError('the server did not answer 200', 410), 'notFound', 'the DID log was not found'],
    [new SafeFetchError('the server did not answer 200', 500), 'fetchFailed', 'the DID log could not be fetched'],
    [new SafeFetchError('the server did not answer 200', 302), 'fetchFailed', 'the DID log could not be fetched'],
    [new SafeFetchError('the document is larger than the limit'), 'tooLarge', 'the DID log is larger than the limit'],
    [new SafeFetchError('the document could not be fetched in time'), 'timeout', 'fetching the DID log took too long'],
    [
      new SafeFetchError('the host resolves to an address that is not public'),
      'fetchFailed',
      'the DID log host does not resolve to a public address',
    ],
    [new SafeFetchError('the host could not be resolved'), 'fetchFailed', 'the DID log host does not resolve to a public address'],
    [new SafeFetchError('the document could not be fetched'), 'fetchFailed', 'the DID log could not be fetched'],
    [new Error('anything else'), 'fetchFailed', 'the DID log could not be fetched'],
  ];
  failures.forEach(([error, code, text], i) => {
    it(`gives fetch failure ${i + 1} the code ${code}`, async () => {
      let thrown: unknown;
      try {
        await resolveDidWebvh(`did:webvh:${S}:example.com`, {
          fetch: async () => {
            throw error;
          },
        });
      } catch (e) {
        thrown = e;
      }
      expect(thrown).toBeInstanceOf(DidWebvhError);
      const e = thrown as DidWebvhError;
      expect([e.code, e.message]).toEqual([code, text]);
      expect(e.cause).toBe(error);
    });
  });

  it('refuses bytes over the limit from a fetcher of its own, and an answer that is not bytes', async () => {
    const log = basic();
    let e = await resolveDidWebvh(log.did, { now: NOW, limits: { maxBytes: 100 }, fetch: async () => log.bytes() }).catch(
      (x) => x
    );
    expect([e.code, e.message]).toEqual(['tooLarge', 'the DID log is larger than the limit']);
    e = await resolveDidWebvh(log.did, { now: NOW, fetch: async () => log.text() as never }).catch((x) => x);
    expect([e.code, e.message]).toEqual(['fetchFailed', 'the DID log could not be fetched']);
  });

  it('refuses a rollback with the version record', async () => {
    const log = multi();
    const record = new MemoryVersionRecord();
    let body = log.bytes();
    const fetch = async () => body;
    await resolveDidWebvh(log.did, { now: NOW, record, fetch });
    expect(record.get(log.did)).toBe(log.entries[2].versionId);
    body = log.truncated(2);
    await expect(resolveDidWebvh(log.did, { now: NOW, record, fetch })).rejects.toThrow('older than a version seen before');
    expect(record.get(log.did)).toBe(log.entries[2].versionId);
  });

  it('refuses a rollback past a deactivation', async () => {
    const log = deactivated();
    const record = new MemoryVersionRecord();
    let body = log.bytes();
    const fetch = async () => body;
    const e = await resolveDidWebvh(log.did, { now: NOW, record, fetch }).catch((x) => x);
    expect(e.code).toBe('deactivated');
    expect(e.latestVersionId).toBe(log.entries[log.entries.length - 1].versionId);
    expect(record.get(log.did)).toBe(log.entries[log.entries.length - 1].versionId);
    body = log.truncated(1);
    await expect(resolveDidWebvh(log.did, { now: NOW, record, fetch })).rejects.toThrow('older than a version seen before');
    expect(new DidWebvhError('notFound', 'x').latestVersionId).toBeNull();
  });

  it('does not move a shared record back', async () => {
    const log = multi();
    const first = log.entries[0].versionId as string;
    const later = log.entries[2].versionId as string;
    let reads = 0;
    const puts: string[] = [];
    const shared = {
      get: () => (++reads === 1 ? first : later),
      put: (_did: string, versionId: string) => {
        puts.push(versionId);
      },
    };
    const result = await resolveDidWebvh(log.did, { now: NOW, record: shared, fetch: async () => log.truncated(2) });
    expect(result.latestVersionId).toBe(log.entries[1].versionId);
    expect(puts).toEqual([]);
  });

  it('takes an asynchronous version record too', async () => {
    const log = multi();
    const kept = new Map<string, string>();
    const record = {
      get: async (did: string) => kept.get(did) ?? null,
      put: async (did: string, versionId: string) => {
        kept.set(did, versionId);
      },
    };
    await resolveDidWebvh(log.did, { now: NOW, record, fetch: async () => log.bytes() });
    expect(kept.get(log.did)).toBe(log.entries[2].versionId);
    await expect(resolveDidWebvh(log.did, { now: NOW, record, fetch: async () => log.truncated(1) })).rejects.toThrow(
      'older than a version seen before'
    );
  });

  it('has one deadline for fetching and verifying', async () => {
    const log = basic();
    let calls = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => (calls++ === 0 ? 0 : 11_000));
    const e = await resolveDidWebvh(log.did, { timeoutMs: 10_000, now: NOW, fetch: async () => log.bytes() }).catch(
      (x) => x
    );
    expect([e.code, e.message, e.entry]).toEqual(['timeout', 'resolving the DID took too long', null]);
  });

  it('checks the deadline before each entry, so a long log cannot run past it', async () => {
    const log = multi();
    // The start, then entries 1 and 2 in time, entry 3 late.
    const clock = [0, 1_000, 2_000];
    let calls = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => clock[calls++] ?? 11_000);
    const e = await resolveDidWebvh(log.did, { timeoutMs: 10_000, now: NOW, fetch: async () => log.bytes() }).catch(
      (x) => x
    );
    expect([e.code, e.message]).toEqual(['timeout', 'resolving the DID took too long']);
    // Four readings: the start, entries 1 and 2, and entry 3, refused before it is checked.
    expect(calls).toBe(4);
    vi.restoreAllMocks();
    // Offline verification has no deadline.
    expect(ok(log.did, log.bytes()).versionNumber).toBe(3);
  });

  it('checks the deadline after the last entry too', async () => {
    const log = multi();
    // The clock reads: the start, before the core checks the log, then past
    // the deadline once it has checked the last entry.
    const clock = [0, 1];
    let calls = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => clock[calls++] ?? 11_000);
    const record = new MemoryVersionRecord();
    const e = await resolveDidWebvh(log.did, { timeoutMs: 10_000, now: NOW, record, fetch: async () => log.bytes() }).catch(
      (x) => x
    );
    expect([e.code, e.message]).toEqual(['timeout', 'resolving the DID took too long']);
    // A log refused for time is not recorded.
    expect(record.get(log.did)).toBeNull();
  });

  it('refuses a fetch option that is not a function', async () => {
    const log = basic();
    await expect(resolveDidWebvh(log.did, { now: NOW, fetch: 'https://example.com/' as never })).rejects.toThrow(
      TypeError
    );
  });

  it('gives up on a fetcher that never answers', async () => {
    const e = await resolveDidWebvh(`did:webvh:${S}:example.com`, {
      timeoutMs: 30,
      fetch: () => new Promise<Uint8Array>(() => {}),
    }).catch((x) => x);
    expect([e.code, e.message]).toEqual(['timeout', 'fetching the DID log took too long']);
  });

  it('refuses a timeout that is not a positive number', async () => {
    await expect(resolveDidWebvh(`did:webvh:${S}:example.com`, { timeoutMs: 0 })).rejects.toThrow(RangeError);
  });
});

// =============================================================================
// The real fetch: error texts from the careful fetcher map to codes
// =============================================================================

describe('through the real fetch', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-webvh-tls-'));
  const haveOpenssl = spawnSync('openssl', ['version']).status === 0;
  let server: https.Server | undefined;
  let port = 0;
  let cert = '';
  const accepts: string[] = [];
  const log = basic();

  beforeAll(async () => {
    if (!haveOpenssl) return;
    const r = spawnSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
      '-subj', '/CN=example.com', '-addext', 'subjectAltName=DNS:example.com',
      '-keyout', path.join(dir, 'key.pem'), '-out', path.join(dir, 'cert.pem'),
    ]);
    if (r.status !== 0) return;
    cert = fs.readFileSync(path.join(dir, 'cert.pem'), 'utf8');
    server = https.createServer({ key: fs.readFileSync(path.join(dir, 'key.pem')), cert }, (req, res) => {
      accepts.push(String(req.headers.accept));
      if (req.url === '/missing/did.jsonl') {
        res.writeHead(404, { 'content-length': '0' });
        res.end();
      } else if (req.url === '/moved/did.jsonl') {
        res.writeHead(301, { location: 'https://example.org/', 'content-length': '0' });
        res.end();
      } else if (req.url === '/huge/did.jsonl') {
        res.writeHead(200, { 'content-length': '999999999' });
        res.end();
      } else if (req.url === '/big/did.jsonl') {
        res.writeHead(200);
        res.end('x'.repeat(5000));
      } else if (req.url === '/slow/did.jsonl') {
        res.writeHead(200);
        res.write('x');
        setTimeout(() => res.end('y'), 2000);
      } else {
        const body = Buffer.from(log.bytes());
        res.writeHead(200, { 'content-type': 'text/jsonl', 'content-length': String(body.length) });
        res.end(body);
      }
    });
    await new Promise<void>((done) => server!.listen(0, '127.0.0.1', () => done()));
    port = (server.address() as { port: number }).port;
  });
  afterAll(() => {
    server?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // The careful fetcher's own connection step, pinned to the local server.
  const local = (cap: number, timeoutMs = 3000) => async (url: string) => {
    const u = new URL(url);
    const pinned = new URL(`https://example.com:${port}${u.pathname}`);
    return connectAndRead(pinned, 'example.com', '127.0.0.1', 4, timeoutMs, cap, { ca: cert }, DID_WEBVH_ACCEPT);
  };

  for (const [segment, code] of [
    ['missing', 'notFound'],
    ['moved', 'fetchFailed'],
    ['huge', 'tooLarge'],
    ['big', 'tooLarge'],
  ]) {
    it(`maps the answer at /${segment} to ${code}`, async () => {
      if (!server) return;
      const did = `did:webvh:${S}:example.com:${segment}`;
      const e = await resolveDidWebvh(did, { fetch: local(4096), limits: { maxBytes: 4096 } }).catch((x) => x);
      expect(e).toBeInstanceOf(DidWebvhError);
      expect(e.code).toBe(code);
    });
  }

  it('maps a slow server to timeout', async () => {
    if (!server) return;
    const e = await resolveDidWebvh(`did:webvh:${S}:example.com:slow`, { fetch: local(4096, 300) }).catch((x) => x);
    expect(e.code).toBe('timeout');
  });

  it('returns a log that verifies, asking for JSON Lines', async () => {
    if (!server) return;
    const result = await resolveDidWebvh(log.did, { now: NOW, fetch: local(1024 * 1024) });
    expect(result.versionNumber).toBe(1);
    expect(accepts[accepts.length - 1]).toBe(DID_WEBVH_ACCEPT);
  });
});

// =============================================================================
// Creating a DID
// =============================================================================

describe('createDidWebvhLog', () => {
  it('refuses a private JWK with d but no x', () => {
    const jwk = { ...(privateKey(100).export({ format: 'jwk' }) as Obj) };
    delete jwk.x;
    expect(() => createDidWebvhLog(jwk, 'example.com', undefined, T0)).toThrow(RangeError);
    expect(() => createDidWebvhLog(JSON.stringify(jwk), 'example.com', undefined, T0)).toThrow(
      'the key is not a private Ed25519 JWK'
    );
  });

  const T0 = at(0);

  it('makes a DID and a one-entry log that verifies', () => {
    const { did, log } = createDidWebvhLog(privateKey(100), 'example.com', undefined, T0);
    const parts = parseDidWebvh(did);
    expect(parts.host).toBe('example.com');
    const text = new TextDecoder().decode(log);
    expect(text.endsWith('\n') && text.split('\n').length === 2).toBe(true);
    const entry = JSON.parse(text) as Obj;
    expect(Object.keys(entry)).toEqual(['versionId', 'versionTime', 'parameters', 'state', 'proof']);
    expect(entry.versionTime).toBe('2026-01-01T00:00:00Z');
    expect(entry.parameters).toEqual({ method: 'did:webvh:1.0', scid: parts.scid, updateKeys: [mk(100)], portable: false });
    const state = entry.state as Obj;
    expect(state.id).toBe(did);
    expect(state.verificationMethod).toEqual([
      { id: did + '#key-1', type: 'Multikey', controller: did, publicKeyMultibase: mk(100) },
    ]);
    expect(state.assertionMethod).toEqual([did + '#key-1']);
    expect(state.authentication).toEqual([did + '#key-1']);
    const [proof] = entry.proof as Obj[];
    expect(proof.verificationMethod).toBe(didKeyVm(100));
    expect(proof.created).toBe(entry.versionTime);
    const result = ok(did, log);
    expect([result.versionNumber, result.metadata.portable]).toEqual([1, false]);
  });

  it('matches the creation steps done by text replacement', () => {
    const built = new Log().create([100], at(0), genesis([100], { portable: false }));
    const { did, log } = createDidWebvhLog(privateKey(100), 'example.com', undefined, T0);
    expect([did, new TextDecoder().decode(log)]).toEqual([built.did, built.text()]);
  });

  it('is the same for every form of the key', () => {
    const expected = createDidWebvhLog(privateKey(100), 'example.com', undefined, T0);
    const jwk = privateKey(100).export({ format: 'jwk' }) as Obj;
    for (const key of [JSON.stringify(jwk), jwk]) {
      expect(createDidWebvhLog(key as never, 'example.com', undefined, T0)).toEqual(expected);
    }
    const other = createDidWebvhLog(newEd25519KeyPair().privateKey, 'example.com', undefined, T0);
    expect(other.did).not.toBe(expected.did);
  });

  it('takes a port and a path', () => {
    for (const [domain, p, url] of [
      ['example.com:8443', undefined, 'https://example.com:8443/.well-known/did.jsonl'],
      ['Example.COM', ['dids', 'issuer'], 'https://example.com/dids/issuer/did.jsonl'],
      ['example.com', '/dids/issuer/', 'https://example.com/dids/issuer/did.jsonl'],
      ['example.com', 'users/ana maria', 'https://example.com/users/ana%20maria/did.jsonl'],
      ['example.com', ['a~b', '用户'], 'https://example.com/a~b/%E7%94%A8%E6%88%B7/did.jsonl'],
      ['example.com', '', 'https://example.com/.well-known/did.jsonl'],
    ] as Array<[string, string | string[] | undefined, string]>) {
      const { did, log } = createDidWebvhLog(privateKey(100), domain, p, T0);
      expect(didWebvhToUrl(did)).toBe(url);
      expect(ok(did, log).document.id).toBe(did);
    }
    const { did } = createDidWebvhLog(privateKey(100), 'example.com:8443', ['dids'], T0);
    expect(did.endsWith(':example.com%3A8443:dids')).toBe(true);
  });

  for (const [domain, p, code] of [
    ['localhost', undefined, 'invalidDid'],
    ['app.localhost', undefined, 'invalidDid'],
    ['127.0.0.1', undefined, 'invalidDid'],
    ['example', undefined, 'invalidDid'],
    ['example.com:0', undefined, 'invalidDid'],
    ['example.com:99999', undefined, 'invalidDid'],
    ['https://example.com', undefined, 'invalidDid'],
    ['example.com/dids', undefined, 'invalidDid'],
    ['bücher.example.com', undefined, 'invalidDid'],
    ['b%C3%BCcher.example.com', undefined, 'unsupported'],
    ['', undefined, 'invalidDid'],
    ['example.com', 'a//b', 'invalidDid'],
    ['example.com', ['..', 'admin'], 'invalidDid'],
    ['example.com', [' padded'], 'invalidDid'],
  ] as Array<[string, string | string[] | undefined, string]>) {
    it(`refuses ${JSON.stringify(domain)} ${JSON.stringify(p ?? null)} with ${code}`, () => {
      const e = caught(() => createDidWebvhLog(privateKey(100), domain, p, T0));
      expect(e.code).toBe(code);
    });
  }

  it('refuses bad arguments', () => {
    for (const key of [null, 42, new Uint8Array(32), '{"kty": "OKP", "crv": "Ed25519"}', 'not json']) {
      expect(() => createDidWebvhLog(key as never, 'example.com', undefined, T0)).toThrow(/key/);
    }
    const publicOnly = crypto.createPublicKey(privateKey(100));
    expect(() => createDidWebvhLog(publicOnly, 'example.com', undefined, T0)).toThrow(RangeError);
    expect(() => createDidWebvhLog(privateKey(100), null as never)).toThrow(TypeError);
    expect(() => createDidWebvhLog(privateKey(100), 'example.com', [1] as never)).toThrow(TypeError);
    expect(() => createDidWebvhLog(privateKey(100), 'example.com', undefined, '2026-01-01T00:00:00')).toThrow(
      ProtocolTimeError
    );
  });

  it('uses whole seconds of the current time', () => {
    const before = Math.floor(Date.now() / 1000) * 1000;
    const { log } = createDidWebvhLog(privateKey(100), 'example.com');
    const after = Date.now();
    const moment = Date.parse((JSON.parse(new TextDecoder().decode(log)) as Obj).versionTime as string);
    expect(moment).toBeGreaterThanOrEqual(before);
    expect(moment).toBeLessThanOrEqual(after);
    const stamped = createDidWebvhLog(privateKey(100), 'example.com', undefined, '2026-03-04T05:06:07.89+05:00');
    expect((JSON.parse(new TextDecoder().decode(stamped.log)) as Obj).versionTime).toBe('2026-03-04T00:06:07Z');
  });
});
