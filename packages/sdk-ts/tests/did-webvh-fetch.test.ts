/**
 * The default fetch path for did:webvh logs: resolution, the verifier and the
 * status-list key resolver all go through the careful fetcher once, for the
 * log's URL, asking for JSON Lines, with the byte limit and a deadline.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../src/safe-fetch', async (importOriginal) => {
  const real = await importOriginal<typeof import('../src/safe-fetch')>();
  return { ...real, safeFetchBytes: vi.fn() };
});

import {
  DEFAULT_WEBVH_RECORD,
  DID_WEBVH_ACCEPT,
  didWebvhToUrl,
  MemoryVersionRecord,
  resolveDidWebvh,
  resolveDidWebvhForVerifier,
} from '../src/did-webvh';
import { SafeFetchError, safeFetchBytes } from '../src/safe-fetch';
import { Signer } from '../src/signer';
import { defaultStatusKeyResolver } from '../src/status-list';
import { REASON_NO_KEY, verify, Verifier } from '../src/verifier';
import { at, basic, Log, mk, NOW, privateJwk } from './did-webvh-helpers';

type Obj = Record<string, unknown>;

const fetchMock = vi.mocked(safeFetchBytes);

afterEach(() => {
  fetchMock.mockReset();
  vi.restoreAllMocks();
});

const INTENT = { action: 'read', target: 'ledger', resource: 'https://bank.example.com/ledger' };

function sign(did: string, seed = 100) {
  return new Signer({ privateKey: privateJwk(seed), did }).sign({ intent: INTENT });
}

/** Serve logs by URL through the mocked careful fetcher; record every URL fetched. */
function serve() {
  const logs = new Map<string, Uint8Array>();
  const fetched: string[] = [];
  fetchMock.mockImplementation(async (url: string) => {
    fetched.push(url);
    const body = logs.get(url);
    if (!body) throw new SafeFetchError('the server did not answer 200', 404);
    return body;
  });
  const publish = (log: Log, body?: Uint8Array) => {
    logs.set(didWebvhToUrl(log.did), body ?? log.bytes());
    return log;
  };
  return { publish, fetched };
}

/** Entry 2 replaces seed 100's assertion key with seed 200's. */
function rotated(): Log {
  const log = basic();
  const state = JSON.parse(JSON.stringify(log.entries[0].state)) as Obj;
  (state.verificationMethod as Obj[])[0].publicKeyMultibase = mk(200);
  return log.update([1], at(1), {}, state);
}

describe('the default did:webvh fetch', () => {
  it('fetches once, with the limit, the deadline and the JSON Lines Accept header', async () => {
    const log = basic('example.com%3A8443:dids:issuer');
    fetchMock.mockResolvedValue(log.bytes());
    const result = await resolveDidWebvh(log.did, { timeoutMs: 7000, now: NOW });
    expect(result.versionNumber).toBe(1);
    expect(fetchMock.mock.calls).toEqual([
      [
        'https://example.com:8443/dids/issuer/did.jsonl',
        { timeoutMs: 7000, maxBytes: 1024 * 1024, accept: DID_WEBVH_ACCEPT, framed: true },
      ],
    ]);
    await resolveDidWebvh(log.did, { now: NOW, limits: { maxBytes: 4096 } });
    expect(fetchMock.mock.calls[1][1]).toEqual({ timeoutMs: 10_000, maxBytes: 4096, accept: DID_WEBVH_ACCEPT, framed: true });
  });

  it('is what the verifier uses when no log fetcher is given', async () => {
    const log = basic();
    fetchMock.mockResolvedValue(log.bytes());
    const cred = await new Signer({ privateKey: privateJwk(100), did: log.did }).sign({
      intent: { action: 'read', target: 'ledger', resource: 'https://bank.example.com/ledger' },
    });
    const r = await new Verifier().checkVouchCredential(cred, { replayStore: false });
    expect(r.isValid, r.error).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, opts] = fetchMock.mock.calls[0];
    expect(url).toBe('https://example.com/.well-known/did.jsonl');
    expect(opts).toMatchObject({ maxBytes: 1024 * 1024, accept: DID_WEBVH_ACCEPT, framed: true });
    expect(opts!.timeoutMs).toBeGreaterThan(0);
    expect(opts!.timeoutMs).toBeLessThanOrEqual(10_000);
  });

  it('is what the status-list key resolver uses by default', async () => {
    const log = basic();
    fetchMock.mockResolvedValue(log.bytes());
    const key = await defaultStatusKeyResolver()(log.did, log.did + '#key-1');
    expect(key).toBeTruthy();
    expect(fetchMock.mock.calls[0][0]).toBe('https://example.com/.well-known/did.jsonl');
  });
});

describe('states read over the default fetch', () => {
  it('are reused for the ttl at most (never for ttl 0)', async () => {
    const s = serve();
    const log = s.publish(basic());
    const verifier = new Verifier();
    for (let i = 0; i < 3; i++) {
      const r = await verifier.checkVouchCredential(await sign(log.did), { replayStore: false });
      expect(r.isValid, r.error).toBe(true);
    }
    expect(s.fetched.length).toBe(1);
    const uncached = s.publish(basic('no-cache.example.com', { ttl: 0 }));
    for (let i = 0; i < 2; i++) {
      const r = await verifier.checkVouchCredential(await sign(uncached.did), { replayStore: false });
      expect(r.isValid, r.error).toBe(true);
    }
    expect(s.fetched.slice(1)).toEqual(Array(2).fill('https://no-cache.example.com/.well-known/did.jsonl'));
  });

  it('give way to a newer version seen elsewhere', async () => {
    const s = serve();
    const log = rotated();
    s.publish(log, log.truncated(1));
    const shared = new MemoryVersionRecord();
    let r = await verify(await sign(log.did), undefined, { replayStore: false, didWebvhRecord: shared });
    expect(r.isValid, r.error).toBe(true);
    // Another server saw entry 2 and wrote it to the shared record.
    shared.put(log.did, log.entries[1].versionId as string);
    r = await verify(await sign(log.did), undefined, { replayStore: false, didWebvhRecord: shared });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    expect(s.fetched.length).toBe(2);
  });

  it('expire', async () => {
    const s = serve();
    const log = s.publish(basic('example.com', { ttl: 60 }));
    const clock = { now: 1_000_000 };
    vi.spyOn(performance, 'now').mockImplementation(() => clock.now);
    await resolveDidWebvhForVerifier(log.did, { keep: true });
    clock.now += 59_000;
    await resolveDidWebvhForVerifier(log.did, { keep: true });
    expect(s.fetched.length).toBe(1);
    clock.now += 2_000;
    await resolveDidWebvhForVerifier(log.did, { keep: true });
    expect(s.fetched.length).toBe(2);
  });

  it('record what they hold in a record that has not seen the DID', async () => {
    const s = serve();
    const log = s.publish(basic());
    await resolveDidWebvhForVerifier(log.did, { keep: true });
    const record = new MemoryVersionRecord();
    const again = await resolveDidWebvhForVerifier(log.did, { keep: true, record });
    expect(s.fetched.length).toBe(1);
    expect(record.get(log.did)).toBe(again.latestVersionId);
  });

  it('are never kept for a fetcher of the caller', async () => {
    const s = serve();
    const log = basic();
    let asked = 0;
    const fetchDidLog = async () => {
      asked += 1;
      return log.bytes();
    };
    for (let i = 0; i < 2; i++) {
      const r = await verify(await sign(log.did), undefined, { replayStore: false, fetchDidLog });
      expect(r.isValid, r.error).toBe(true);
    }
    expect(asked).toBe(2);
    expect(s.fetched).toEqual([]);
  });

  it('are used by the status-list key resolver, with the default record', async () => {
    const s = serve();
    const log = s.publish(basic());
    const key = await defaultStatusKeyResolver()(log.did, log.did + '#key-1');
    expect(key).toBeTruthy();
    expect(DEFAULT_WEBVH_RECORD.get(log.did)).toBe(log.entries[0].versionId);
    await defaultStatusKeyResolver()(log.did, log.did + '#key-1');
    expect(s.fetched.length).toBe(1);
  });

  it('are not read once the fetch time is spent', async () => {
    const s = serve();
    const log = s.publish(basic());
    const verifier = new Verifier();
    expect((await verifier.checkVouchCredential(await sign(log.did), { replayStore: false })).isValid).toBe(true);
    const cred = await sign(log.did);
    const now = new Date().toISOString();
    // The budget starts at 0 and every later reading is far past it.
    vi.spyOn(Date, 'now').mockReturnValueOnce(0).mockReturnValue(10 ** 12);
    const r = await verifier.checkVouchCredential(cred, { replayStore: false, maxFetchMs: 1, now });
    expect([r.isValid, r.error]).toEqual([false, REASON_NO_KEY]);
    expect(s.fetched.length).toBe(1);
  });
});
