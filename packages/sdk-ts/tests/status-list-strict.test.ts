/**
 * The strict BitstringStatusList profile and the full credential status check
 * against the shared vector at test-vectors/bitstring-status-list/strict-profile.json,
 * which every language runs.
 */
import * as fs from 'fs';
import * as path from 'path';
import * as zlib from 'zlib';

import { describe, expect, it } from 'vitest';

import {
  checkCredentialStatus,
  decodeBitstring,
  MAX_DECODED_BITSTRING_BYTES,
  StatusListError,
  verifyStatus,
} from '../src/status-list';

const VECTOR = path.join(__dirname, '..', '..', '..', 'test-vectors', 'bitstring-status-list', 'strict-profile.json');
const v = JSON.parse(fs.readFileSync(VECTOR, 'utf8'));

describe('strict profile vector', () => {
  it('uses the same limits', () => {
    expect(v.max_decoded_bytes).toBe(MAX_DECODED_BITSTRING_BYTES);
    expect(v.min_bits).toBe(131072);
  });
  for (const c of v.profile_cases) {
    it(c.name, () => {
      const run = () =>
        verifyStatus({ credentialStatus: c.credentialStatus, statusListCredential: c.statusListCredential });
      if ('bit' in c.expected) expect(run()).toBe(c.expected.bit);
      else expect(run).toThrow(StatusListError);
    });
  }
});

describe('full credential status check vector', () => {
  for (const c of v.credential_cases) {
    it(c.name, async () => {
      const lists: Record<string, unknown> = c.statusLists ?? {};
      const r = await checkCredentialStatus(c.credential, {
        now: v.now,
        clockSkewSeconds: v.clockSkewSeconds,
        fetchStatusList: async (url: string) => {
          if (!Object.prototype.hasOwnProperty.call(lists, url)) throw new Error('not found');
          return JSON.parse(JSON.stringify(lists[url]));
        },
        fetchDidDocument: async () => {
          throw new Error('no network in this test');
        },
      });
      expect(r.reason).toBe(c.expected);
      expect(r.ok).toBe(c.expected === 'status_ok' || c.expected === 'no_status');
    });
  }
});

describe('bounded decompression', () => {
  function encode(gz: Buffer): string {
    return 'u' + gz.toString('base64url');
  }

  it('stops a large gzip member while decompressing', () => {
    const gz = zlib.gzipSync(Buffer.alloc(64 * 1024 * 1024));
    const before = process.memoryUsage().rss;
    const t = performance.now();
    expect(() => decodeBitstring(encode(gz))).toThrow(/larger than/);
    expect(performance.now() - t).toBeLessThan(5000);
    // Nothing near the full 64 MiB was kept.
    expect(process.memoryUsage().rss - before).toBeLessThan(48 * 1024 * 1024);
  });

  it('a fetch failure never leaks the fetched text into the detail', async () => {
    const r = await checkCredentialStatus(
      {
        issuer: v.issuer,
        credentialStatus: {
          type: 'BitstringStatusListEntry',
          statusPurpose: 'revocation',
          statusListIndex: '1',
          statusListCredential: 'https://issuer.example/status/secret',
        },
      },
      {
        now: v.now,
        fetchStatusList: async () => {
          throw new Error('SECRET-BODY <html>internal</html>');
        },
      }
    );
    expect(r.reason).toBe('status_unavailable');
    expect(r.detail).not.toMatch(/SECRET|internal/);
  });

  it('refuses a naive now and an out-of-range skew as caller errors', async () => {
    await expect(checkCredentialStatus({}, { now: '2026-01-15T00:00:00' })).rejects.toThrow();
    await expect(checkCredentialStatus({}, { clockSkewSeconds: 121 })).rejects.toThrow();
  });
});
