/**
 * Policy rules decisions against the shared cross-language vectors.
 *
 * These are the same files Python runs in tests/test_policy_rules_vectors.py. If the
 * two disagree on a verdict, a reason string, or a rule id, one of them is
 * wrong and the vectors say which case.
 */

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it, vi } from 'vitest';
import { parse as parseYaml } from 'yaml';

import {
  ALLOWED,
  RuleSet,
  loadRules,
  normalizePattern,
  normalizeResource,
  parseRules,
  resourceMatches,
} from './rules';

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = join(here, '..', '..', '..', '..', 'test-vectors', 'policy-rules');

interface Expectation {
  allow: boolean;
  reason: string;
  rule_id?: string;
  under_fence?: string | null;
  plain_problem?: string;
}

interface Case {
  name: string;
  did?: string;
  action: string;
  target: string;
  resource: string;
  chain?: string[];
  rules?: unknown;
  expect: Expectation;
}

const doc = JSON.parse(readFileSync(join(VECTORS, 'cases.json'), 'utf8')) as {
  default_rules: string;
  did: string;
  cases: Case[];
};

const defaultRules = parseRules(
  readFileSync(join(VECTORS, doc.default_rules), 'utf8'),
  doc.default_rules,
  parseYaml,
);

describe('Policy rules decision vectors', () => {
  it('loads the shared rules file', () => {
    expect(defaultRules.ok).toBe(true);
  });

  for (const testCase of doc.cases) {
    it(testCase.name, () => {
      const rules: RuleSet =
        testCase.rules !== undefined
          ? loadRules(testCase.rules, `<case:${testCase.name}>`)
          : defaultRules;

      const decision = rules.check(
        testCase.did ?? doc.did,
        testCase.action,
        testCase.target,
        testCase.resource,
        testCase.chain ?? [],
      );

      expect(decision.allow).toBe(testCase.expect.allow);
      expect(decision.reason).toBe(testCase.expect.reason);
      if (testCase.expect.rule_id !== undefined) {
        expect(decision.ruleId).toBe(testCase.expect.rule_id);
      }
      if (testCase.expect.plain_problem !== undefined) {
        // The words the server's log gets when the resource is not plain.
        expect(decision.plainProblem).toBe(testCase.expect.plain_problem);
      }
      if (testCase.expect.under_fence !== undefined) {
        // For a grant: the entry whose except reaches anywhere under the resource.
        const asked = [testCase.did ?? doc.did, testCase.action, testCase.target, testCase.resource] as const;
        expect(rules.fenceHit(...asked, testCase.chain ?? [], { under: true })?.ruleId ?? null).toBe(testCase.expect.under_fence);
      }
    });
  }
});

const oneForm = JSON.parse(readFileSync(join(VECTORS, 'one-form.json'), 'utf8')) as {
  cases: { value: string; resource: string | null; pattern: string | null }[];
};

describe('the one form of a web address (shared with Python and Go)', () => {
  const asPattern = (value: string): string | null => {
    try {
      return normalizePattern(value);
    } catch {
      return null;
    }
  };
  it.each(oneForm.cases.map((c) => [c.value, c] as const))('%s', (_value, c) => {
    expect(normalizeResource(c.value)).toBe(c.resource);
    expect(asPattern(c.value)).toBe(c.pattern);
    for (const written of [c.resource, c.pattern]) {
      if (written === null) continue;
      expect([written, null]).toContain(normalizeResource(written));
      if (c.pattern !== null) expect(asPattern(written)).toBe(written);
    }
  });

  it('refuses a web address that holds a lone surrogate, which is not text', () => {
    expect(normalizeResource('https://h/a\ud800b')).toBeNull();
    expect(asPattern('https://h/a\ud800b')).toBeNull();
    expect(normalizeResource('https://h/a\ud83d\ude00b')).toBe('https://h/a%F0%9F%98%80b');
  });
});

describe('Shield vector coverage', () => {
  it('is substantial enough to prove something', () => {
    expect(doc.cases.length).toBeGreaterThanOrEqual(60);
  });

  it('exercises every reason string', () => {
    const reasons = new Set(doc.cases.map((c) => c.expect.reason));
    expect([...reasons].sort()).toEqual(
      [
        'allowed',
        'invalid resource',
        'malformed rules',
        'no matching rule',
        'resource outside scope',
        'unknown did',
      ].sort(),
    );
  });

  it('has both allow and deny well represented', () => {
    const allowed = doc.cases.filter((c) => c.expect.allow).length;
    expect(allowed).toBeGreaterThanOrEqual(15);
    expect(doc.cases.length - allowed).toBeGreaterThanOrEqual(30);
  });
});

describe('Shield primitives', () => {
  it('normalises a resource the same way Python does', () => {
    expect(normalizeResource('reports/q3.txt')).toBe('reports/q3.txt');
    expect(normalizeResource('/reports/q3.txt')).toBe('reports/q3.txt');
    expect(normalizeResource('reports//q3.txt')).toBe('reports/q3.txt');
    expect(normalizeResource('reports/./q3.txt')).toBe('reports/q3.txt');
    expect(normalizeResource('reports/')).toBe('reports');
    expect(normalizeResource('a/b/../c')).toBe('a/c');
    expect(normalizeResource('../x')).toBeNull();
    expect(normalizeResource('..')).toBeNull();
    expect(normalizeResource('')).toBeNull();
    expect(normalizeResource('a\u0000b')).toBeNull();
  });

  it('keeps the query of a web address whole, as Python does', () => {
    expect(normalizeResource('GET https://a/b?x=/y//z')).toBe('GET https://a/b?x=/y//z');
    expect(normalizeResource('GET https://a/b/?x')).toBe('GET https://a/b/?x');
    expect(normalizeResource('https://a?x')).toBe('https://a?x');
    expect(normalizeResource('GET https://a/b?v=1.2')).toBe('GET https://a/b?v=1.2');
    expect(normalizeResource('GET https://a/b?range=1..5')).toBe('GET https://a/b?range=1..5');
    for (const bad of [
      'GET https://a/b?x=..&y=.',
      'GET https://a/b/../c',
      'GET https://a/b/./c',
      'GET https://a/%2E/c',
      'GET https://a/b%3F/../c',
      'GET https://a/b?x=/../c',
      'GET https://a/b#/./c',
      'GET https://a/b?x=\\..\\c',
      'GET https://a/b/..?x',
    ]) {
      expect(normalizeResource(bad)).toBeNull();
    }
    expect(normalizePattern('GET https://api.example/search?q=*')).toBe('GET https://api.example/search?q=*');
    for (const bad of [
      'GET https://a?x/**/y',
      'GET https://a?x/../b',
      'GET https://a?x\\..',
      'GET https://a/.?x',
      'GET https://a/..#x',
      'GET https://a?x=**&y',
      'GET https://a/**?x',
    ]) {
      expect(() => normalizePattern(bad)).toThrow();
    }
    expect(normalizePattern('GET https://a#**')).toBe('GET https://a#**');
  });

  it('reads a web address only in its one form, as Python does', () => {
    for (const bad of [
      'GET https:/a/../b',
      'https:/a/b',
      '/https://a/b',
      'GET  https://a/b',
      'GET\u00a0https://a/b',
      'https:///a',
      'https://a\\b/c',
      'https://a/b%2fc',
      'https://a@b/c',
      'proxy/https://a/../b',
      'a%3F/../x',
    ]) {
      expect(normalizeResource(bad)).toBeNull();
    }
    expect(normalizeResource('https://a/?q')).toBe('https://a/?q');
    expect(normalizeResource('file:///etc/x')).toBe('file:///etc/x');
    expect(normalizeResource('file:///')).toBe('file://');
    expect(normalizeResource('proxy/https://a/b')).toBe('proxy/https:/a/b');
    expect(normalizeResource('C:/a/../b')).toBe('C:/b');
    const host = normalizePattern('GET https://*.api.example/**');
    expect(resourceMatches(host, 'GET https://other.example#.api.example')).toBe(false);
    expect(resourceMatches(normalizePattern('GET https://api.example/**'), 'GET https://api.example?x=1')).toBe(true);
    const item = normalizePattern('POST https://api.example/items/*');
    expect(resourceMatches(item, 'POST https://api.example/items/#sha256:ab')).toBe(false);
    expect(resourceMatches(item, 'POST https://api.example/items/42#sha256:ab')).toBe(true);
    expect(resourceMatches(normalizePattern('file:///srv/**'), 'file://srv/a.txt')).toBe(false);
    for (const bad of ['https:/a/**', 'GET  https://a/**', 'https://a\\b/**', 'https:///**', 'https://**?q']) {
      expect(() => normalizePattern(bad)).toThrow();
    }
  });

  it('reads any method word, one host form, no // in a path and a dot part before a ;, as Python does', () => {
    for (const bad of [
      'https://a//?q',
      'GET https://a//b?x',
      'file:////etc/x',
      'https://a;b/x',
      'https://a:80.b/x',
      'https://a:/x',
      'https://:80/x',
      'https://*.a/x',
      'https://a\uff0fb/x',
      'https://[::1]x/x',
      'https://a/b/..;/c',
      'https://a/b/.;x/c',
      'reports/..;/x',
      'reports/..%3B/x',
      'proxy/https://a?b/x',
      'jdbc:pg://a#b/x',
      'git/ssh://me@host/x',
      'proxy/https:/a%3fb/x',
    ]) {
      expect(normalizeResource(bad)).toBeNull();
    }
    expect(normalizeResource('M-SEARCH https://a/b')).toBe('M-SEARCH https://a/b');
    expect(normalizeResource('* https://a/b?x')).toBeNull();
    expect(normalizeResource('GET_2 https://a/b')).toBe('GET_2 https://a/b');
    expect(normalizeResource('G.T https://a/b')).toBe('G.T https:/a/b');
    expect(normalizeResource('C://a?/b')).toBe('C:/a?/b');
    expect(normalizeResource('https://b\u00fccher.example:8443/x')).toBe('https://b\u00fccher.example:8443/x');
    expect(normalizeResource('https://[::1]:8080/x')).toBe('https://[::1]:8080/x');
    expect(normalizeResource('reports/a;b/x')).toBe('reports/a;b/x');
    expect(normalizeResource('proxy/https://a/b?c')).toBe('proxy/https:/a/b?c');
    expect(normalizePattern('* https://*.example:*/**')).toBe('* https://*.example:*/**');
    const anyHost = normalizePattern('GET https://**/b/**');
    expect(resourceMatches(anyHost, 'GET https://b/x')).toBe(false);
    expect(resourceMatches(anyHost, 'GET https://h/b/x')).toBe(true);
    for (const [bad, why] of [
      ['GET https://a//b/?x', 'its path holds "//"; write one "/"'],
      ['https://a;b/**', 'its host holds ";"; write a host of letters'],
      ['https://a:8x/**', 'its port is not a number; write it as digits'],
      ['https://u@a/**', '"https:" takes no user name before the host; write https://host/path'],
      ['https://a b/**', 'its host holds a space; take it out'],
      ['https://a%2e/**', 'its host holds "%"; write the host as plain text'],
      ['mysql://u:p%40@a/x', 'its user name or password holds "%"; leave the password out of the rule'],
      ['file://C:/a/**', 'it has a drive where the host goes; write three slashes before the drive'],
      ['mongodb://a,b/x', 'it names more than one host; a rule names one host, so write one rule for each'],
      ['https://:80/**', 'it has a port and no host name; write the host before the port'],
      ['https:///**', '"https:" needs a host; write https://host/path'],
      ['https://[::1/x', 'its IPv6 address needs its closing "]"'],
      ['https://h/x ', 'it ends with a space; take it out'],
      ['ssh://*@h/**', 'its user name before the host holds "*"'],
      ['ssh://a@b@h/**', 'it holds a second "@" before its path, so no rule can allow it'],
      ['https:/h/x', 'it has one "/" after "https:"; write two'],
      ['GET  https://h/x', 'it has more than one space, or another kind of space, after the method word'],
    ]) {
      expect(() => normalizePattern(bad)).toThrow(
        `a web address is written scheme://host/path or METHOD scheme://host/path, but ${why}`,
      );
    }
    expect(() => normalizePattern('reports/..;/x')).toThrow('it has a part that reads as "." or ".."');
    expect(() => normalizePattern('reports/.. /x')).toThrow('it has a part that reads as "." or ".."');
    expect(() => normalizePattern('reports/\uff0e\uff0e/x')).toThrow('it has a part that reads as "." or ".."');
    expect(() => normalizePattern('G**T https://a/x')).toThrow('it has a "**" inside a part; write "*" there');
    expect(() => normalizePattern('jdbc:pg://a?b/x')).toThrow('so no call can match it');
    expect(normalizePattern('** https://a/**')).toBe('** https://a/**');
    expect(resourceMatches(normalizePattern('** https://a/**'), 'M-SEARCH https://a/x')).toBe(true);
    expect(resourceMatches(normalizePattern('G*T https://a/x'), 'GET https://a/x')).toBe(true);
  });

  it('lets schemes a URL client does not fetch have an empty host or a user name, as Python does', () => {
    expect(normalizePattern('sqlite:///data/**')).toBe('sqlite:///data/**');
    expect(resourceMatches('sqlite:///data/**', 'sqlite:///data/app.db')).toBe(true);
    expect(resourceMatches('sqlite://*/data/**', 'sqlite:///data/app.db')).toBe(false);
    expect(resourceMatches('file://**/etc/x', 'file:///etc/x')).toBe(false);
    expect(resourceMatches('ssh://git@github.com/org/**', 'ssh://git@github.com/org/x')).toBe(true);
    expect(resourceMatches('ssh://git@github.com/org/**', 'ssh://other@github.com/org/x')).toBe(false);
    expect(resourceMatches('ssh://*/org/**', 'ssh://git@github.com/org/x')).toBe(false);
    expect(resourceMatches('ssh://git@*.com/**', 'ssh://git@github.com/org/x')).toBe(true);
    for (const bad of ['ssh://a@b@c/x', 'ssh://git@/x', 'ssh://g%40t@h/x', 'http:///x', 'ftp://u@h/x']) {
      expect(normalizeResource(bad)).toBeNull();
    }
    expect(normalizeResource('redis://:pw@cache:6379/0')).toBe('redis://:pw@cache:6379/0');
  });

  it('reads a * in a query as one value, as Python does', () => {
    const next = normalizePattern('https://h/login?next=/*');
    expect(resourceMatches(next, 'https://h/login?next=/home')).toBe(true);
    for (const other of ['//other.example', '/%2Fother.example', '/a&next=x']) {
      expect(resourceMatches(next, `https://h/login?next=${other}`)).toBe(false);
    }
    expect(resourceMatches(normalizePattern('https://h/s?q=*'), 'https://h/s?q=a&page=2')).toBe(false);
    expect(resourceMatches(normalizePattern('https://h/s?q=**'), 'https://h/s?q=a&page=2')).toBe(true);
    expect(resourceMatches('https://h/s?a=/*/b', 'https://h/s?a=//b')).toBe(false);
    expect(resourceMatches('https://h/s?a=//b', 'https://h/s?a=//b')).toBe(true);
    expect(resourceMatches('https://h/items/*', 'https://h/items/5?x=1&y=2')).toBe(true);
    expect(resourceMatches('https://h/items/*', 'https://h/items/5?x=1')).toBe(true);
    expect(resourceMatches(normalizePattern('https://h/s?q=*'), 'https://h/s?q=a;b=1')).toBe(false);
    expect(resourceMatches(normalizePattern('https://h/s?q=*'), 'https://h/s?q=a%3Bb=1')).toBe(false);
  });

  it('matches the path and the query of a web address apart, as Python does', () => {
    const pdf = normalizePattern('GET https://h/files/*.pdf');
    for (const other of ['a.txt?.pdf', 'a.txt#.pdf', 'a.txt?x=.pdf', 'a.pdf?x=1']) {
      expect(resourceMatches(pdf, `GET https://h/files/${other}`)).toBe(false);
    }
    expect(resourceMatches(pdf, 'GET https://h/files/a.pdf')).toBe(true);
    const users = normalizePattern('GET https://h/v1/users/*');
    for (const one of ['5?expand=a&fields=b', '5?a#f', '5?next=/a/b']) {
      expect(resourceMatches(users, `GET https://h/v1/users/${one}`)).toBe(true);
    }
    expect(resourceMatches(normalizePattern('GET https://h/v1/**'), 'GET https://h/v1?x=1')).toBe(true);
    expect(resourceMatches(normalizePattern('GET https://h/report'), 'GET https://h/report?x=1')).toBe(false);
    expect(resourceMatches(normalizePattern('GET https://h/report?**'), 'GET https://h/report?x=1')).toBe(true);
    expect(resourceMatches(normalizePattern('GET https://h/s?q=*'), 'GET https://h/s')).toBe(false);
    expect(resourceMatches(normalizePattern('*:/h/files/*.pdf'), 'https://h/files/a.txt?.pdf')).toBe(false);
    expect(() => normalizePattern('GET https://h/**?*')).toThrow('"**" already covers any query and fragment, so drop "?*"');
    expect(() => normalizePattern('GET https://h/**?q=1')).toThrow('or end the rule with "**", which covers any query');
  });

  it('counts a slash at the end of a web address path, as Python does', () => {
    expect(normalizeResource('GET https://h/api/')).toBe('GET https://h/api/');
    expect(normalizeResource('GET https://h/')).toBe('GET https://h');
    expect(normalizePattern('GET https://h/api/')).toBe('GET https://h/api/');
    expect(resourceMatches('GET https://h/api', 'GET https://h/api/')).toBe(false);
    expect(resourceMatches('GET https://h/api/', 'GET https://h/api')).toBe(false);
    expect(resourceMatches('GET https://h/api/**', 'GET https://h/api/')).toBe(true);
    expect(resourceMatches('GET https://h/api/**', 'GET https://h/api')).toBe(true);
    expect(resourceMatches('GET https://h/api/*', 'GET https://h/api/')).toBe(false);
    expect(resourceMatches('GET https://h', 'GET https://h')).toBe(true);
    expect(normalizeResource('reports/')).toBe('reports');
  });

  it('reads more look-alikes, encoded spaces and hosts as Python does', () => {
    for (const bad of [
      'reports/..\u2216..\u2216b',
      'reports/..\ufe68..\ufe68b',
      'reports/..\u00a5..\u00a5b',
      'reports/..\u20a9..\u20a9b',
      'reports/\ufe30/b',
      'reports/..%20/b',
      'reports/..%09/b',
      'reports/%2e%2e%20/b',
      'reports/..%C2%A0/b',
      'reports/..+/b',
      'https://h/files/..%20/b',
      'ssh://git@../x',
      'https://..:443/x',
      'ssh://..@h/x',
      'proxy/https://b%2f.a.example/x',
      'proxy/https://b\uff0f.a.example/x',
      'proxy/https://b\uff20x.a.example/x',
      'proxy/https://a%40b.example/x',
    ]) {
      expect(normalizeResource(bad)).toBeNull();
    }
    expect(normalizeResource('reports/a%20b')).toBe('reports/a%20b');
    expect(normalizeResource('reports/\u00a5100')).toBe('reports/\u00a5100');
    expect(normalizeResource('proxy/http\u017f://a?b/x')).toBe('proxy/http\u017f:/a?b/x');
    expect(() => normalizePattern('https://..:8443/**')).toThrow('its host or user name reads as "." or ".."');
  });

  it('refuses a long name at once', () => {
    for (const value of [
      'a'.repeat(200000),
      'a1'.repeat(100000),
      `x/${'a'.repeat(200000)}!:/x?`,
      `reports/${' '.repeat(200000)}x`,
      `GET https://h/${'a/'.repeat(100000)}`,
      `GET https://h/${'/'.repeat(200000)}x`,
    ]) {
      const began = Date.now();
      expect(normalizeResource(value)).toBeNull();
      expect(() => normalizePattern(value)).toThrow('longer than 16384 characters');
      expect(Date.now() - began).toBeLessThan(2000);
    }
    // 16384 characters is the longest, counted as Python counts them: one emoji is one.
    expect(normalizeResource(`reports/${'\u{1F600}'.repeat(8193)}`)).not.toBeNull();
    expect(normalizeResource(`reports/${'\u{1F600}'.repeat(16376)}`)).not.toBeNull();
    expect(normalizeResource(`reports/${'\u{1F600}'.repeat(16377)}`)).toBeNull();
  });

  it('matches the longest resource against many * parts at once', () => {
    const pattern = normalizePattern(`GET https://api.example/**/${'*/'.repeat(60)}z`);
    const start = 'GET https://api.example/';
    for (const [path, fits] of [
      [`${'a/'.repeat(8170)}z`, true],
      ['a/'.repeat(8180), false],
      ['a'.repeat(16300), false],
    ] as const) {
      expect((start + path).length).toBeLessThanOrEqual(16384);
      const resource = normalizeResource(start + path);
      expect(resource).not.toBeNull();
      const began = Date.now();
      expect(resourceMatches(pattern, resource as string)).toBe(fits);
      expect(Date.now() - began).toBeLessThan(2000);
    }
  });

  it('reads a space at the end and look-alike dots and slashes as Python does', () => {
    for (const bad of [
      'https://a/b ',
      'https://a/b /',
      'https://a/.. /b',
      'reports/.. /x',
      'reports/\uff0e\uff0e\uff0f\uff0e\uff0e\uff0fetc',
      'reports/\u2025/x',
      'reports/a\u2215../x',
      'https://a/\uff0e\uff0e/b',
      'https://\u1c8a.example/x',
      'https://\u{2ebf0}.example/x',
      '..%2F..%2Fx# https://a/b',
      '..%3b https://a/b',
    ]) {
      expect(normalizeResource(bad)).toBeNull();
    }
    expect(normalizeResource('reports/a b')).toBe('reports/a b');
    expect(normalizeResource('reports/a\uff0eb')).toBe('reports/a\uff0eb');
  });

  it('reads any other name as before, but refuses a dot part after ? or #', () => {
    expect(normalizeResource('slack//#general/msg1')).toBe('slack/#general/msg1');
    expect(normalizeResource('a/b/../?x')).toBe('a/?x');
    expect(normalizeResource('a/b?x=/../c')).toBeNull();
    expect(normalizeResource('reports/a#b/./c')).toBeNull();
    expect(normalizeResource('reports/a#v1.2/..x')).toBe('reports/a#v1.2/..x');
    expect(normalizePattern('slack/#general/**')).toBe('slack/#general/**');
    expect(normalizePattern('a?x/**')).toBe('a?x/**');
    expect(resourceMatches('slack/*/*', 'slack/#general/msg1')).toBe(true);
  });

  it('loads a URL rule ending in ?.../** without the /**, and says so once', () => {
    const said = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const raw = 'GET https://warn.example/x?once=1/**';
      expect(normalizePattern(raw)).toBe('GET https://warn.example/x?once=1');
      expect(normalizePattern(raw)).toBe('GET https://warn.example/x?once=1');
      expect(said).toHaveBeenCalledTimes(1);
      expect(String(said.mock.calls[0][0])).toContain('allows only "GET https://warn.example/x?once=1"');
    } finally {
      said.mockRestore();
    }
  });

  it('never splits a query into segments', () => {
    const mid = normalizePattern('GET https://api.example/**/public/*');
    const resource = (value: string): string => normalizeResource(value) as string;
    expect(resourceMatches(mid, resource('GET https://api.example/private/y?n=/public/z'))).toBe(false);
    expect(resourceMatches(mid, resource('GET https://api.example/v1/public/items?page=2'))).toBe(true);
    const items = normalizePattern('GET https://api.example/items*');
    expect(resourceMatches(items, resource('GET https://api.example/items?next=/b'))).toBe(false);
  });

  it('rejects a malformed pattern rather than guessing', () => {
    for (const bad of ['a/**b', 'a/../b', 'a/./b', '', '**b']) {
      expect(() => normalizePattern(bad)).toThrow();
    }
  });

  it('treats a segment as the unit of matching', () => {
    expect(resourceMatches('reports/**', 'reports')).toBe(true);
    expect(resourceMatches('reports/*', 'reports/2026/q3.txt')).toBe(false);
    expect(resourceMatches('public.*', 'public.customers')).toBe(true);
    expect(resourceMatches('a.b', 'axb')).toBe(false);
  });

  it('denies everything when a document will not load', () => {
    const rules = loadRules({ version: 1, rules: [] });
    expect(rules.ok).toBe(false);
    expect(rules.check('did:web:a', 'x', 'y', 'z').reason).toBe('malformed rules');
  });

  it('refuses YAML text when no parser is supplied, rather than pretending', () => {
    const rules = parseRules('version: 2\nrules: []\n', 'rules.yaml');
    expect(rules.ok).toBe(false);
    expect(rules.check('did:web:a', 'x', 'y', 'z').reason).toBe('malformed rules');
  });

  it('reports the allowed reason as the shared constant', () => {
    expect(ALLOWED).toBe('allowed');
  });
});
