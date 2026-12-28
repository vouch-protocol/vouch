/**
 * The policy file loader, as vouch/policy reads it (tests/test_policy_file.py).
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { Guard, requireGuard } from '../index';

import {
  PolicyError,
  checkSigner,
  cliPolicyPath,
  loadPolicy,
  parsePolicyText,
  policyFromObject,
  resolvePolicy,
} from './index';

const REPO = path.resolve(__dirname, '../../../..');
const EXAMPLE_A = path.join(REPO, 'tests', 'policy_files', 'example_a.json');
const EXAMPLE_B = path.join(REPO, 'tests', 'policy_files', 'example_b.json');
const AGENT = 'did:web:agents.acme.com:nightly';

function base(sections: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: 1,
    target: 't',
    trust: { issuers: [AGENT] },
    rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
    ...sections,
  };
}

function errorsOf(doc: unknown): string[] {
  try {
    policyFromObject(doc, { env: {} });
  } catch (error) {
    expect(error).toBeInstanceOf(PolicyError);
    return (error as Error).message.split('\n');
  }
  throw new Error('expected a PolicyError');
}

let dir: string;
let cwd: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-policy-'));
  cwd = process.cwd();
});
afterEach(() => {
  process.chdir(cwd);
  fs.rmSync(dir, { recursive: true, force: true });
});

function write(name: string, body: string | Buffer, mode = 0o600): string {
  const file = path.join(dir, name);
  fs.writeFileSync(file, body);
  fs.chmodSync(file, mode);
  return file;
}

describe('valid files', () => {
  it('reads worked example A with its meaning', () => {
    const p = loadPolicy(EXAMPLE_A, { env: {} });
    expect(p.target).toBe('reports');
    expect(p.trust.roots).toEqual(['did:web:acme.com']);
    expect(p.credential.maxLifetime).toBe(600);
    expect(p.rules.check(AGENT, 'read_file', 'reports', 'reports/q3.txt').allow).toBe(true);
    expect(p.rules.check('did:web:other', 'read_file', 'reports', 'reports/q3.txt').allow).toBe(false);
  });

  it('reads worked example B with its meaning', () => {
    const p = loadPolicy(EXAMPLE_B, { env: {} });
    expect(p.trust.keys.get('did:web:agents.example.org:payer')?.mldsa44).toBeDefined();
    expect(p.heartbeat.vitalsService?.interval).toBe(30);
    expect(p.heartbeat.vitalsService?.livePassValidity).toBe(45);
    expect(p.heartbeat.vitalsService?.requireAudience).toBe(true);
    expect(p.network.allowedHosts).toEqual(['vitals.example.org']);
  });

  it('fills defaults for the smallest policy', () => {
    const p = policyFromObject({ version: 1 }, { env: {} });
    expect(p.signing).toEqual({ defaultValidity: 300, maxValidity: 3600, hybrid: false, consent: 'never', allowAnyAction: false, allowGrants: false });
    expect(p.heartbeat.vitalsService).toBeUndefined();
    expect(Object.isFrozen(p)).toBe(true);
  });

  it('reads YAML when the name says so, with an injected parser', () => {
    const file = write('vouch-policy.yaml', 'version: 1\ntarget: t\n');
    const yaml = require('yaml');
    const p = loadPolicy(file, { env: {}, yamlParse: (t: string) => yaml.parse(t, { schema: 'core' }) });
    expect(p.target).toBe('t');
  });
});

describe('the search order', () => {
  it('takes an explicit path, then VOUCH_POLICY, then the working directory', () => {
    process.chdir(dir);
    write('vouch-policy.json', JSON.stringify(base({ target: 'cwd' })));
    const envFile = write('env.json', JSON.stringify(base({ target: 'env' })));
    const explicit = write('explicit.json', JSON.stringify(base({ target: 'explicit' })));
    expect(loadPolicy(explicit, { env: { VOUCH_POLICY: envFile } }).target).toBe('explicit');
    expect(loadPolicy(undefined, { env: { VOUCH_POLICY: envFile } }).target).toBe('env');
    expect(loadPolicy(undefined, { env: {} }).target).toBe('cwd');
  });

  it('refuses a missing VOUCH_POLICY file instead of falling through', () => {
    process.chdir(dir);
    write('vouch-policy.json', JSON.stringify(base()));
    expect(() => loadPolicy(undefined, { env: { VOUCH_POLICY: path.join(dir, 'typo.json') } })).toThrow(
      /typo\.json: there is no such file\. To make it: pip install vouch-protocol, then vouch policy init '?[^ ]*typo\.json'? --root yourcompany\.com/,
    );
  });

  it('names every place when there is no policy, and only the CLI reads $VOUCH_DIR', () => {
    process.chdir(dir);
    const home = path.join(dir, 'vdir');
    fs.mkdirSync(home);
    expect(() => loadPolicy(undefined, { env: { VOUCH_DIR: home } })).toThrow(/no policy file: .*VOUCH_POLICY.*vouch-policy\.json/);
    write('vdir/policy.json', JSON.stringify(base({ target: 'personal' })));
    expect(() => loadPolicy(undefined, { env: { VOUCH_DIR: home } })).toThrow(/no policy file/);
    expect(loadPolicy(undefined, { env: { VOUCH_DIR: home }, cli: true }).target).toBe('personal');
    expect(cliPolicyPath({ VOUCH_DIR: home })).toBe(path.join(home, 'policy.json'));
  });

  it('says which line of the file is not JSON or YAML', () => {
    const at = (name: string, text: string) => {
      try {
        loadPolicy(write(name, text), { env: {} });
      } catch (error) {
        return /not valid (\w+ \(near line \d+\))$/.exec((error as Error).message)?.[1];
      }
      return 'loaded';
    };
    expect(at('a.json', '{\n  "version": 1,\n  "target" "a"\n}')).toBe('JSON (near line 3)');
    expect(at('b.json', '{\n  "version": 1\n')).toBe('JSON (near line 3)');
    expect(at('c.yaml', 'version: 1\ntarget: [a\nrules: }\n')).toMatch(/^YAML \(near line [23]\)$/);
  });

  it('a Guard finds the policy file by itself', () => {
    process.chdir(dir);
    vi.stubEnv('VOUCH_POLICY', '');
    expect(() => new Guard()).toThrow(/no policy file.*pip install vouch-protocol, then vouch policy init --root/);
    write('vouch-policy.json', JSON.stringify(base()));
    expect(new Guard().policy.target).toBe('t');
    expect(new Guard(path.join(dir, 'vouch-policy.json')).policy.target).toBe('t');
    expect(new Guard(base()).policy.target).toBe('t');
    for (const wrong of [null, 5, true]) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      expect(() => new Guard(wrong as any)).toThrow(PolicyError);
    }
    const rules = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];
    const noTarget = new Guard({ version: 1, trust: { roots: ['did:web:a.example'] }, rules });
    expect(() => requireGuard(noTarget, () => 1)).toThrow(/\(the name of your service\) to it$/);
    vi.unstubAllEnvs();
  });

  it('resolves a Policy, a path or a document', () => {
    const p = policyFromObject(base(), { env: {} });
    expect(resolvePolicy(p)).toBe(p);
    expect(resolvePolicy(base(), { env: {} }).target).toBe('t');
    expect(resolvePolicy(write('p.json', JSON.stringify(base())), { env: {} }).target).toBe('t');
  });
});

describe('reading the file', () => {
  it('refuses a file over 1 MiB', () => {
    const file = write('big.json', `{"version": 1, "description": "${'x'.repeat(1024 * 1024)}"}`);
    expect(() => loadPolicy(file, { env: {} })).toThrow(/larger than 1 MiB/);
  });

  it.skipIf(process.platform === 'win32')('refuses a file other users can change', () => {
    const file = write('p.json', JSON.stringify(base()), 0o666);
    expect(() => loadPolicy(file, { env: {} })).toThrow(`can be changed by other users (to fix it, run: chmod go-w ${file})`);
    const odd = write("my server's policy.json", JSON.stringify(base()));
    fs.chmodSync(odd, 0o606);
    expect(() => loadPolicy(odd, { env: {} })).toThrow(`chmod go-w '${odd.replace("'", `'"'"'`)}'`);
  });

  it('refuses a directory', () => {
    expect(() => loadPolicy(dir, { env: {} })).toThrow(/cannot read the policy file/);
  });

  it.each([
    [Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"version": 1}')]), /not valid JSON/],
    [Buffer.from('{"version": 1,}'), /not valid JSON/],
    [Buffer.from([0xff, 0xfe]), /not valid JSON/],
    [Buffer.from('{"version": 1, "description": "\\ud800"}'), /not valid JSON/],
    [Buffer.from('['.repeat(65) + ']'.repeat(65)), /nested more than 64 levels/],
    [Buffer.from(`{"version": 1, "credential": {"maxBytes": ${'9'.repeat(4301)}}}`), /not valid JSON/],
    [Buffer.from('{"version": NaN}'), /not valid JSON/],
  ])('refuses text that is not strict JSON (%#)', (body, message) => {
    expect(() => loadPolicy(write('p.json', body), { env: {} })).toThrow(message);
  });

  it('names duplicate keys and infinite numbers by pointer', () => {
    const body = '{"version": 1, "trust": {"issuers": [], "issuers": []}, "heartbeat": {"vitalsService": {"initialTrust": 1e999}}}';
    try {
      loadPolicy(write('p.json', body), { env: {} });
      throw new Error('expected a PolicyError');
    } catch (error) {
      const text = (error as Error).message;
      expect(text).toContain(': /trust: duplicate key "issuers"');
      expect(text).toContain(': /heartbeat/vitalsService/initialTrust: NaN and Infinity are not allowed');
    }
  });

  it('reports parse problems with the schema errors, together', () => {
    const { problems } = parsePolicyText(Buffer.from('{"a": {"b": 1, "b": 2}}'), 'x');
    expect(problems).toEqual([['/a', 'duplicate key "b"']]);
  });
});

describe('the document', () => {
  it('collects every error, each naming source and pointer', () => {
    let lines: string[] = [];
    try {
      policyFromObject(
        {
          version: 2,
          resourse: 1,
          trust: { issuers: ['bogus'] },
          credential: { maxLifetime: 3600 },
          rules: [{ did: 'x', allow: [{ action: 'a', resourse: '**' }] }],
        },
        { source: 'vouch-policy.json', env: {} },
      );
    } catch (error) {
      lines = (error as Error).message.split('\n');
    }
    expect(lines).toContain('vouch-policy.json: /version: unsupported version 2; this loader reads version 1');
    expect(lines).toContain('vouch-policy.json: unknown key "resourse"');
    expect(lines).toContain('vouch-policy.json: /trust/issuers/0: is not a DID');
    expect(lines).toContain('vouch-policy.json: /rules/0/did: must be a DID or "*"');
    expect(lines).toContain('vouch-policy.json: /rules/0/allow/0: unknown key "resourse"');
    expect(lines).toContain('vouch-policy.json: /rules/0/allow/0/resource: must be a non-empty string');
  });

  it.each([
    [{ trust: { allowAnyIssuer: 'yes' } }, '/trust/allowAnyIssuer: must be a boolean'],
    [{ credential: { maxLifetime: '13h' } }, '/credential/maxLifetime: must be between 1s and 12h'],
    [{ credential: { maxLifetime: '05s' } }, '/credential/maxLifetime: must be a duration'],
    [{ credential: { maxBytes: 100 } }, '/credential/maxBytes: must be between 1024 and 4194304'],
    [{ checks: { chain: 'always' } }, '/checks/chain: must be "auto", "required" or "optional"'],
    [{ network: { fetchHosts: ['https://a.example'] } }, '/network/fetchHosts/0: is not a host name'],
    [{ network: { allowedOrigins: ['app.example.com'] } }, '/network/allowedOrigins/0: is not an origin'],
    [{ freshness: { tiers: { routine: { trustThreshold: 1.5 } } } }, '/freshness/tiers/routine/trustThreshold: must be between 0 and 1'],
    [{ heartbeat: { vitalsService: { decayLambda: 0 } } }, '/heartbeat/vitalsService/decayLambda: must be between more than 0 and 10'],
    [{ heartbeat: { client: { vitals: 'ftp://v' } } }, '/heartbeat/client/vitals: must be an http:// or https:// URL'],
    [{ signing: { consent: 'sometimes' } }, '/signing/consent: must be "never", "first-use" or "always"'],
    [{ signing: { maxValidity: '13h' } }, '/signing/maxValidity: must be between 1s and 12h'],
    [{ trust: { issuers: [AGENT, AGENT] } }, `/trust/issuers/1: "${AGENT}" is listed twice`],
    [{ checks: { chain: 'required' } }, '/checks/chain: a chain is required but trust.roots is empty'],
    [{ trust: { issuers: [AGENT], acceptDelegates: true } }, '/trust/acceptDelegates: accepting delegates needs trust.roots'],
    [{ heartbeat: { quorum: 2 } }, '/heartbeat/quorum: quorum is larger than the number of trusted vitals services'],
    [{ heartbeat: { vitalsService: { interval: '60s', livePassValidity: '30s' } } }, '/heartbeat/vitalsService/livePassValidity: a live pass must last at least one interval'],
    [{ heartbeat: { vitalsService: { quorumMembers: ['did:web:v.example'] } } }, '/heartbeat/vitalsService/quorumMembers: must name no vitals services, or 2 to 16'],
    [{ signing: { defaultValidity: '2h', maxValidity: '1h' } }, '/signing/defaultValidity: default validity is longer than the maximum'],
    [{ rules: [{ did: '*', allow: [{ action: 'a', resource: 'a/../b' }] }] }, '/rules/0/allow/0/resource: pattern is not a valid resource pattern, because it has a "." or ".." part'],
    [{ rules: [{ did: '*', allow: [{ action: 'a', resource: 'https://h:x/**' }] }] }, '/rules/0/allow/0/resource: pattern is not a valid resource pattern, because a web address is written scheme://host/path or METHOD scheme://host/path, but its port is not a number'],
    [{ rules: [{ did: '*', allow: [{ action: 'a', resource: Array(65).fill('x').join('/') }] }] }, '/rules/0/allow/0/resource: pattern has more than 64 segments'],
    [{ trust: { keys: { [AGENT]: '{"kty": "OKP"}' } } }, `/trust/keys/${AGENT}: is not an Ed25519 Multikey`],
  ])('enforces each rule (%#)', (sections, expected) => {
    const lines = errorsOf(base(sections as Record<string, unknown>));
    expect(lines.some((line) => line.startsWith(`<memory>: ${expected}`))).toBe(true);
  });

  // A policy built in code can hold numbers a file cannot. Each is refused
  // where a number goes, as in Python and Go.
  it.each([
    [{ freshness: { tiers: { sensitive: { trustThreshold: NaN } } } }, '/freshness/tiers/sensitive/trustThreshold: must be a number'],
    [{ freshness: { tiers: { sensitive: { trustThreshold: Infinity } } } }, '/freshness/tiers/sensitive/trustThreshold: must be between'],
    [{ heartbeat: { vitalsService: { initialTrust: NaN } } }, '/heartbeat/vitalsService/initialTrust: must be a number'],
    [{ heartbeat: { vitalsService: { decayLambda: NaN } } }, '/heartbeat/vitalsService/decayLambda: must be a number'],
    [{ heartbeat: { vitalsService: { maxMissed: NaN } } }, '/heartbeat/vitalsService/maxMissed: must be an integer'],
    [{ credential: { maxBytes: Infinity } }, '/credential/maxBytes: must be an integer'],
  ])('refuses a number a file cannot hold in a policy built in code (%#)', (sections, expected) => {
    const lines = errorsOf(base(sections as Record<string, unknown>));
    expect(lines.some((line) => line.startsWith(`<memory>: ${expected}`))).toBe(true);
  });

  it('needs a top-level target for a rule without one', () => {
    const doc = base({ rules: [{ did: '*', allow: [{ action: 'a', resource: '**' }] }] });
    delete doc.target;
    expect(errorsOf(doc)).toEqual(['<memory>: /rules/0/allow/0: has no target and the policy has no top-level target']);
  });

  it('agrees with the Python loader on the effective defaults', () => {
    const p = policyFromObject(base({ heartbeat: { vitalsService: {} } }), { env: {} });
    expect(p.heartbeat.vitalsService).toMatchObject({ interval: 60, livePassValidity: 120, maxMissed: 2, requireAudience: true, scope: ['agent_actions'] });
    expect(p.freshness.tiers.get('sensitive')?.intentSealMaxAge).toBeUndefined();
  });
});

describe('the environment', () => {
  it('lets VOUCH_REPLAY_STORE override the store, never echoed', () => {
    const p = policyFromObject(base(), { env: { VOUCH_REPLAY_STORE: 'rediss://:hunter2@cache:6380/0' } });
    expect(p.network.replayStore.startsWith('rediss://')).toBe(true);
    try {
      policyFromObject(base(), { env: { VOUCH_REPLAY_STORE: 'http://:hunter2@x' } });
      throw new Error('expected a PolicyError');
    } catch (error) {
      expect((error as Error).message).not.toContain('hunter2');
      expect((error as Error).message).toContain('/network/replayStore: must be');
    }
  });

  it.each(['VOUCH_TRUSTED_ISSUERS', 'VOUCH_TRUSTED_ROOTS', 'VOUCH_RULES', 'VOUCH_TARGET', 'VOUCH_MAX_CREDENTIAL_SECONDS'])(
    'ignores %s',
    (name) => {
      const file = write('p.json', JSON.stringify(base()));
      const plain = loadPolicy(file, { env: {} });
      const other = loadPolicy(file, { env: { [name]: 'did:web:evil.example' } });
      expect(other.trust).toEqual(plain.trust);
      expect(other.target).toBe(plain.target);
    },
  );
});

describe('component checks', () => {
  it('needs rules for the signer DID or allowAnyAction', () => {
    expect(() => checkSigner(policyFromObject({ version: 1 }, { env: {} }), 'did:web:s.example')).toThrow(
      /the signer has no rules for its own DID did:web:s.example/,
    );
    checkSigner(policyFromObject({ version: 1, signing: { allowAnyAction: true } }, { env: {} }), 'did:web:s.example');
  });

  it('does not count a "*" rule for a signer that "trust" does not accept as a caller', () => {
    const policy = policyFromObject(base(), { env: {} });
    expect(() => checkSigner(policy, 'did:web:anyone.example')).toThrow(
      /the signer has no rules for its own DID did:web:anyone\.example \(a "\*" rule is for the callers in "trust".*"did": "did:web:anyone\.example"/,
    );
    const trusted = base({ trust: { issuers: ['did:web:anyone.example'] } });
    checkSigner(policyFromObject(trusted, { env: {} }), 'did:web:anyone.example');
  });
});

describe('the shared error vectors (Python and Go read the same file)', () => {
  const vectors = JSON.parse(fs.readFileSync(path.join(REPO, 'tests', 'policy_files', 'error_vectors.json'), 'utf8')) as {
    cases: { name: string; document?: unknown; text?: string; errors: string[] }[];
  };
  it('has enough cases', () => expect(vectors.cases.length).toBeGreaterThanOrEqual(50));
  it.each(vectors.cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    let got: string[] = [];
    try {
      if (c.text !== undefined) {
        // The file text itself, for what a parsed document cannot carry.
        const { document, problems } = parsePolicyText(new TextEncoder().encode(c.text), 'vouch-policy.json');
        policyFromObject(document, { source: 'vouch-policy.json', env: {}, problems });
      } else {
        policyFromObject(c.document, { source: 'vouch-policy.json', env: {} });
      }
    } catch (error) {
      got = (error as Error).message.split('\n');
    }
    expect([...got].sort()).toEqual([...c.errors].sort());
  });
});

describe('null, YAML tags and inherited keys read the way Python reads them', () => {
  const yamlPolicy = (text: string) => {
    const { document, problems } = parsePolicyText(new TextEncoder().encode(text), 'p.yaml', { yaml: true });
    return policyFromObject(document, { source: 'p.yaml', env: {}, problems });
  };

  it.each([
    ['chain', { checks: { chain: null } }, '/checks/chain'],
    ['consent', { signing: { consent: null } }, '/signing/consent'],
    ['defaultTier', { freshness: { defaultTier: null } }, '/freshness/defaultTier'],
    ['replayStore', { network: { replayStore: null } }, '/network/replayStore'],
  ])('null %s is reported, never read as "not set"', (_name, part, pointer) => {
    expect(() => policyFromObject({ version: 1, ...part }, { source: 'p', env: {} })).toThrow(`p: ${pointer}: must be`);
  });

  it('empty YAML values are null, and null is refused', () => {
    let message = '';
    try {
      yamlPolicy('version: 1\ntarget: t\nchecks:\n  chain:\nsigning:\n  consent:\nnetwork:\n  replayStore:\n');
    } catch (error) {
      message = (error as Error).message;
    }
    for (const pointer of ['/checks/chain', '/signing/consent', '/network/replayStore']) {
      expect(message).toContain(`p.yaml: ${pointer}: must be`);
    }
  });

  it.each(['version: 1\ntarget: !foo t\n', 'version: 1\ntarget: !!binary dA==\n', 'version: 1\n1: x\n'])(
    'an unknown tag or a key that is not a string is not valid YAML: %j',
    (text) => {
      expect(() => yamlPolicy(text)).toThrow('p.yaml: not valid YAML');
    },
  );

  it('a YAML float is not an integer', () => {
    // The yaml package cannot resolve "!!float 8" and warns, and a warning is an error.
    expect(() => yamlPolicy('version: 1\ntarget: t\nnetwork:\n  workers: !!float 8\n')).toThrow();
    expect(() => yamlPolicy('version: 1\ntarget: t\nnetwork:\n  workers: 8.0\n')).toThrow('/network/workers: must be an integer');
    expect(yamlPolicy('version: 1\ntarget: t\nnetwork:\n  workers: 8\n').network.workers).toBe(8);
  });

  it('"__proto__" is an ordinary key, never a prototype', () => {
    expect(() => yamlPolicy('version: 1\ntarget: t\nchecks:\n  __proto__:\n    revocation: false\n')).toThrow('unknown key "__proto__"');
    const { document, problems } = parsePolicyText(new TextEncoder().encode('{"version":1,"target":"t","checks":{"__proto__":{"revocation":false}}}'), 'p');
    expect(() => policyFromObject(document, { source: 'p', env: {}, problems })).toThrow('unknown key "__proto__"');
    expect(() => yamlPolicy('version: 1\ntarget: t\nchecks:\n  constructor: 1\n')).toThrow('unknown key "constructor"');
    expect(yamlPolicy('version: 1\ntarget: t\n').checks.revocation).toBe(true);
  });

  it('the depth limit counts containers only', () => {
    const nest = (n: number) => '['.repeat(n) + '0' + ']'.repeat(n);
    const yamlNest = (n: number) => 'version: 1\nx: ' + nest(n) + '\n';
    expect(() => yamlPolicy(yamlNest(63))).toThrow('unknown key "x"');
    expect(() => yamlPolicy(yamlNest(64))).toThrow('nested more than 64 levels');
  });
});
