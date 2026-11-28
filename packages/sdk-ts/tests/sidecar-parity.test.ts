/**
 * The TypeScript sidecar answers every request as the Python sidecar does.
 *
 * tests/fixtures/sidecar/python-responses.json was recorded by running the
 * Python Sidecar (vouch/sidecar.py) with fixed keys, a fixed clock and a fixed
 * credential id (make_python_responses.py). Each case is replayed here
 * against a TypeScript Sidecar set up the same way. Status, content type,
 * challenge header, body bytes and log lines must all match. The one part
 * that cannot match byte for byte is an ML-DSA-44 signature, because signing
 * it is randomized; those are checked by verifying them instead.
 *
 * A few answers differ on purpose; they are listed in DIFFERENCES with the
 * reason.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { verifyDualProof } from '../src/data-integrity-hybrid';
import { decode as decodeMultikey } from '../src/multikey';
import { Sidecar } from '../src/sidecar/server';

interface RequestSpec {
  method: string;
  target: string;
  headers: Record<string, string>;
  body: null | { text: string } | { b64: string } | { big: number } | { long_list: number };
}

interface ResponseRecord {
  status: number;
  contentType: string;
  wwwAuthenticate: boolean;
  body: string;
}

interface Case {
  name: string;
  config: string;
  requests: RequestSpec[];
  responses: ResponseRecord[];
  log: string[];
}

interface ConfigSpec {
  post_quantum: 'saved' | 'none';
  token?: string;
  allowed_actions?: string[];
  default_valid_seconds?: number;
  max_valid_seconds?: number;
  hybrid?: boolean;
  loopback_only?: boolean;
}

interface Recording {
  seedHex: string;
  did: string;
  now: string;
  credentialId: string;
  configs: Record<string, ConfigSpec>;
  cases: Case[];
}

const FIXTURES = path.join(__dirname, 'fixtures');
const recording = JSON.parse(
  fs.readFileSync(path.join(FIXTURES, 'sidecar', 'python-responses.json'), 'utf8')
) as Recording;
const row = JSON.parse(
  fs.readFileSync(path.join(FIXTURES, 'keystore', 'python-unlocked.json'), 'utf8')
).keys[0] as { public_key: string; private_key: string };
const mldsa44 = {
  publicKey: decodeMultikey(row.public_key).rawKey,
  secretKey: new Uint8Array(Buffer.from(row.private_key, 'base64')),
};
const seed = new Uint8Array(Buffer.from(recording.seedHex, 'hex'));

function makeSidecar(name: string, log: string[]): Sidecar {
  const c = recording.configs[name];
  return new Sidecar({
    did: recording.did,
    seed,
    keySource: 'keystore',
    token: c.token,
    allowedActions: c.allowed_actions ? new Set(c.allowed_actions) : null,
    defaultValidSeconds: c.default_valid_seconds ?? 300,
    maxValidSeconds: c.max_valid_seconds ?? 3600,
    hybrid: c.hybrid ?? false,
    mldsa44: c.post_quantum === 'saved' ? mldsa44 : null,
    postQuantum: c.post_quantum,
    loopbackOnly: c.loopback_only ?? true,
    verbose: true,
    log: (line) => log.push(line),
    now: () => new Date(recording.now),
    newCredentialId: () => recording.credentialId,
  });
}

function requestBody(spec: RequestSpec['body']): Buffer {
  if (spec === null) return Buffer.alloc(0);
  if ('text' in spec) return Buffer.from(spec.text, 'utf8');
  if ('b64' in spec) return Buffer.from(spec.b64, 'base64');
  if ('long_list' in spec) {
    return Buffer.from('{"note": "\\udfff", "x": [' + new Array(spec.long_list).fill('1').join(',') + ']}');
  }
  return Buffer.concat([Buffer.from('{"intent": "'), Buffer.alloc(spec.big, 'x'), Buffer.from('"}')]);
}

/** Replace each ML-DSA-44 proofValue, the only randomized part of a response. */
function maskPostQuantum(body: string): { masked: string; hadProofSet: boolean } {
  let hadProofSet = false;
  const masked = body.replace(
    /("cryptosuite": "mldsa44-jcs-2024", [^}]*"proofValue": ")u[A-Za-z0-9_-]+"/g,
    (_m, head: string) => {
      hadProofSet = true;
      return `${head}<ml-dsa-44 signature>"`;
    }
  );
  return { masked, hadProofSet };
}

function edPublicKey(): crypto.KeyObject {
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  return crypto.createPublicKey(priv);
}

/**
 * Answers that differ from the Python sidecar on purpose. Each gives what the
 * TypeScript sidecar answers instead, and why.
 */
// The Go sidecar's advice, word for word (go-sidecar/cmd/vouch-sidecar/server.go).
const GO_ADVICE =
  'this identity has no saved post-quantum key. Upgrade the Python package ' +
  '(pip install -U vouch-protocol), then run `vouch init --did did:web:sidecar.example ' +
  '--add-post-quantum-key`: it keeps your key and adds the post-quantum one\n';

const DIFFERENCES: Record<string, { why: string; status: number; body: string | RegExp }> = {
  'sign/hybrid without a saved key': {
    why:
      'The advice is the Go sidecar\'s: run `vouch init --did <DID> --add-post-quantum-key`. ' +
      'The Python sidecar can add the key itself; this one never changes a saved identity.',
    status: 409,
    body: GO_ADVICE,
  },
  'sign/hybrid without a saved key, bad intent': {
    why:
      'The same status at the same point as the Python sidecar (the key is checked before the ' +
      'intent fields); the advice is the Go sidecar\'s, as above.',
    status: 409,
    body: GO_ADVICE,
  },
  'sign/hybrid without a saved key, no intent': {
    why:
      'As in the Go sidecar, a request with no intent object is refused for that before the ' +
      'post-quantum key is looked at. The Python sidecar checks the key first.',
    status: 400,
    body: 'the request needs an intent with action, target and resource\n',
  },
  'sign/hybrid with credential status': {
    why:
      'As in the Go sidecar, the status entry goes into the credential under the proof set. ' +
      'The Python signer has no status entry for that form.',
    status: 200,
    body: /"credentialStatus": \{"id": "https:\/\/status\.example\/1#5"\}/,
  },
};

describe('the TypeScript sidecar answers as the Python sidecar does', () => {
  it('replays every recorded case', () => {
    expect(recording.cases.length).toBeGreaterThan(100);
  });

  for (const c of recording.cases) {
    it(c.name, () => {
      const log: string[] = [];
      const sidecar = makeSidecar(c.config, log);
      const responses = c.requests.map((r) =>
        sidecar.handle(r.method, r.target, r.headers, requestBody(r.body))
      );

      const difference = DIFFERENCES[c.name];
      if (difference) {
        const last = responses[responses.length - 1];
        expect(last.status).toBe(difference.status);
        const text = last.body.toString('utf8');
        if (typeof difference.body === 'string') expect(text).toBe(difference.body);
        else expect(text).toMatch(difference.body);
        return;
      }

      responses.forEach((got, i) => {
        const want = c.responses[i];
        expect({
          status: got.status,
          contentType: got.contentType,
          wwwAuthenticate: got.wwwAuthenticate,
        }).toEqual({
          status: want.status,
          contentType: want.contentType,
          wwwAuthenticate: want.wwwAuthenticate,
        });
        const gotBody = got.body.toString('utf8');
        const ours = maskPostQuantum(gotBody);
        const theirs = maskPostQuantum(want.body);
        // Byte for byte, apart from the ML-DSA-44 signature.
        expect(ours.masked).toBe(theirs.masked);
        if (ours.hadProofSet) {
          const credential = JSON.parse(gotBody) as Record<string, unknown>;
          expect(verifyDualProof(credential, edPublicKey(), mldsa44.publicKey)).toBe(true);
          // And the Python credential verifies here too.
          expect(
            verifyDualProof(JSON.parse(want.body), edPublicKey(), mldsa44.publicKey)
          ).toBe(true);
        }
      });
      expect(log).toEqual(c.log);
    });
  }
});

describe('the answers that differ on purpose still hold their guards', () => {
  it('lists a reason for each', () => {
    for (const [name, d] of Object.entries(DIFFERENCES)) {
      expect(recording.cases.some((c) => c.name === name), name).toBe(true);
      expect(d.why.length).toBeGreaterThan(20);
    }
  });

  it('signs a proof set with a status entry that both proofs cover', () => {
    const sidecar = makeSidecar('default', []);
    const response = sidecar.handle(
      'POST',
      '/sign/hybrid',
      { host: '127.0.0.1', 'content-type': 'application/json' },
      Buffer.from(
        JSON.stringify({
          intent: { action: 'a', target: 't', resource: 'r' },
          credentialStatus: { id: 'https://status.example/1#5' },
        })
      )
    );
    const credential = JSON.parse(response.body.toString('utf8'));
    expect(verifyDualProof(credential, edPublicKey(), mldsa44.publicKey)).toBe(true);
    credential.credentialStatus.id = 'https://status.example/1#6';
    expect(verifyDualProof(credential, edPublicKey(), mldsa44.publicKey)).toBe(false);
  });
});
