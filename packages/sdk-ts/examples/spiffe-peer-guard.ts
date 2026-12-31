/**
 * A guard that takes the caller's SPIFFE ID from its mutual TLS certificate
 * (TypeScript, Node.js).
 *
 * An agent signs a binding that says "I am this DID, and I run as this SPIFFE
 * ID". The server gives its guard the bindings it accepts and turns on
 * `peerCertificate`. For each request, the guard then reads the SPIFFE ID from
 * the client certificate Node.js verified and checks that it chains to its own
 * trust domain's CA (and nothing else is read, so a forwarded header is ignored), and allows the call only when that workload is
 * the one the verified issuer is bound to.
 *
 * It needs the `openssl` command line tool, to make a throwaway trust domain
 * with two workloads. In real use SPIRE or your mesh gives each workload its
 * certificate, and you pass its trust bundle as `ca`.
 *
 * Run it:  npx tsx examples/spiffe-peer-guard.ts   (from packages/sdk-ts)
 */

import { execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as https from 'https';
import * as os from 'os';
import * as path from 'path';

import {
  Guard,
  MemoryReplayStore,
  PeerSpiffe,
  Signer,
  SpiffeBindings,
  checkRequest,
  generateDidKeyIdentity,
  issueBinding,
  policyFromObject,
  signerVerificationMethod,
} from '../src';

const DOMAIN = 'example.org';
const AGENT_WORKLOAD = `spiffe://${DOMAIN}/ns/prod/sa/agent`;
const OTHER_WORKLOAD = `spiffe://${DOMAIN}/ns/prod/sa/intruder`;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spiffe-example-'));
const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
const read = (name: string) => fs.readFileSync(path.join(dir, name));

function makeCa(): Buffer {
  openssl(
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', 'ca.key', '-out', 'ca.pem', '-subj', `/O=${DOMAIN}`, '-days', '2',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
  );
  return read('ca.pem');
}

/** A workload certificate (an X.509-SVID) signed by the CA. */
function makeSvid(name: string, san: string): { cert: Buffer; key: Buffer } {
  openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', '/O=SPIRE');
  fs.writeFileSync(
    path.join(dir, `${name}.ext`),
    `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=${san}\n`,
  );
  openssl('x509', '-req', '-in', `${name}.csr`, '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', `${name}.pem`, '-days', '2', '-extfile', `${name}.ext`);
  return { cert: read(`${name}.pem`), key: read(`${name}.key`) };
}

async function main(): Promise<void> {
  const ca = makeCa();
  const server = makeSvid('server', `URI:spiffe://${DOMAIN}/ns/prod/sa/server,IP:127.0.0.1`);
  const agentWorkload = makeSvid('agent', `URI:${AGENT_WORKLOAD}`);
  const otherWorkload = makeSvid('other', `URI:${OTHER_WORKLOAD}`);

  // The agent, and the binding that ties it to its workload.
  // The binding and each call carry two proofs: Ed25519 and ML-DSA.
  const agent = await generateDidKeyIdentity();
  const signer = Signer.fromKeypair(agent);
  const privateKey = crypto.createPrivateKey({ key: JSON.parse(agent.privateKeyJwk), format: 'jwk' });
  const [mldsa] = agent.additionalKeys;
  const binding = issueBinding(
    { did: agent.did, verificationMethod: signerVerificationMethod(agent.did), privateKey, mldsaSecretKey: mldsa.privateKey },
    AGENT_WORKLOAD,
  );

  // The server's guard: only this agent, and only from its bound workload.
  const policy = policyFromObject(
    {
      version: 1,
      target: 'files',
      // A did:key holds its Ed25519 key alone, so its ML-DSA key is pinned here.
      trust: { issuers: [agent.did], keys: { [agent.did]: { ed25519: agent.publicKeyMultikey, mldsa: mldsa.publicKey } } },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
    },
    { env: {} },
  );
  const bindings = new SpiffeBindings([binding], { trustDomains: [DOMAIN] });
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), spiffe: bindings, log: false });

  // The trust bundle of each trust domain you accept: a leaf must chain to its own domain's CA.
  const peer = new PeerSpiffe({ bundles: { [DOMAIN]: [ca] } });
  const resource = 'GET https://127.0.0.1/reports';
  const server$ = https.createServer(
    { key: server.key, cert: server.cert, ca: [ca], requestCert: true, rejectUnauthorized: false },
    (req, res) => {
      const request = new Request('https://127.0.0.1/reports', {
        headers: { 'Vouch-Credential': String(req.headers['vouch-credential']) },
      });
      checkRequest(guard, request, {
        action: 'read',
        resource,
        // The opt-in: read the peer from this connection's verified certificate.
        peerCertificate: { socket: req.socket, peer },
      }).then(
        (decision) => {
          res.statusCode = decision.allowed ? 200 : 401;
          res.end(decision.allowed ? 'allowed' : `refused: ${decision.reason} (${decision.detail})`);
        },
        (error: unknown) => {
          res.statusCode = 500;
          res.end(`error: ${String(error)}`);
        },
      );
    },
  );
  await new Promise<void>((resolve) => server$.listen(0, '127.0.0.1', resolve));
  const port = (server$.address() as { port: number }).port;

  const call = async (client?: { cert: Buffer; key: Buffer }, extra: Record<string, string> = {}) => {
    const credential = await signer.sign({ action: 'read', target: 'files', resource });
    return new Promise<string>((resolve, reject) => {
      const req = https.request(
        {
          host: '127.0.0.1', port, path: '/reports', ca, checkServerIdentity: () => undefined,
          headers: { 'Vouch-Credential': JSON.stringify(credential), ...extra },
          ...(client ? { cert: client.cert, key: client.key } : {}),
        },
        (res) => {
          let body = '';
          res.on('data', (chunk) => (body += chunk));
          res.on('end', () => resolve(`${res.statusCode} ${body}`));
        },
      );
      req.on('error', reject);
      req.end();
    });
  };

  console.log('from the bound workload:    ', await call(agentWorkload));
  console.log('from another workload:      ', await call(otherWorkload));
  console.log('no client certificate:      ', await call(undefined));
  console.log('a header naming the right one:', await call(undefined, { 'X-Forwarded-Client-Cert': `URI=${AGENT_WORKLOAD}` }));

  server$.close();
  fs.rmSync(dir, { recursive: true, force: true });
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
