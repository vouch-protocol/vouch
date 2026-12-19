/**
 * What @vouch-protocol-official/sdk 5.3.0 (released with 4.3.0) makes:
 * credentials, grants, sub-grants and status lists, with one proof and with both.
 *
 *   npm install @vouch-protocol-official/sdk@5.3.0
 *   node typescript_artifacts.mjs > typescript.artifacts.json
 */

import { readFileSync } from 'node:fs';

import {
  Signer,
  StatusList,
  buildStatusListCredential,
  buildStatusListEntry,
  generateIdentity,
} from '@vouch-protocol-official/sdk';

const URL_ = 'https://company.example/status/agents';
const CALL = { action: 'read', target: 'files', resource: 'reports/q3' };
const DAY = 86400;

const version = JSON.parse(readFileSync('node_modules/@vouch-protocol-official/sdk/package.json', 'utf8')).version;

async function party(did) {
  const kp = await generateIdentity();
  const bare = new Signer({ privateKey: kp.privateKeyJwk, did: 'did:web:x.example' });
  return new Signer({ privateKey: kp.privateKeyJwk, did: did ?? `did:key:${await bare.getPublicKeyMultikey()}` });
}

const keys = async (s) => ({
  did: s.getDid(),
  ed25519: await s.getPublicKeyMultikey(),
  mldsa44: s.publicKeyMLDSA44Multikey(),
});

async function grant(issuer, to, { both = false, slot, parent, resource = 'reports' } = {}) {
  const opts = {
    intent: { action: 'read', target: 'files', resource, delegatee: to.getDid() },
    validSeconds: DAY,
    ...(parent ? { parentCredential: parent } : {}),
  };
  const signed = both ? await issuer.signHybrid(opts) : await issuer.sign(opts);
  if (slot === undefined) return signed;
  // 5.3.0 has no status option: the entry goes in before the proof is made.
  const { proof: _proof, ...body } = signed;
  body.credentialStatus = buildStatusListEntry({ statusListCredential: URL_, statusListIndex: slot });
  return both ? issuer.attachProofHybrid(body) : issuer.attachProof(body);
}

const call = (agent, parent) => agent.sign({ intent: { ...CALL }, ...(parent ? { parentCredential: parent } : {}) });

async function signedList(issuer, both, cancelled = []) {
  const held = new StatusList({ statusListId: URL_ });
  for (const index of cancelled) held.revoke(index);
  const body = buildStatusListCredential({ issuerDid: issuer.getDid(), statusList: held });
  return both ? issuer.attachProofHybrid(body) : issuer.attachProof(body);
}

const company = await party();
const web = await party('did:web:company.example');
const agent = await party();
const helper = await party();
const made = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
const first = await grant(company, agent);

const out = {
  producer: `@vouch-protocol-official/sdk ${version} (npm)`,
  made,
  company: await keys(company),
  web: await keys(web),
  agent: await keys(agent),
  credentials: {
    call: await call(agent),
    callBoth: await agent.signHybrid({ intent: { ...CALL } }),
    keyGrant: await call(agent, first),
    keySubGrant: await call(helper, [first, await grant(agent, helper, { parent: first, resource: 'reports/q3' })]),
    keyGrantBoth: await call(agent, await grant(company, agent, { both: true })),
    keyStatus: await call(agent, await grant(company, agent, { slot: 0 })),
    keyStatusBoth: await call(agent, await grant(company, agent, { both: true, slot: 0 })),
    webGrant: await call(agent, await grant(web, agent)),
    webGrantBoth: await call(agent, await grant(web, agent, { both: true })),
    webStatusBoth: await call(agent, await grant(web, agent, { both: true, slot: 0 })),
  },
  lists: {
    key: await signedList(company, false),
    keyCancelled: await signedList(company, false, [0]),
    keyBoth: await signedList(company, true),
    web: await signedList(web, false),
    webBoth: await signedList(web, true),
  },
};
console.log(JSON.stringify(out, null, 2));
