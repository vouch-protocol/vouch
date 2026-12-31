// Fresh-install journey, TypeScript SDK: identity, delegation and attenuation
// against the installed @vouch-protocol-official/sdk, the way a new user runs it.
//
//   npm i @vouch-protocol-official/sdk && node sdk_journey.mjs
//
// Exits 1 when any step does not give the answer a user expects. Taken from
// the demo guide's payments service (no agent framework, no model).
import {
  AgentIdentity, Guard, Rules, chainLinks, requireGuard,
} from '@vouch-protocol-official/sdk';

const failures = [];

async function expect(label, allowed, run) {
  let got;
  try {
    const result = await run();
    got = true;
    console.log(`  ALLOW    ${label}: ${typeof result === 'string' ? result : 'signed'}`);
  } catch (error) {
    got = false;
    console.log(`  REFUSED  ${label}: ${error.message}`);
  }
  if (got !== allowed) {
    failures.push(label);
    console.log(`  !! expected ${allowed ? 'ALLOW' : 'REFUSED'}`);
  }
}

const newAgent = () => AgentIdentity.create(undefined, { persist: false });

const lead = await newAgent();
const helper = await newAgent();
// A did:key names only its Ed25519 key, so the service pins each ML-DSA key too.
let rules = new Rules({ target: 'payments', trustedRoot: lead.did })
  .allow('*', { resource: 'vendors/**' });
for (const agent of [lead, helper]) {
  rules = rules.trustKey(
    agent.did, await agent.signer.getPublicKeyMultikey(), agent.signer.publicKeyMLDSAMultikey(),
  );
}
const guard = new Guard(rules);
const byVendor = { resource: (a) => `vendors/${a.vendor}` };
const servicePay = requireGuard(guard, async function pay_invoice(a) {
  return `paid ${a.amount} to ${a.vendor}`;
}, byVendor);
const serviceClose = requireGuard(guard, async function close_account(a) {
  return `closed the ${a.vendor} account`;
}, byVendor);
const sign = (agent, action, vendor, grant) => agent.sign({
  intent: { action, target: 'payments', resource: `vendors/${vendor}` },
  parentCredential: grant, validSeconds: 60,
});

console.log('1. Identity');
const cred = await sign(lead, 'pay_invoice', 'acme');
await expect('lead pays acme', true, () => servicePay({ vendor: 'acme', amount: 250, credential: cred }));
const forged = structuredClone(await sign(lead, 'pay_invoice', 'acme'));
forged.credentialSubject.intent.resource = 'vendors/evil-corp';
await expect('tampered call refused', false, () => servicePay({ vendor: 'evil-corp', amount: 250, credential: forged }));
await expect('replayed call refused', false, () => servicePay({ vendor: 'acme', amount: 250, credential: cred }));

console.log('2. Delegation');
const grant = await lead.delegate({
  action: 'pay_invoice', target: 'payments', resource: 'vendors/acme', to: helper.did, validSeconds: 3,
});
await expect('helper pays acme under the grant', true,
  async () => servicePay({ vendor: 'acme', amount: 90, credential: await sign(helper, 'pay_invoice', 'acme', grant) }));

console.log('3. Attenuation');
await expect('helper signs close_account outside the grant', false, () => sign(helper, 'close_account', 'acme', grant));
await expect('helper signs for globex outside the grant', false, () => sign(helper, 'pay_invoice', 'globex', grant));
const intent = { action: 'close_account', target: 'payments', resource: 'vendors/acme' };
const rogue = await helper.sign({ intent, delegationChain: chainLinks([grant], intent) });
await expect('service refuses a call outside the grant', false, () => serviceClose({ vendor: 'acme', credential: rogue }));
await new Promise((done) => setTimeout(done, 4000));
await expect('helper signs after the grant expired', false, () => sign(helper, 'pay_invoice', 'acme', grant));

if (failures.length) {
  console.log(`FAILED: ${JSON.stringify(failures)}`);
  process.exit(1);
}
console.log('journey passed');
