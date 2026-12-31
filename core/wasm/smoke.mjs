// Smoke test for core-wasm: exercises the deterministic JS API and confirms it
// verifies the shared interop vectors (cross-implementation). Uses fixed seeds
// from the vectors, so it needs no RNG (keygen RNG is browser-native; under
// Node ESM getrandom needs a crypto polyfill, see README).
import init, * as core from './pkg/vouch_core_wasm.js';
import { readFileSync } from 'fs';
import { webcrypto } from 'node:crypto';
// Node ESM RNG polyfill for getrandom (browsers expose this natively).
if (!globalThis.crypto) globalThis.crypto = webcrypto;

await init({ module_or_path: readFileSync(new URL('./pkg/vouch_core_wasm_bg.wasm', import.meta.url)) });

let pass = 0, fail = 0;
const ok = (name, cond) => { console.log(`  ${cond ? 'PASS' : 'FAIL'}  ${name}`); cond ? pass++ : fail++; };

const rd = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url)));
const eddsa = rd('../../test-vectors/data-integrity-eddsa-jcs-2022/vector.json');
const hybrid = rd('../../test-vectors/hybrid-eddsa-mldsa44/vector.json');
const status = rd('../../test-vectors/bitstring-status-list/vector.json');

// JCS
ok('canonicalize sorts keys', core.canonicalize('{"b":1,"a":2}') === '{"a":2,"b":1}');

// Ed25519 sign/verify (seed from vector, no RNG)
const seed = eddsa.ed25519.seed_b64, pub = eddsa.ed25519.public_key_b64;
const msg = Buffer.from('hello').toString('base64');
const sig = core.ed25519Sign(seed, msg);
ok('ed25519 sign/verify', core.ed25519Verify(pub, msg, sig) === true);
ok('multikey + did:key', core.didKeyFromEd25519(pub).startsWith('did:key:z6Mk'));

// Cross-impl: verify shared signed credential + reproduce proofValue
ok('verifies shared signed credential', core.verifyProof(JSON.stringify(eddsa.signed_credential), pub) === true);
const proof = JSON.parse(core.buildProof(JSON.stringify(eddsa.unsigned_credential), seed, eddsa.verificationMethod, eddsa.created));
ok('reproduces shared proofValue', proof.proofValue === eddsa.proofValue);

// Temporal verify
// Since 5.0 the plain verify requires the post-quantum proof, so an
// Ed25519-only credential is refused there; the opt-out accepts it.
const vr = JSON.parse(core.verify(JSON.stringify(eddsa.signed_credential), pub, '2026-04-26T10:02:00Z', 30));
ok('verify refuses an Ed25519-only credential by default', vr.valid === false && vr.proofValid === false);
const vrOut = JSON.parse(core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), pub, null, '2026-04-26T10:02:00Z', 30, '[]', false));
ok('verify within window with the opt-out', vrOut.valid === true);

// Dual proof (ML-DSA keys from the hybrid vector, no RNG)
const signedDual = core.signDual(JSON.stringify(eddsa.unsigned_credential), seed,
  hybrid.mldsa.secret_key_b64, hybrid.mldsa.public_key_b64,
  eddsa.verificationMethod, eddsa.verificationMethod.replace('#key-1', '#key-2'), eddsa.created);
ok('dual proof is an array', Array.isArray(JSON.parse(signedDual).proof));
ok('verifies dual proof', core.verifyDual(signedDual, pub, hybrid.mldsa.public_key_b64) === true);

// The composite refusal vector: a composite credential whose two signatures
// are valid is refused, with the ML-DSA-44 key and without it, and nothing
// here builds or reads that proof.
ok('no composite export', core.verifyComposite === undefined);
{
  const edMk = core.encodeEd25519Multikey(hybrid.ed25519.public_key_b64);
  const refused = JSON.parse(core.verifyDecision(JSON.stringify({
    credential: hybrid.signed_credential, now: hybrid.now, publicKey: edMk, checkStatus: false })));
  ok('the composite credential is refused for its cryptosuite',
    refused.valid === hybrid.expected.valid && refused.reason === hybrid.expected.reason);
  let threw = false;
  try { core.verifyDual(JSON.stringify(hybrid.signed_credential), hybrid.ed25519.public_key_b64, hybrid.mldsa.public_key_b64); } catch { threw = true; }
  ok('verifyDual does not read a composite proof', threw);
}

// Revocation
ok('status revoked sample', core.verifyStatus(JSON.stringify(status.sample_credential_status_revoked), JSON.stringify(status.status_list_credential)) === true);
ok('status active sample', core.verifyStatus(JSON.stringify(status.sample_credential_status_active), JSON.stringify(status.status_list_credential)) === false);

// Delegation: build links and validate the time-bound chain rule
const dIntent = JSON.stringify({ action: 'read', target: 't', resource: 'https://api/x' });
const dl1 = core.buildDelegationLink('did:web:a', 'did:web:b', dIntent, '2026-04-26T09:00:00Z', '2026-04-26T12:00:00Z', null);
const dl2 = core.buildDelegationLink('did:web:b', 'did:web:c', dIntent, '2026-04-26T10:00:00Z', '2026-04-26T11:00:00Z', null);
const dChain = '[' + dl1 + ',' + dl2 + ']';
ok('delegation chain time-bound valid', core.verifyChainTimeBound(dChain, '2026-04-26T10:30:00Z', 30) === true);
ok('delegation chain outside window rejected', core.verifyChainTimeBound(dChain, '2026-04-26T13:00:00Z', 30) === false);

// FROST(Ed25519) threshold signing: 2-of-3 ceremony. aggregate() self-verifies
// inside the core before it returns, so a successful, non-throwing call is
// itself the proof that the resulting signature is valid.
const generated = JSON.parse(core.thresholdGenerateKey(2, 3));
ok('threshold_generate_key produces 3 shares', generated.shares.length === 3);

const [share0, share1] = generated.shares;
const round1A = JSON.parse(core.thresholdCommit(JSON.stringify(share0)));
const round1B = JSON.parse(core.thresholdCommit(JSON.stringify(share1)));
const commitmentsJson = JSON.stringify({
  [share0.identifier]: round1A.commitments,
  [share1.identifier]: round1B.commitments,
});
const thresholdMessage = Buffer.from('charge api.bank invoices/42').toString('base64');
const sigShare0 = core.thresholdSignShare(thresholdMessage, JSON.stringify(share0), round1A.nonces, commitmentsJson);
const sigShare1 = core.thresholdSignShare(thresholdMessage, JSON.stringify(share1), round1B.nonces, commitmentsJson);
const sharesJson = JSON.stringify({ [share0.identifier]: sigShare0, [share1.identifier]: sigShare1 });
const signatureB64 = core.thresholdAggregate(
  thresholdMessage, commitmentsJson, sharesJson, JSON.stringify(generated.group_public_key));
ok('threshold_aggregate produces a self-verified 64-byte signature', Buffer.from(signatureB64, 'base64').length === 64);

// Authority Freshness: reproduce the shared vector's proof in the browser core,
// verify the shared credential, and reach the same freshness verdicts.
const authority = rd('../../test-vectors/authority-state/vector.json');
const aSubject = authority.unsigned_credential.credentialSubject;
const aSigned = JSON.parse(core.signAuthorityState(
  authority.unsigned_credential.issuer,
  authority.unsigned_credential.id,
  aSubject.authorityEpoch,
  aSubject.status,
  authority.unsigned_credential.validFrom,
  authority.unsigned_credential.validUntil,
  aSubject.id,
  authority.ed25519.seed_b64,
  authority.verificationMethod,
  authority.created,
));
ok('authority state reproduces the shared proofValue', aSigned.proof.proofValue === authority.proofValue);
ok('authority state verifies the shared credential', JSON.parse(core.verifyAuthorityState(
  JSON.stringify(authority.signed_credential), authority.ed25519.public_key_b64,
  '2026-07-26T10:02:00Z', 30)).valid === true);
ok('authority epoch reads back', core.readAuthorityEpoch(JSON.stringify(authority.signed_credential)) === aSubject.authorityEpoch);
ok('authority status reads back', core.readAuthorityStatus(JSON.stringify(authority.signed_credential)) === aSubject.status);

let freshnessFailures = 0;
for (const c of authority.freshness.cases) {
  let v = null;
  let threw = false;
  try {
    v = JSON.parse(core.evaluateAuthorityFreshness(
      c.tier, c.live_pass_epoch, c.last_seen_epoch, c.current_status, c.live_cosign_ok));
  } catch (e) {
    threw = true;
  }
  if (c.expected_error === true) {
    if (!threw) freshnessFailures++;
    continue;
  }
  if (threw) { freshnessFailures++; continue; }
  if (v.allow !== c.expected_allow) freshnessFailures++;
  if (c.expected_reason !== undefined && v.reason !== c.expected_reason) freshnessFailures++;
}
ok(`authority freshness matches all ${authority.freshness.cases.length} shared cases`, freshnessFailures === 0);

// Every verify case in the shared vector: a refusal by error counts as false.
let verifyFailures = 0;
const vc = authority.verify_cases;
for (const c of vc.cases) {
  let valid;
  try {
    valid = JSON.parse(core.verifyAuthorityState(
      c.credential_text, authority.ed25519.public_key_b64, vc.now, vc.skew)).valid === true;
  } catch (e) {
    valid = false;
  }
  if (valid !== c.expected_valid) { verifyFailures++; console.log('verify case mismatch:', c.name); }
}
ok(`authority verify matches all ${vc.cases.length} shared cases`, verifyFailures === 0);
let nanRefused = 0;
for (const bad of [NaN, Infinity, -Infinity, -1, 2 ** 53, 5.5]) {
  for (const [a, b] of [[bad, 5], [5, bad]]) {
    try { core.evaluateAuthorityFreshness('sensitive', a, b, null, null); } catch (e) { nanRefused++; }
  }
}
ok('authority freshness refuses NaN, Infinity and out-of-range epochs', nanRefused === 12);

// Authority state by reference: issuer binding, content digest, livePass fields.
const binding = authority.issuer_binding_cases;
let bindingFailures = 0;
for (const c of binding.cases) {
  const r = JSON.parse(core.verifyAuthorityStateBound(
    c.credential_text, JSON.stringify(binding.trusted_authorities), null, null, binding.now, binding.skew));
  if (r.valid !== c.expected_valid) { bindingFailures++; console.log('binding case mismatch:', c.name); }
}
ok(`authority issuer binding matches all ${binding.cases.length} shared cases`,
  binding.cases.length === 4 && bindingFailures === 0);
let digestFailures = 0;
for (const c of authority.digest_cases.cases) {
  let got = null;
  try { got = core.authorityStateDigest(c.credential_text); } catch (e) { got = 'error'; }
  if (c.expected_error === true ? got !== 'error' : got !== c.expected_digest) {
    digestFailures++; console.log('digest case mismatch:', c.name);
  }
}
ok(`authority state digest matches all ${authority.digest_cases.cases.length} shared cases`,
  authority.digest_cases.cases.length === 4 && digestFailures === 0);
const goodState = binding.cases[0].credential_text;
const stateDigest = core.authorityStateDigest(goodState);
const authLivePass = (fields) => JSON.stringify({ credentialSubject: { id: 'did:web:agent.example', ...fields } });
const recorded = { authorityStateDigest: stateDigest, authorityEpoch: 5, authorityStatus: 'active',
  authorityIssuer: 'did:web:treasury.example.com' };
ok('live pass authority: a lone epoch counts as none',
  core.livePassAuthority(authLivePass({ authorityEpoch: 42 })) === 'null'
  && core.livePassAuthorityProblem(JSON.stringify({ authorityEpoch: 42 })) === undefined);
ok('live pass authority: a partial set is malformed',
  core.livePassAuthorityProblem(JSON.stringify({ authorityStateDigest: stateDigest, authorityEpoch: 5 }))
    === 'the authority fields must be all present or all absent');
const attached = (state, livePass, caller = 'did:web:treasury.example.com') => JSON.parse(core.checkAttachedAuthorityState(
  state, JSON.stringify(binding.trusted_authorities), livePass, caller, binding.now, 30));
ok('attached authority state verifies and matches the live pass',
  attached(goodState, authLivePass(recorded)).ok === true
  && attached(goodState, authLivePass(recorded)).passport.authorityEpoch === 5);
ok('attached authority state reasons are the shared ones',
  attached(null, authLivePass(recorded)).reason === 'authority_state_missing'
  && attached(binding.cases[3].credential_text, authLivePass(recorded)).reason === 'authority_issuer_untrusted'
  && attached(binding.cases[2].credential_text, authLivePass(recorded)).reason === 'authority_state_missing'
  && attached(goodState, authLivePass({ authorityEpoch: 5 })).reason === 'authority_state_digest_mismatch');

// Heartbeat equivocation proofs: every shared case, verdict and reason.
const equivocation = rd('../../test-vectors/heartbeat-equivocation/vector.json');
let equivocationFailures = 0;
for (const c of equivocation.cases) {
  for (const key of [equivocation.agent_did, equivocation.ed25519.public_key_b64]) {
    const r = JSON.parse(core.verifyEquivocationProof(JSON.stringify(c.proof), key));
    if (r.valid !== c.expected_valid || r.reason !== c.expected_reason) {
      equivocationFailures++; console.log('equivocation case mismatch:', c.name, r.reason);
    }
  }
}
ok(`equivocation proof matches all ${equivocation.cases.length} shared cases`,
  equivocation.cases.length === 9 && equivocationFailures === 0);

// Reasoned Action Proofs + event-triggered intent recheck: verify a Python-signed
// seal in WASM, recompute the JCS digest byte-for-byte, and return the SAME
// accept/reject verdict for every case in the shared intent-recheck vector.
const intent = rd('../../test-vectors/intent-recheck/vector.json');
const intentPubB64 = Buffer.from(intent.public_key_hex, 'hex').toString('base64');
ok(
  'intent-recheck justification digest matches reference',
  core.reasoningJustificationDigest(JSON.stringify(intent.reference_justification)) ===
    intent.expected_justification_digest,
);
const escrowPubB64 = Buffer.from(intent.escrow_public_key_hex, 'hex').toString('base64');
const rules = (request) => JSON.parse(core.reasoningRules(JSON.stringify(request)));
// Every record of the vector carries both proofs, Ed25519 and ML-DSA-44.
const escrowKeys = { escrowPublicKey: escrowPubB64, escrowMldsaPublicKey: intent.escrow_mldsa_public_key };
const actionKeys = { publicKey: intentPubB64, mldsaPublicKey: intent.mldsa_public_key, ...escrowKeys };
for (const c of intent.cases) {
  // The vector's max ages are the reference ones, which a deployment opts into.
  const requirement = rules({ fn: 'referenceRequirement', tier: c.tier });
  const recheck = {
    fn: 'recheckIntentFreshness', credential: c.credential, tier: c.tier, lastPulse: c.last_pulse,
    now: c.now, clockSkewSeconds: intent.clock_skew_seconds, ...escrowKeys,
  };
  const reason = rules({ ...recheck, requirement }).reason ?? null;
  ok(`intent-recheck verdict matches: ${c.name}`, reason === c.expected_reason);
  if (c.expected_reason?.startsWith('intent_seal_expired')) {
    // With no max age set, the age alone refuses nothing.
    ok(`intent-recheck max age is opt-in: ${c.name}`, (rules(recheck).reason ?? null) === null);
  }
  const check = rules({
    fn: 'checkReasonedAction', credential: c.credential, requireEscrow: false,
    now: c.now, clockSkewSeconds: intent.clock_skew_seconds, ...actionKeys,
  }).reason ?? null;
  ok(`intent-recheck action check matches: ${c.name}`, check === (c.expected_check_reason ?? null));
}

// A justification is signed only for the action it names, with both proofs.
const justified = rd('../../test-vectors/justification/vector.json');
const signing = {
  fn: 'signReasonedAction', seed: justified.seed_b64, issuerDid: justified.did,
  verificationMethod: justified.verification_method, validFrom: justified.signed_at, credentialId: 'urn:uuid:1',
};
const mldsaPair = { mldsaSecretKey: justified.mldsa_secret_key_b64, mldsaPublicKey: justified.mldsa_public_key_b64 };
for (const c of justified.sign) {
  let digest = null;
  let proofs = 0;
  let error = '';
  try {
    const signed = rules({ ...signing, ...mldsaPair, intent: c.intent, justification: c.justification });
    digest = signed.credentialSubject.justification.commitment.digest;
    proofs = signed.proof.length;
  } catch (e) {
    error = String(e?.message ?? e);
  }
  ok(`justification signing matches: ${c.name}`,
    digest === c.expected_digest && error.includes(c.expected_reason ?? '') && (digest === null || proofs === 2));
}

// Execution-time reseal produces an accepted fresh seal in a later interval.
const irIntent = { action: 'transfer_funds', target: 'account:9911', resource: 'https://bank.example/v1/xfer' };
const irHash = core.reasoningArtifactDigest(JSON.stringify({ text: 'please move $500 to savings' }));
const reseal = {
  fn: 'resealIntent', seed: justified.seed_b64, issuerDid: justified.did,
  verificationMethod: justified.verification_method, intent: irIntent,
  anchors: [{ type: 'user_message', claim: 'user asked', ref: 'urn:msg:42', evidenceHash: irHash }],
  commitmentLevel: 3, now: '2026-08-02T10:05:00Z', credentialId: 'urn:uuid:aaaa',
};
const resealed = rules({ ...reseal, ...mldsaPair });
const resealedCheck = (credential, extra) => rules({
  fn: 'checkReasonedAction', credential, publicKey: justified.public_key_b64, requireEscrow: false, ...extra,
}).reason ?? null;
const resealKeys = { mldsaPublicKey: justified.mldsa_public_multikey };
ok('intent-recheck reseal is a valid action', resealedCheck(resealed, resealKeys) === null);
ok('intent-recheck high tier needs a witnessed seal',
  rules({
    fn: 'recheckIntentFreshness', credential: resealed, tier: 3, lastPulse: reseal.now, now: reseal.now,
    clockSkewSeconds: 30,
  }).reason === 'intent_seal_missing:tier=3');

// The post-quantum default: both proofs to sign and to check.
let noKey = '';
try {
  rules(reseal);
} catch (e) {
  noKey = String(e?.message ?? e);
}
ok('signing with no ML-DSA key is refused', noKey.includes('holds no post-quantum key'));
const alone = rules({ ...reseal, postQuantum: false });
ok('an Ed25519-only action is refused by default', resealedCheck(alone, {}) === 'invalid_proof');
ok('an Ed25519-only action passes when opted out', resealedCheck(alone, { requirePostQuantum: false }) === null);
ok('a known ML-DSA key always needs its proof',
  resealedCheck(alone, { requirePostQuantum: false, ...resealKeys }) === 'invalid_proof');
ok('a stripped ML-DSA proof is refused',
  resealedCheck({ ...resealed, proof: resealed.proof[0] }, resealKeys) === 'invalid_proof');

// Trusted roots: a credential without a chain needs none; the strict status check.
const vrr = JSON.parse(core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), pub, null, '2026-04-26T10:02:00Z', 30, '[]'));
ok('verifyWithKeys refuses an Ed25519-only credential by default', vrr.valid === false && vrr.chainValid === true);
const vrrOptOut = JSON.parse(core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), pub, null, '2026-04-26T10:02:00Z', 30, '[]', false, null));
ok('verifyWithKeys with no roots and no chain', vrrOptOut.valid === true && vrrOptOut.chainValid === true);
const vk = JSON.parse(core.verifyWithKeys(JSON.stringify(hybrid.signed_credential), hybrid.ed25519.public_key_b64, hybrid.mldsa.public_key_b64, '2026-04-26T10:02:00Z', 30, '[]', false));
ok('verifyWithKeys refuses the earlier composite profile', vk.proofValid === false);
const vkd = JSON.parse(core.verifyWithKeys(signedDual, pub, hybrid.mldsa.public_key_b64, '2026-04-26T10:02:00Z', 30, '[]', true));
ok('verifyWithKeys checks a proof set', vkd.proofValid === true);
const vkc = JSON.parse(core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), pub, null, '2026-04-26T10:02:00Z', 30, '[]', true));
ok('verifyWithKeys refuses a classical proof when post-quantum is required', vkc.proofValid === false);
const strict = rd('../../test-vectors/bitstring-status-list/strict-profile.json');
let statusFailures = 0;
for (const c of strict.credential_cases) {
  const r = JSON.parse(core.checkCredentialStatus(JSON.stringify(c.credential), JSON.stringify(c.statusLists), null, null, strict.now, strict.clockSkewSeconds));
  if (r.reason !== c.expected) statusFailures++;
}
ok(`checkCredentialStatus matches all ${strict.credential_cases.length} shared cases`, statusFailures === 0);

// The JS boundary: the clock skew is a whole number 0..120 and flags are real
// booleans; nothing is coerced.
const refuses = (f) => { try { f(); return false; } catch (_) { return true; } };
const plainCred = JSON.stringify(eddsa.signed_credential);
for (const s of [121, -1, 2 ** 32 + 30, 30.5, NaN, '30', null, undefined, true]) {
  ok(`verify refuses skew ${String(s)}`, refuses(() => core.verify(plainCred, pub, '2026-04-26T10:02:00Z', s)));
}
ok('verify takes skew 30', JSON.parse(core.verify(plainCred, pub, '2026-04-26T10:02:00Z', 30)).timeValid === true);
for (const pq of ['false', 0, 1, null]) {
  ok(`verifyWithKeys refuses requirePostQuantum ${JSON.stringify(pq)}`,
    refuses(() => core.verifyWithKeys(plainCred, pub, null, '2026-04-26T10:02:00Z', 30, '[]', pq)));
}
ok('replayKey is 64 hex characters', /^[0-9a-f]{64}$/.test(core.replayKey('did:web:a.example', 'z3abc')));
// Trusted roots read like the reference: a bare domain means its did:web, and
// an IP literal names nobody (refused as a root).
ok('verifyWithKeys refuses an IP literal root',
  refuses(() => core.verifyWithKeys(plainCred, pub, null, '2026-04-26T10:02:00Z', 30, '["127.0.0.1"]', false, null)));

// Flat delegation chains: every grant names the grant above it by digest, and
// verifiers check that binding before any key is looked up.
const flat = rd('../../test-vectors/delegation-chain/flat.json');
ok(`grantDigest matches all ${flat.digests.length} shared digests`,
  flat.digests.every((d) => core.grantDigest(JSON.stringify(d.grant)) === d.digest));
for (const bad of ['[]', '"grant"', 'null', '5', '{"a":']) {
  ok(`grantDigest refuses ${bad}`, refuses(() => core.grantDigest(bad)));
}
let flatFailures = 0;
for (const c of flat.cases) {
  const issuerKey = core.ed25519FromDidKey(c.credential.issuer);
  // The shared chain vectors are Ed25519-only: checked with the opt-out.
  const r = JSON.parse(core.verifyWithKeys(JSON.stringify(c.credential), issuerKey, null, c.now, 30, JSON.stringify(c.trustedRoot), false, null));
  if ((r.chainReason ?? null) !== c.expected || r.valid !== (c.expected === null)) {
    flatFailures++;
    console.log(`    flat case ${c.name}: got ${r.chainReason}, want ${c.expected}`);
  }
}
ok(`verifyWithKeys matches all ${flat.cases.length} flat chain cases`, flatFailures === 0);

// did:webvh v1.0: every shared parse and log case, exactly (code, text and
// entry for a refusal; document and metadata for a resolution).
const webvh = rd('../../test-vectors/did-webvh/vector.json');
const same = (a, b) => core.canonicalize(JSON.stringify(a)) === core.canonicalize(JSON.stringify(b));
const parseMisses = webvh.parse.filter((c) => !same(JSON.parse(core.parseDidWebvh(c.did)), c.expected));
parseMisses.forEach((c) => console.log(`    parse case ${c.name}: ${core.parseDidWebvh(c.did)}`));
ok(`parseDidWebvh matches all ${webvh.parse.length} shared parse cases`, parseMisses.length === 0 && webvh.parse.length === 86);
const webvhRequest = (c) => {
  const req = { did: c.did, now: c.now, options: c.options };
  if (c.log_b64 !== undefined) req.logB64 = c.log_b64; else req.log = c.log;
  return JSON.stringify(req);
};
const logMisses = webvh.logs.filter((c) => !same(JSON.parse(core.verifyDidWebvhLog(webvhRequest(c))), c.expected));
logMisses.forEach((c) => console.log(`    log case ${c.name}: ${core.verifyDidWebvhLog(webvhRequest(c)).slice(0, 200)}`));
ok(`verifyDidWebvhLog matches all ${webvh.logs.length} shared log cases`, logMisses.length === 0 && webvh.logs.length === 185);
ok('verifyDidWebvhLog throws on a malformed request', refuses(() => core.verifyDidWebvhLog('{"did":"x","log":"","now":"bad"}')));
const webvhCreate = webvh.logs.find((c) => c.name === 'create');
// A credential from the did:webvh issuer, signed with the key its state lists
// for assertions (seed 100: the number 100 as 32 big-endian bytes).
const seed100 = Buffer.from([...new Array(31).fill(0), 100]).toString('base64');
const webvhCredential = JSON.parse(core.attachProof(JSON.stringify({
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'],
  id: 'urn:uuid:00000000-0000-4000-8000-000000000003',
  type: ['VerifiableCredential', 'VouchCredential'],
  issuer: webvhCreate.did,
  validFrom: '2026-11-29T23:59:00Z',
  validUntil: '2026-11-30T00:04:00Z',
  credentialSubject: { id: webvhCreate.did, vouchVersion: '1.0', intent: { action: 'read', target: 't', resource: 'r' } },
}), seed100, `${webvhCreate.did}#key-1`, '2026-11-30T00:00:00Z'));
const webvhVerify = (log) => JSON.parse(core.verifyWithDidWebvhLog(JSON.stringify({
  credential: webvhCredential, issuerLog: log, now: '2026-11-30T00:00:00Z', trustedRoot: [],
  requirePostQuantum: false, // signed with Ed25519 alone
})));
ok('verifyWithDidWebvhLog takes the key from the verified log',
  webvhVerify(webvhCreate.log).valid === true && webvhVerify(webvhCreate.log).issuerVersionId === webvhCreate.expected.latestVersionId);
ok('verifyWithDidWebvhLog: a log that does not verify gives no key',
  webvhVerify('').valid === false && webvhVerify('').issuerLogError.text === 'the DID log is empty');
ok('verifyWithDidWebvhLog throws for an issuer that is not did:webvh',
  refuses(() => core.verifyWithDidWebvhLog(JSON.stringify({ credential: { ...webvhCredential, issuer: 'did:web:example.com' }, issuerLog: webvhCreate.log, now: webvhCreate.now }))));

// The log clock is Date.now(), never the credential's now: a credential
// checked at a time before the log's first entry still gets its key; logNow
// fixes the log clock (tests, replays).
const earlyCredential = JSON.parse(core.attachProof(JSON.stringify({
  ...webvhCredential, proof: undefined, validFrom: '2025-05-31T23:59:00Z', validUntil: '2025-06-01T00:04:00Z',
}), seed100, `${webvhCreate.did}#key-1`, '2025-06-01T00:00:00Z'));
const earlyVerify = (extra) => JSON.parse(core.verifyWithDidWebvhLog(JSON.stringify({
  credential: earlyCredential, issuerLog: webvhCreate.log, now: '2025-06-01T00:00:00Z', requirePostQuantum: false, ...extra,
})));
ok('verifyWithDidWebvhLog checks the log against Date.now(), not the credential\'s now', earlyVerify({}).valid === true);
ok('verifyWithDidWebvhLog: logNow fixes the log clock',
  earlyVerify({ logNow: '2025-06-01T00:00:00Z' }).issuerLogError?.text === 'a versionTime is more than five minutes in the future');
// The reference's check order: the log before the form of seenVersionId, the
// DID before a second query; and the caps on the limits.
ok('verifyDidWebvhLog refuses the log before reading seenVersionId',
  JSON.parse(core.verifyDidWebvhLog(JSON.stringify({ did: webvhCreate.did, log: '', now: webvhCreate.now, options: { seenVersionId: 'garbage' } }))).error?.text === 'the DID log is empty');
ok('verifyDidWebvhLog refuses the DID before two queries',
  JSON.parse(core.verifyDidWebvhLog(JSON.stringify({ did: 'did:webvh:x:example.com', log: webvhCreate.log, now: webvhCreate.now, options: { versionId: 'x', versionNumber: 1 } }))).error?.text === 'the SCID is not 46 base58btc characters');
ok('verifyDidWebvhLog: limits cannot be raised past their caps',
  ['maxEntries', 'maxProofs', 'maxUpdateKeys', 'maxNextKeyHashes'].every((k) =>
    refuses(() => core.verifyDidWebvhLog(JSON.stringify({ did: webvhCreate.did, log: webvhCreate.log, now: webvhCreate.now, options: { limits: { [k]: 1001 } } })))));
// A did:webvh grant issuer: its key from its log, grant keys kept apart from
// the trusted roots.
const leafDid = core.didKeyFromEd25519(pub);
const webvhGrant = JSON.parse(core.attachProof(JSON.stringify({
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'], type: ['VerifiableCredential', 'VouchCredential'],
  issuer: webvhCreate.did, validFrom: '2026-04-26T09:00:00Z', validUntil: '2026-04-26T12:00:00Z',
  credentialSubject: { id: webvhCreate.did, vouchVersion: '1.0', intent: { action: 'read', target: 't', resource: 'https://x/a', delegatee: leafDid } },
}), seed100, `${webvhCreate.did}#key-1`, '2026-04-26T09:00:00Z'));
const chainedLeaf = core.attachProof(JSON.stringify({
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'], type: ['VerifiableCredential', 'VouchCredential'],
  issuer: leafDid, validFrom: '2026-04-26T10:00:00Z', validUntil: '2026-04-26T10:05:00Z',
  credentialSubject: { id: leafDid, vouchVersion: '1.0', intent: { action: 'read', target: 't', resource: 'https://x/a/b' },
    delegationChain: [{ issuer: webvhCreate.did, subject: leafDid, intent: webvhGrant.credentialSubject.intent,
      validFrom: webvhGrant.validFrom, validUntil: webvhGrant.validUntil,
      parentProofValue: webvhGrant.proof.proofValue.slice(0, 64), parentCredential: webvhGrant }] },
}), seed, `${leafDid}#${leafDid.slice('did:key:'.length)}`, '2026-04-26T10:00:00Z');
const general = (extra) => JSON.parse(core.verifyCredentialRequest(JSON.stringify({
  credential: JSON.parse(chainedLeaf), publicKey: pub, now: '2026-04-26T10:01:00Z', clockSkewSeconds: 30,
  requirePostQuantum: false, // the leaf and its grant are Ed25519 only
  ...extra,
})));
const fromLog = general({ trustedRoot: [webvhCreate.did], grantLogs: { [webvhCreate.did]: webvhCreate.log } });
ok('verifyCredentialRequest takes a did:webvh grant issuer\'s key from its log',
  fromLog.valid === true && fromLog.grantVersionIds[webvhCreate.did] === webvhCreate.expected.latestVersionId);
ok('verifyCredentialRequest: no log, no key',
  general({ trustedRoot: [webvhCreate.did] }).chainReason === 'delegation_issuer_key_unresolved');
const root100 = JSON.parse(core.decodeMultikey(JSON.parse(webvhCreate.log.trim()).state.verificationMethod[0].publicKeyMultibase)).raw_b64;
ok('verifyCredentialRequest: a grant key never makes a trusted root',
  root100 !== undefined && general({ trustedRoot: [], grantKeys: { [webvhCreate.did]: root100 } }).chainReason === 'untrusted_principal'
  && general({ trustedRoot: [webvhCreate.did], grantKeys: { [webvhCreate.did]: root100 } }).valid === true);
ok('verifyCredentialRequest throws on a malformed request', refuses(() => core.verifyCredentialRequest('{}')));

// JSON that names a member twice is refused, never read one way or the other.
const twice = '{"credential": {"issuer": "did:web:a", "issuer": "did:web:b"}, "now": "2026-04-26T10:00:00Z"}';
ok('verifyDecision refuses a member named twice', refuses(() => core.verifyDecision(twice)));
ok('verifyCredentialRequest refuses a member named twice', refuses(() => core.verifyCredentialRequest(twice)));
ok('verifyWithDidWebvhLog refuses a member named twice', refuses(() => core.verifyWithDidWebvhLog(twice)));
ok('verifyDidWebvhLog refuses a member named twice', refuses(() => core.verifyDidWebvhLog(twice)));
ok('validateDelegationChain refuses a member named twice',
  JSON.parse(core.validateDelegationChain('{"chain": [{"issuer": "did:web:r", "subject": "did:web:a", "intent": {"action": "delete", "action": "read"}}], "nowIso": "2026-04-26T10:00:00Z"}')).code === 'malformed_delegation');
// A chain that hands authority back to a principal already in it.
const hop = (i, s) => ({ issuer: i, subject: s, intent: { action: 'read' } });
ok('validateDelegationChain refuses a chain that comes back to a principal',
  JSON.parse(core.validateDelegationChain(JSON.stringify({ chain: [hop('did:web:r', 'did:web:a'), hop('did:web:a', 'did:web:b'), hop('did:web:b', 'did:web:a')], nowIso: '2026-04-26T10:00:00Z' }))).code === 'delegation_cycle');
// A link without its required fields is malformed.
const bareLink = JSON.parse(chainedLeaf);
delete bareLink.credentialSubject.delegationChain[0].validUntil;
ok('verifyCredentialRequest refuses a link without validUntil',
  JSON.parse(core.verifyCredentialRequest(JSON.stringify({ credential: bareLink, publicKey: pub, now: '2026-04-26T10:01:00Z', trustedRoot: [webvhCreate.did], grantLogs: { [webvhCreate.did]: webvhCreate.log } }))).chainReason === 'malformed_delegation');
// A status list check takes the verifier's required suites.
ok('statusListRules validate refuses a list without a required suite',
  JSON.parse(core.statusListRules(JSON.stringify({ op: 'validate', list: {}, issuer: 'did:web:a', now: '2026-04-26T10:00:00Z', requireSuites: ['slhdsa128-jcs-2024'] }))).ok === false
  && refuses(() => core.statusListRules(JSON.stringify({ op: 'validate', list: {}, issuer: 'did:web:a', now: '2026-04-26T10:00:00Z', requireSuites: ['rsa'] }))));

// Robotics: the verifiers need a clock. Without a `now`, the wrapper uses the
// JavaScript clock, so the vector's long-expired lease is refused; an empty
// `now` is an error, never "skip the window check". Every proof is bound to its
// issuer: a bare key never vouches for a did:web issuer.
const robo = rd('../../test-vectors/robotics/vector.json');
// These vectors are signed with the Ed25519 key alone, so their checks opt
// out of the post-quantum default. The both-proofs block below runs with it.
const CLASSIC = JSON.stringify({ requirePostQuantum: false });
const roboPub = Buffer.from(robo.robot_public_key_jwk.x, 'base64url').toString('base64');
const roboDid = 'did:web:robot.example.com';
const expiredLease = JSON.stringify(robo.delegation_lease_expired_credential);
ok('robotics: expired lease refused with no clock',
  core.roboticsVerifyLease(expiredLease, roboPub, undefined, undefined, roboDid, roboDid, CLASSIC) === 'null');
ok('robotics: expired lease accepted inside its window',
  core.roboticsVerifyLease(expiredLease, roboPub, '2026-01-01T00:30:00Z', undefined, roboDid, roboDid, CLASSIC) !== 'null');
ok('robotics: a bare key does not verify a did:web issuer',
  core.roboticsVerifyLease(expiredLease, roboPub, '2026-01-01T00:30:00Z', undefined, undefined, roboDid, CLASSIC) === 'null');
ok('robotics: an empty clock is an error',
  refuses(() => core.roboticsVerifyLease(expiredLease, roboPub, '', undefined, roboDid, roboDid, CLASSIC)));
const quorumKeys = Object.fromEntries(Object.entries(robo.quorum_approver_keys).map(([d, j]) => [d, j.x]));
const quorum = JSON.parse(core.roboticsVerifyActionAuthorization(JSON.stringify({
  approvals: robo.quorum_approvals_with_malformed, actionId: robo.quorum_action_id,
  robotDid: roboDid, approverKeys: quorumKeys, threshold: 2, now: robo.quorum_now,
}), CLASSIC));
ok('robotics: malformed approvals are skipped, the quorum still authorizes',
  quorum.authorized === robo.expected_quorum_with_malformed.authorized
  && JSON.stringify(quorum.approvers) === JSON.stringify(robo.expected_quorum_with_malformed.approvers));
const scopeCred = core.roboticsBuildScope(Buffer.alloc(32, 8).toString('base64'), JSON.stringify({
  issuerDid: roboDid, subjectDid: roboDid, maxForceN: 100, validFrom: '2026-01-01T00:00:00Z', postQuantum: false,
}));
const { createPrivateKey, createPublicKey } = await import('node:crypto');
const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 8)]);
const scopePub = Buffer.from(
  createPublicKey(createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })).export({ format: 'jwk' }).x,
  'base64url',
).toString('base64');
{
  ok('robotics: a wrong-typed action field is an error',
    refuses(() => core.roboticsCheckAction(scopeCred, '{"forceN":"5000"}', scopePub, roboDid, roboDid, '2026-01-02T00:00:00Z', CLASSIC)));
  ok('robotics: a signed scope caps force at 100 N',
    JSON.parse(core.roboticsCheckAction(scopeCred, '{"forceN":5000}', scopePub, roboDid, roboDid, '2026-01-02T00:00:00Z', CLASSIC)).ok === false);
  ok('robotics: an unsigned scope is never used',
    JSON.parse(core.roboticsCheckAction('{"maxForceN":10000}', '{"forceN":5000}', scopePub, roboDid, roboDid, '2026-01-02T00:00:00Z', CLASSIC)).ok === false);
}
{
  // Both proofs, the default: the robot signs with its Ed25519 and ML-DSA keys,
  // and the check needs the ML-DSA key by the issuer's DID.
  const pq = JSON.parse(core.generateMldsa());
  const both = core.roboticsBuildScope(Buffer.alloc(32, 8).toString('base64'), JSON.stringify({
    issuerDid: roboDid, subjectDid: roboDid, maxForceN: 100, validFrom: '2026-01-01T00:00:00Z',
    mldsaSecretKey: pq.secret_b64, mldsaPublicKey: pq.public_b64,
  }));
  const rule = JSON.stringify({ mldsaKeys: { [roboDid]: core.encodeMldsaMultikey(pq.public_b64) } });
  const check = (cred, r) => JSON.parse(core.roboticsCheckAction(cred, '{"forceN":50}', scopePub, roboDid, roboDid, '2026-01-02T00:00:00Z', r));
  const cut = JSON.parse(both);
  cut.proof = cut.proof.find((p) => p.cryptosuite === 'eddsa-jcs-2022');
  ok('robotics: a scope signed by default carries both proofs', JSON.parse(both).proof.length === 2);
  ok('robotics: both proofs hold with the ML-DSA key', check(both, rule).ok === true);
  ok('robotics: two proofs with no ML-DSA key are refused', check(both, undefined).ok === false);
  ok('robotics: a cut ML-DSA proof is refused', check(JSON.stringify(cut), rule).ok === false);
  ok('robotics: the Ed25519 proof alone is refused by default', check(scopeCred, undefined).ok === false);
  ok('robotics: a builder with no ML-DSA key refuses to sign', refuses(() => core.roboticsBuildScope(
    Buffer.alloc(32, 8).toString('base64'),
    JSON.stringify({ issuerDid: roboDid, subjectDid: roboDid, maxForceN: 100, validFrom: '2026-01-01T00:00:00Z' }))));
}
const roboBinding = rd('../../test-vectors/robotics/binding_vector.json');
const qcase = roboBinding.cases.find((c) => c.name === 'two DIDs sharing one key count once');
const q2 = JSON.parse(core.roboticsVerifyActionAuthorization(JSON.stringify({
  approvals: qcase.approvals, actionId: qcase.actionId, robotDid: qcase.robotDid,
  approverKeys: qcase.keys, threshold: qcase.threshold, now: qcase.now,
}), CLASSIC));
ok('robotics: two approver DIDs sharing one key count once', q2.authorized === qcase.expect.authorized);

// Robotics parity vector: every Python-signed case through the WASM bindings.
const parity = rd('../../test-vectors/robotics/parity_vector.json');
const runParity = (c) => {
  const now = c.now ?? '2026-01-01T00:02:00Z';
  const J = (x) => JSON.stringify(x);
  switch (c.kind) {
    case 'odd_credential':
      return JSON.parse(core.roboticsVerifyOddCredential(J({ credential: c.credential, publicKeys: c.keys, robotDid: c.robotDid, trustedOperators: c.trustedOperators, now }), CLASSIC));
    case 'check_in_domain': {
      const r = JSON.parse(core.roboticsCheckInDomain(J({ domain: c.domain, observed: c.observed })));
      return { ok: r.ok, codes: r.reasons.map((x) => x.split(':')[0]) };
    }
    case 'odd_conformance': {
      const r = JSON.parse(core.roboticsVerifyOddConformance(J({ credential: c.credential, publicKeys: c.keys, domain: c.domain, now }), CLASSIC));
      return { ok: r.ok, inDomain: r.subject ? r.subject.inDomain : null };
    }
    case 'human_handover':
      return JSON.parse(core.roboticsVerifyHumanHandover(J({ credential: c.credential, publicKeys: c.keys, scope: c.scope, now }), CLASSIC));
    case 'handover_ack':
      return JSON.parse(core.roboticsVerifyHandoverAck(J({ credential: c.credential, publicKeys: c.keys, handover: c.handover, now }), CLASSIC));
    case 'validity_witness':
      return JSON.parse(core.roboticsVerifyValidityWitness(J({ witness: c.witness, signedRoot: c.signedRoot, publicKeys: c.keys, credentialId: c.credentialId, verifierEpoch: c.verifierEpoch, tier: c.tier, maxEpochGap: c.maxEpochGap, seenEpoch: c.seenEpoch, now: '2026-01-01T00:02:00Z' }), CLASSIC));
    case 'snapshot_freshness':
      return JSON.parse(core.roboticsEvaluateSnapshotFreshness(J({ tier: c.tier, credentialStatus: c.credentialStatus, snapshot: c.snapshot, credentialIssuer: c.credentialIssuer, publicKeys: c.keys, now }), CLASSIC));
    case 'status_check': {
      const p = { credential: c.credential, statusList: c.statusList, now };
      if (c.keys) p.publicKeys = c.keys;
      try { return { result: JSON.parse(core.roboticsCheckCredentialStatusSigned(J(p), CLASSIC)).result, error: false }; } catch { return { result: null, error: true }; }
    }
    case 'pq_mldsa_map': {
      const [did, x] = Object.entries(c.edKeys)[0];
      const ml = typeof c.mldsaKeys === 'string' ? c.mldsaKeys : J(c.mldsaKeys);
      return { ok: core.roboticsVerifyRobotCredential(J(c.credential), Buffer.from(x, 'base64url').toString('base64'), Buffer.from(ml).toString('base64'), did, now, true) };
    }
    case 'passport_issuer': {
      const r = JSON.parse(core.roboticsVerifyPassportSummary(J({ passport: c.credential, publicKeys: c.keys, now }), CLASSIC));
      return { ok: r.ok, issuer: r.summary ? r.summary.issuer : null };
    }
    case 'swarm_membership':
      return JSON.parse(core.roboticsVerifySwarmMembership(J({ credential: c.credential, publicKeys: c.keys, swarmId: c.swarmId, coordinatorDid: c.coordinatorDid, now }), CLASSIC));
    case 'collective_action':
      return JSON.parse(core.roboticsVerifyCollectiveAction(J({ credential: c.credential, publicKeys: c.keys, memberships: c.memberships, now }), CLASSIC));
    case 'control_chain': {
      const r = JSON.parse(core.roboticsVerifyControlChain(J({ handoffs: c.handoffs, publicKeys: c.keys, robotDid: c.robotDid, originController: c.originController, now }), CLASSIC));
      r.controllerAt = JSON.parse(core.roboticsControllerAt(J({ handoffs: c.handoffs, at: '2026-01-01T00:00:10Z' }))).controller;
      r.continuous = JSON.parse(core.roboticsCheckControlContinuity(J({ handoffs: c.handoffs }))).ok;
      return r;
    }
  }
  throw new Error(c.kind);
};
for (const c of parity.cases) {
  let got;
  try { got = runParity(c); } catch (e) { got = { threw: String(e) }; }
  const same = Object.entries(c.expect).every(([k, w]) => JSON.stringify(got[k] ?? null) === JSON.stringify(w));
  ok(`parity: ${c.name}`, same);
}

// Edge vector: every disconnected-edge, DTN and quorum-trust facade, called by
// name, returns the Python reference's result (signed credentials byte for byte).
const edge = rd('../../test-vectors/robotics/edge_vector.json');
const camel = (s) => s.replace(/_([a-z0-9])/g, (_, ch) => ch.toUpperCase());
const sameJ = (a, b, tol) => {
  if (typeof a === 'number' && typeof b === 'number') return Math.abs(a - b) <= tol * Math.max(Math.abs(a), Math.abs(b), 1);
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => sameJ(x, b[i], tol));
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    const ka = Object.keys(a), kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => k in b && sameJ(a[k], b[k], tol));
  }
  return a === b;
};
for (const c of edge.cases) {
  // JSON.parse reads 9.0 as 9, so JavaScript cannot carry an integral float to
  // the core; the Rust tests check that case (the core refuses it).
  if (c.jsonNumberGrammar) continue;
  const fn = core['robotics' + camel('_' + c.fn)];
  let got;
  try {
    const params = JSON.stringify(c.params.created || c.params.now ? c.params : { ...c.params, now: edge.now });
    got = JSON.parse(c.seed !== undefined
      ? fn(Buffer.alloc(32, c.seed).toString('base64'), params)
      : fn(params, CLASSIC)); // signed with the Ed25519 key alone: the opt-out
  } catch (e) { got = { threw: String(e) }; }
  const verdictOnly = c.fn === 'validate_safety_summary' || c.fn === 'verify_chain_against_head';
  // An `exact` case's number decides something: it must match to the last bit.
  ok(`edge: ${c.name}`, verdictOnly ? got && got.ok === c.expect.ok : sameJ(got, c.expect, c.exact ? 0 : edge.floatTolerance));
}

// The verifier decision, against the shared Python-generated vector.
const decisionVec = rd('../../test-vectors/verify-decision/vector.json');
let decisionBad = [];
for (const c of decisionVec.cases) {
  let got;
  try { got = JSON.parse(core.verifyDecision(JSON.stringify(c.request))); }
  catch (e) { got = { error: String(e.message || e) }; }
  const e = c.expect;
  const same = e.error === 'invalid_request'
    ? Boolean(got.error) && !got.error.includes('missing_mldsa_key')
    : e.error
    ? (got.error || '').includes(e.error)
    : got.valid === e.valid && got.reason === e.reason && got.cause === e.cause &&
      JSON.stringify(got.passport) === JSON.stringify(e.passport) &&
      JSON.stringify(got.replay) === JSON.stringify(e.replay);
  if (!same) decisionBad.push(c.name);
}
ok(`verifyDecision matches the reference on ${decisionVec.cases.length} cases` +
  (decisionBad.length ? ` (differs: ${decisionBad.join('; ')})` : ''), decisionBad.length === 0);
// Whole numbers in a signed document: refused outside the 64-bit range, with
// one message. The document goes in as text, so JavaScript changes no number.
const numbers = rd('../../test-vectors/exact-numbers/vector.json');
const numbersBad = numbers.cases.filter((c) => {
  let got;
  try {
    got = JSON.parse(core.proofRules(`{"op":"verify","publicKey":"${numbers.publicKeyB64}","document":${c.document}}`)).valid;
  } catch (e) { got = String(e.message || e); }
  return c.accepted ? got !== true : got !== c.message;
}).map((c) => c.name);
ok(`a signed document holds only exact whole numbers in ${numbers.cases.length} cases` +
  (numbersBad.length ? ` (differs: ${numbersBad.join('; ')})` : ''), numbersBad.length === 0);
const compatVec = rd('../../test-vectors/compat-4.3.0/vector.json');
const compatBad = compatVec.cases.filter((c) => {
  const got = JSON.parse(core.verifyDecision(JSON.stringify(c.request)));
  return got.valid !== c.expect.valid || got.reason !== c.expect.reason || got.cause !== c.expect.cause;
}).map((c) => c.name);
ok(`what 4.3.0 issued is accepted or refused as documented in ${compatVec.cases.length} cases` +
  (compatBad.length ? ` (differs: ${compatBad.join('; ')})` : ''), compatVec.cases.length >= 48 && compatBad.length === 0);
const webCase = decisionVec.cases.find((c) => c.name === 'chain from a did:web root, no document');
const plan = JSON.parse(core.verifyInputsNeeded(JSON.stringify({ ...webCase.request, phase: 'documents' })));
ok('verifyInputsNeeded names the did:web root to fetch', JSON.stringify(plan.dids) === '["did:web:grantor.example"]');
const tampered = decisionVec.cases.find((c) => c.name === 'tampered intent');
const statusPlan = JSON.parse(core.verifyInputsNeeded(JSON.stringify({ ...tampered.request, phase: 'statusLists' })));
ok('verifyInputsNeeded names no status list before the signature verifies', statusPlan.refusal === 'the signature does not verify');
const firstValid = decisionVec.cases.find((c) => c.expect.valid);
ok('replayIdentity matches the decision', JSON.stringify(JSON.parse(core.replayIdentity(JSON.stringify(
  { credential: firstValid.request.credential, now: firstValid.request.now })))) === JSON.stringify(firstValid.expect.replay));

// Issuance, against the shared Python-generated vector (one Ed25519 proof:
// byte for byte; a proof set: verified, the ML-DSA-44 signature is randomized).
const issueVec = rd('../../test-vectors/issuance/vector.json');
let issueBad = [];
for (const c of issueVec.cases) {
  // JavaScript writes 60.0 as 60, so a whole float cannot reach the core.
  if (c.name === 'validSeconds whole float is refused') continue;
  let got;
  try { got = { credential: JSON.parse(core.issueCredential(JSON.stringify(c.request))) }; }
  catch (e) { got = { error: String(e.message || e) }; }
  if (c.expect.error) { if (!(got.error || '').endsWith(c.expect.error)) issueBad.push(c.name); continue; }
  if (!got.credential) { issueBad.push(c.name); continue; }
  if (c.request.postQuantum) {
    const strip = (x) => { const y = JSON.parse(JSON.stringify(x)); y.proof.forEach((p) => { if (p.cryptosuite === 'mldsa44-jcs-2024') delete p.proofValue; }); return JSON.stringify(y); };
    if (strip(got.credential) !== strip(c.expect.credential)) issueBad.push(c.name);
  } else if (JSON.stringify(got.credential) !== JSON.stringify(c.expect.credential)) issueBad.push(c.name);
}
ok(`issueCredential matches the reference on ${issueVec.cases.length} cases` +
  (issueBad.length ? ` (differs: ${issueBad.join('; ')})` : ''), issueBad.length === 0);

const checkBad = issueVec.parentChecks.filter((c) =>
  JSON.stringify(JSON.parse(core.checkParentGrants(JSON.stringify(c.request)))) !== JSON.stringify(c.expect)).map((c) => c.name);
ok(`checkParentGrants matches the reference on ${issueVec.parentChecks.length} parents` +
  (checkBad.length ? ` (differs: ${checkBad.join('; ')})` : ''), checkBad.length === 0);

// Trusted roots come from the request only: there is no default-roots export.
ok('no defaultTrustedRoots export', core.defaultTrustedRoots === undefined);

// SLH-DSA-SHA2-128s (slhdsa128-jcs-2024), proof sets of every combination
// and the requireSuites setting, against the vectors the core wrote.
const slhVec = rd('../../test-vectors/slhdsa128-jcs-2024/vector.json');
const allVec = rd('../../test-vectors/proof-set/all-suites.json');
const issuerVec = rd('../../test-vectors/proof-set/issuer.json');
const requireVec = rd('../../test-vectors/require-suites/vector.json');
ok(`slhdsa128Verify matches ${slhVec.signatureCases.length} signature cases`, slhVec.signatureCases.every((c) =>
  JSON.parse(core.slhdsa128Verify(JSON.stringify({ publicKey: c.publicKey_b64, message: c.message_b64, signature: c.signature_b64 }))).valid === c.valid));
ok(`decodeMultikey matches ${slhVec.multikeyCases.length} SLH-DSA Multikey cases`, slhVec.multikeyCases.every((c) => {
  try { return (JSON.parse(core.decodeMultikey(c.multikey)).algorithm === 'SLH-DSA-SHA2-128s') === c.valid; } catch { return c.valid === false; }
}));
{
  const made = JSON.parse(core.generateSlhdsa128());
  const message = Buffer.from('hello').toString('base64');
  const signed = JSON.parse(core.slhdsa128Sign(JSON.stringify({ secretKey: made.secretKey, message })));
  const check = (m) => JSON.parse(core.slhdsa128Verify(JSON.stringify({ publicKey: made.publicKey, message: m, signature: signed.signature }))).valid;
  ok('SLH-DSA generate, sign, verify', check(message) === true && Buffer.from(signed.signature, 'base64').length === 7856);
  ok('SLH-DSA refuses another message', check(Buffer.from('hellp').toString('base64')) === false);
  ok('SLH-DSA public key from the secret key',
    JSON.parse(core.slhdsa128PublicKey(JSON.stringify({ secretKey: made.secretKey }))).publicKeyMultibase === made.publicKeyMultibase);
  const saved = JSON.parse(core.slhdsa128PublicKey(JSON.stringify({ secretKey: slhVec.keys.secretKey_b64 })));
  ok('the vector key pair belongs together', saved.publicKey === slhVec.keys.publicKey_b64 && saved.publicKeyMultibase === slhVec.keys.publicKeyMultibase);
}
const pqDecisionBad = [];
const runPqDecision = (name, request, expect) => {
  let got;
  try { got = JSON.parse(core.verifyDecision(JSON.stringify(request))); } catch (e) {
    const missing = String(e.message ?? e).includes('missing_mldsa_key');
    if (expect.error === undefined || missing !== (expect.error === 'missing_mldsa_key')) pqDecisionBad.push(name);
    return;
  }
  if (expect.error !== undefined || got.valid !== expect.valid || got.reason !== expect.reason) pqDecisionBad.push(name);
};
for (const c of slhVec.credentialCases) runPqDecision(c.name, c.request, c.expect);
for (const c of allVec.cases) runPqDecision(c.name, c.request, c.expect);
for (const c of requireVec.cases) runPqDecision(c.name, { ...c.request, credential: requireVec.credentials[c.credential] }, c.expect);
const pqDecisionCount = slhVec.credentialCases.length + allVec.cases.length + requireVec.cases.length;
ok(`verifyDecision matches the post-quantum suite vectors on ${pqDecisionCount} cases` +
  (pqDecisionBad.length ? ` (differs: ${pqDecisionBad.join('; ')})` : ''), pqDecisionBad.length === 0);
{
  const keyOf = (mk) => JSON.parse(core.decodeMultikey(mk)).raw_b64;
  const cred = JSON.stringify(allVec.credential);
  const [edK, mlK, slhK] = [keyOf(allVec.publicKey), keyOf(allVec.mldsaPublicKey), keyOf(allVec.slhdsa128PublicKey)];
  ok('verifyProofSet needs every key', core.verifyProofSet(cred, edK, mlK, slhK) === true &&
    core.verifyProofSet(cred, edK, mlK, undefined) === false && core.verifyProofSet(cred, edK, null, slhK) === false &&
    core.verifyDual(cred, edK, mlK) === false);
  // An array that is not a proof set is refused, whatever its good members
  // say: a member of another suite, the composite proof, no eddsa-jcs-2022
  // proof or two, two proofs of one suite.
  const own = allVec.credential.proof;
  let setBad = [];
  for (const c of allVec.setCases) {
    const proof = c.members.map((m) => own.find((p) => p.cryptosuite === m) ?? allVec.extraProofs[m]);
    const text = JSON.stringify({ ...allVec.credential, proof });
    const got = core.verifyProofSet(text, edK,
      c.keys.includes('mldsa44-jcs-2024') ? mlK : undefined,
      c.keys.includes('slhdsa128-jcs-2024') ? slhK : undefined);
    if (got !== c.valid || core.verifyDual(text, edK, mlK) !== c.dual) setBad.push(c.name);
  }
  // The positional verifier takes the SLH-DSA key as its last argument.
  const withKeys = (slhArg) => JSON.parse(core.verifyWithKeys(cred, edK, mlK, allVec.now, 30, '[]', false, slhArg));
  ok('verifyWithKeys takes the SLH-DSA key', withKeys(slhK).valid === true &&
    withKeys(undefined).proofValid === false && withKeys(null).proofValid === false);
  ok(`verifyProofSet set cases (${allVec.setCases.length})`, allVec.setCases.length >= 20 && setBad.length === 0);
  if (setBad.length) console.log('    ' + setBad.join('; '));
  // Who a proof speaks for: every signature in the file is a real one, and a
  // set verifies only when every proof in it names a key of the issuer. The
  // one-proof check answers for the signature and the key it is given.
  const issuerBad = [];
  const issuerKeys = [keyOf(issuerVec.publicKey), keyOf(issuerVec.mldsaPublicKey), keyOf(issuerVec.slhdsa128PublicKey)];
  for (const c of issuerVec.cases) {
    const text = JSON.stringify(c.credential);
    const got = core.verifyProofSet(text, issuerKeys[0],
      c.keys.includes('mldsa44-jcs-2024') ? issuerKeys[1] : undefined,
      c.keys.includes('slhdsa128-jcs-2024') ? issuerKeys[2] : undefined);
    if (got !== c.valid || core.verifyDual(text, issuerKeys[0], issuerKeys[1]) !== c.dual) issuerBad.push(c.name);
  }
  for (const c of issuerVec.singleCases) {
    if (core.verifyProof(JSON.stringify(c.credential), issuerKeys[0]) !== c.valid) issuerBad.push(c.name);
  }
  ok(`a proof set speaks for the issuer it names (${issuerVec.cases.length + issuerVec.singleCases.length} cases)`,
    issuerVec.cases.length >= 40 && issuerVec.singleCases.length >= 6 && issuerBad.length === 0);
  if (issuerBad.length) console.log('    ' + issuerBad.join('; '));
}

// Fleet chains, trusted root keys and recovery: the exports the C ABI and
// UniFFI give under the same names, against the shared flat vector.
const fleetNow = '2026-12-04T00:00:00Z';
const fleetBad = [];
for (const c of flat.fleet) {
  const roots = Object.fromEntries(Object.keys(c.trustedRoot).map((d) => [d, core.ed25519FromDidKey(d)]));
  const creds = JSON.stringify(c.credentials.map((x) => JSON.stringify(x)));
  const r = JSON.parse(core.verifyDelegatedChain(creds, JSON.stringify(roots), JSON.stringify({ nowIso: fleetNow, checkStatus: false, requirePostQuantum: false })));
  const want = c.expected === null ? null : `credential ${c.index}: ${c.expected}`;
  if (r.ok !== (want === null) || (want !== null && r.reason !== want)) fleetBad.push(`${c.name}: ${r.reason}`);
  const problem = JSON.parse(core.presentedChainProblem(creds));
  if (problem !== null && (want === null || problem.reason !== want)) fleetBad.push(`${c.name} (binding): ${problem.reason}`);
  if (!Array.isArray(JSON.parse(core.fleetRevocationCandidates(creds)))) fleetBad.push(`${c.name} (candidates)`);
}
ok(`verifyDelegatedChain and presentedChainProblem match all ${flat.fleet.length} fleet cases` +
  (fleetBad.length ? ` (${fleetBad.join('; ')})` : ''), fleetBad.length === 0);
ok('verifyDelegatedChain refuses a credential that is not a JSON object',
  JSON.parse(core.verifyDelegatedChain('["null"]', '{}', JSON.stringify({ nowIso: fleetNow }))).reason === 'credential 0 is not a JSON object');
ok('verifyDelegatedChain refuses a bad clock skew', refuses(() =>
  core.verifyDelegatedChain('[]', '{}', JSON.stringify({ nowIso: fleetNow, clockSkewSeconds: 500 }))));
ok('verifyDelegatedChain refuses a key that is not base64', refuses(() =>
  core.verifyDelegatedChain('[]', '{"did:key:x":"not base64!"}', JSON.stringify({ nowIso: fleetNow }))));
const vrk = JSON.parse(core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), pub, null, '2026-04-26T10:02:00Z', 30, '{}'));
ok('verifyWithKeys with a root key map refuses an Ed25519-only credential by default', vrk.valid === false && vrk.timeValid === true);
const vrkOptOut = JSON.parse(core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), pub, null, '2026-04-26T10:02:00Z', 30, '{}', false, null));
ok('verifyWithKeys with a root key map and no chain', vrkOptOut.valid === true);
const vrkWrong = JSON.parse(core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), core.ed25519FromDidKey(Object.keys(flat.fleet[0].trustedRoot)[0]), null, '2026-04-26T10:02:00Z', 30, '{}', false, null));
ok('verifyWithKeys with a root key map refuses another key', vrkWrong.valid === false);
ok('each call has one name: the old names are gone',
  ['sign', 'slhdsa128Generate', 'verifyWithRoots', 'verifyWithRootKeys'].every((name) => core[name] === undefined) &&
  typeof core.attachProof === 'function' && typeof core.generateSlhdsa128 === 'function');
ok('verifyWithKeys refuses a trusted root that is not a list or a key map',
  ['"did:web:a.example"', '7', 'null', '{"did:web:a.example": 7}', '["a", 7]', '{"a":"x","a":"y"}'].every((roots) =>
    refuses(() => core.verifyWithKeys(JSON.stringify(eddsa.signed_credential), pub, null, '2026-04-26T10:02:00Z', 30, roots, false, null))));
// The root paths take the ML-DSA keys and keep the default rule.
const ml = hybrid.mldsa.public_key_b64;
const rootRun = (roots, cred, mlKey, pq, grantMl) => JSON.parse(core.verifyWithKeys(cred, pub, mlKey, '2026-04-26T10:02:00Z', 30, roots, pq, null, grantMl));
for (const roots of ['[]', '{}']) {
  ok(`verifyWithKeys(${roots}) accepts a proof set with its ML-DSA key`, rootRun(roots, signedDual, ml, undefined).proofValid === true);
  ok(`verifyWithKeys(${roots}) refuses a proof set without its ML-DSA key`, rootRun(roots, signedDual, null, true).proofValid === false);
  ok(`verifyWithKeys(${roots}) takes the Ed25519-only opt-out`, rootRun(roots, JSON.stringify(eddsa.signed_credential), null, false).proofValid === true);
  ok(`verifyWithKeys(${roots}) refuses an Ed25519-only credential once its ML-DSA key is known`,
    rootRun(roots, JSON.stringify(eddsa.signed_credential), ml, false).proofValid === false);
  ok(`verifyWithKeys(${roots}) refuses a requirePostQuantum that is not true or false`,
    refuses(() => rootRun(roots, signedDual, ml, 'yes')));
  ok(`verifyWithKeys(${roots}) refuses grant keys that are not ML-DSA Multikeys`,
    refuses(() => rootRun(roots, signedDual, ml, true, '{"did:x":"zabc"}')));
}
const secretShares = core.recoverySplitSecret(Buffer.from('a secret of thirty-two bytes!!!!').toString('base64'), 2, 3);
const shareList = JSON.parse(secretShares);
ok('recovery split and combine', shareList.length === 3 &&
  core.recoveryCombineShares(JSON.stringify(shareList.slice(1))) === Buffer.from('a secret of thirty-two bytes!!!!').toString('base64'));
ok('recovery refuses one share', refuses(() => core.recoveryCombineShares(JSON.stringify(shareList.slice(0, 1)))));
ok('recovery refuses threshold 1 and 256 shares',
  refuses(() => core.recoverySplitSecret(seed, 1, 3)) && refuses(() => core.recoverySplitSecret(seed, 2, 256)));
const idShares = JSON.parse(core.recoverySplitIdentity(seed, 2, 3));
const recovered = JSON.parse(core.recoveryRecoverIdentity(JSON.stringify(idShares.slice(0, 2)), ''));
ok('recovery recovers the identity seed', recovered.seed === seed);

// Segmented verification of long logs and histories, against the shared vector.
const segVec = rd('../../test-vectors/robotics/segment_vector.json');
const segBad = [];
for (const c of segVec.cases) {
  const log = c.kind === 'log';
  let state = null;
  c.segments.forEach((seg, k) => {
    if (c.tamper && c.tamper.before === k && state) state = { ...state, ...c.tamper.set };
    const req = log ? { entries: seg } : { embodiments: seg };
    if (state) req.state = state;
    if (c.stateKey && (c.dropKeyBefore === undefined || k < c.dropKeyBefore)) req.stateKey = c.stateKey;
    const out = JSON.parse(core.roboticsCall(log ? 'verify_log_segment' : 'check_no_fork_segment', JSON.stringify(req)));
    const exp = c.expected[k];
    const fields = ['ok', 'reason', ...(log ? [] : ['conflict'])];
    if (fields.some((f) => JSON.stringify(out[f]) !== JSON.stringify(exp[f]))) segBad.push(`${c.name} #${k}`);
    if ('state' in exp) {
      if (out.state !== null) segBad.push(`${c.name} #${k} state`);
    } else if ((log ? ['nextSeq', 'lastHash', 'check'] : ['count', 'digest', 'check']).some((f) => out.state[f] !== exp[f])) {
      segBad.push(`${c.name} #${k} state`);
    }
    state = out.state;
  });
  if (c.finish) {
    const req = { state, head: c.finish.head, count: c.finish.count, ...(c.stateKey ? { stateKey: c.stateKey } : {}) };
    if (core.roboticsCall('finish_log_segments', JSON.stringify(req)) !== JSON.stringify(c.finish.expected)) segBad.push(`${c.name} finish`);
  }
}
ok(`segment vector holds on ${segVec.cases.length} cases` + (segBad.length ? ` (differs: ${segBad.join('; ')})` : ''), segBad.length === 0);

// The host's log limits: raised below the WASM ceiling, refused above it with the reason.
const many = JSON.stringify({ entries: new Array(1_000_001).fill(0) });
let refused = '';
try { core.roboticsCall('verify_safety_log', many); } catch (e) { refused = String(e.message ?? e); }
ok('default log limit refuses 1,000,001 items', refused.includes('more than 1000000 items'));
ok('raised log limit reads 1,000,001 items',
  JSON.parse(core.roboticsCallLimited('verify_safety_log', many, 0, 2_000_000)).reason === 'entry 0 is not an object');
let wasmCeiling = '';
try { core.roboticsCallLimited('verify_safety_log', '{"entries":[]}', 1024 * 1024 * 1024, 0); } catch (e) { wasmCeiling = String(e.message ?? e); }
ok('WASM refuses limits above its ceiling and says why', wasmCeiling.includes('WASM ceiling of 268435456 bytes') && wasmCeiling.includes('4 GiB'));

// The rule entries the SDKs call (status list encoding, proofs, time, root
// of trust), against the shared vectors.
{
  const sl = rd('../../test-vectors/bitstring-status-list/vector.json');
  const bits = new Uint8Array(sl.bitstring_length_bits / 8);
  for (const i of sl.revoked_indices) bits[i >> 3] |= 1 << (7 - (i % 8));
  const enc = JSON.parse(core.statusListRules(JSON.stringify({ op: 'encode', bits: Buffer.from(bits).toString('base64') })));
  ok('statusListRules encode writes the vector\'s encodedList byte for byte', enc.encodedList === sl.expected_encoded_list);
  const di = rd('../../test-vectors/data-integrity-eddsa-jcs-2022/vector.json');
  const v = JSON.parse(core.proofRules(JSON.stringify({ op: 'verify', document: di.signed_credential, publicKey: di.ed25519.public_key_b64 })));
  ok('proofRules verifies the eddsa-jcs-2022 vector', v.valid === true);
  const tampered = { ...di.signed_credential, extra: 1 };
  ok('proofRules refuses a tampered credential',
    JSON.parse(core.proofRules(JSON.stringify({ op: 'verify', document: tampered, publicKey: di.ed25519.public_key_b64 }))).valid === false);
  const tv = rd('../../test-vectors/time/vector.json');
  let timeBad = 0;
  for (const c of tv.parse) {
    let got;
    try { got = JSON.parse(core.timeRules(JSON.stringify({ op: 'parse', value: c.input }))); } catch { got = null; }
    if ((got !== null) !== c.valid || (got && got.epochSeconds !== c.epoch_seconds)) timeBad++;
  }
  ok(`timeRules parse matches ${tv.parse.length} time vector cases`, timeBad === 0);
  const rot = rd('../../test-vectors/root-of-trust/vector.json');
  const req = { op: 'verifyChain', identity: rot.agentIdentity, recognized: rot.recognizedIssuer,
    trustedRoot: rot.trustedRoot, root: rot.rootOfTrust, now: '2026-07-01T00:00:00Z', keys: [],
    requirePostQuantum: false }; // the vector's chain is Ed25519 only
  let answer;
  for (let i = 0; i < 6; i++) {
    answer = JSON.parse(core.rootOfTrustRules(JSON.stringify(req)));
    if (!answer.ask) break;
    const did = answer.ask.did;
    const pk = JSON.parse(core.proofRules(JSON.stringify({ op: 'multikeyDecode', multikey: did.slice('did:key:'.length) }))).publicKey;
    req.keys.push({ did, vm: answer.ask.vm, publicKey: pk });
  }
  ok('rootOfTrustRules walks the root-of-trust vector with host keys', answer.result && answer.result.ok === true);
}

// The policy and the guard: a bad request is an error or a refusal, never a yes.
{
  const saysYes = (v) => v !== null && typeof v === 'object' && Object.entries(v).some(
    ([name, member]) => ((name === 'allow' || name === 'allowed') && member !== false) || saysYes(member));
  const policy = JSON.stringify({
    version: 1, target: 'files', trust: { allowAnyIssuer: true },
    rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
  });
  const step = (change) => JSON.stringify({
    fn: 'step', policy, credential: 'not a credential',
    call: { action: 'read', target: 'files', resource: 'a/b', consume: true },
    now: '2026-12-24T10:00:00Z', revokedList: null, can: [], answers: {}, ...change,
  });
  const check = (text) => JSON.stringify({
    fn: 'check', policy: text, did: 'did:web:a.example', action: 'read', target: 'files', resource: 'a/b', chain: [],
  });
  const unread = ['', 'null', 'true', '{}', '{"fn":"no such rule"}', '{"fn":"step","fn":"reasons"}', '{"allowed":true}'];
  const wrong = [];
  const ask = (name, rule, request, mustThrow) => {
    let answer;
    try { answer = rule(request); } catch { return; }
    if (mustThrow || saysYes(JSON.parse(answer))) wrong.push(`${name} ${request}`);
  };
  for (const request of unread) {
    ask('policyRules', core.policyRules, request, true);
    ask('guardRules', core.guardRules, request, true);
  }
  for (const text of [null, '', '{', '{"version":1}']) ask('policyRules', core.policyRules, check(text), false);
  for (const change of [{}, { credential: null }, { policy: null }, { call: {} }, { now: null }, { allowed: true }]) {
    ask('guardRules', core.guardRules, step(change), false);
  }
  ok(`policyRules and guardRules never say yes by mistake ${wrong.join('; ')}`.trim(), wrong.length === 0);
}

// Refusal help: fixed text from the shared table, shared cases for every language.
{
  const cases = rd('../../test-vectors/refusal-help/cases.json');
  let bad = 0;
  let badCodes = 0;
  for (const r of cases.reasons) {
    // A reason that is not text has no help; JavaScript callers check the type first.
    const got = typeof r.reason === 'string'
      ? core.helpFor(r.reason, typeof r.detail === 'string' ? r.detail : undefined)
      : undefined;
    if ((got === undefined ? null : got) !== r.help) bad++;
    const code = typeof r.reason === 'string'
      ? core.codeFor(r.reason, typeof r.detail === 'string' ? r.detail : undefined)
      : undefined;
    if ((code === undefined ? null : code) !== r.code) badCodes++;
  }
  for (const m of cases.messages) {
    const text = typeof m.message === 'string' ? m.message : '';
    if (core.helpForMessage(text, Number.isInteger(m.exit) ? m.exit : undefined) !== m.help) bad++;
  }
  ok('helpFor and helpForMessage match the shared refusal-help cases', bad === 0 && cases.reasons.length > 0);
  ok('unknown reason has no help', core.helpFor('no such reason anywhere') === undefined);
  ok('codeFor matches the shared refusal-help cases', badCodes === 0);
  ok('unknown reason has no code', core.codeFor('no such reason anywhere') === undefined);

  // A refused chain names its code, and a verified one has none.
  const chains = rd('../../test-vectors/refusal-help/fleet-codes.json').cases;
  let badChains = 0;
  for (const c of chains) {
    const roots = {};
    for (const [did, multikey] of Object.entries(c.trustedRoot)) {
      roots[did] = JSON.parse(core.proofRules(JSON.stringify({ op: 'multikeyDecode', multikey }))).publicKey;
    }
    const got = JSON.parse(core.verifyDelegatedChain(
      JSON.stringify(c.credentials.map((x) => JSON.stringify(x))),
      JSON.stringify(roots),
      JSON.stringify({ nowIso: '2026-11-10T12:00:00Z', revoked: c.revoked ?? [], requirePostQuantum: false })
    ));
    // The WASM build runs the Rust core, so a case with coreReason and
    // coreCode expects the core's answer.
    const [reason, code] = 'coreReason' in c ? [c.coreReason, c.coreCode] : [c.reason, c.code];
    if (got.ok !== false || got.reason !== reason || (got.code ?? null) !== code) badChains++;
  }
  ok('verifyDelegatedChain matches the shared fleet codes', badChains === 0 && chains.length > 0);
}

// Replica identities: each running copy of an agent gets a DID of its own,
// under a grant from the parent that it may act under and never hand on.
{
  const parent = { did: core.didKeyFromEd25519(pub), seed };
  const copies = [0, 1, 2].map(() => JSON.parse(core.generateEd25519()));
  const now = '2026-12-27T10:00:00Z';
  const grantFor = (copy, extra = {}) => JSON.parse(core.issueReplicaGrant(JSON.stringify({
    issuer: parent.did, ed25519Seed: parent.seed, replica: copy.did_key,
    action: 'read', target: 'crm', resource: 'customers', now, postQuantum: false, ...extra })));
  const grants = copies.map((c) => grantFor(c));
  const intent = grants[0].credentialSubject?.intent ?? grants[0].credentialSubject;
  ok('a replica grant names the copy and its parent',
    JSON.stringify(grants[0]).includes(`"replicaOf":"${parent.did}"`) &&
    JSON.stringify(grants[0]).includes(`"delegatee":"${copies[0].did_key}"`) && intent !== undefined);
  const signAs = (copy, grant, what) => JSON.parse(core.issueCredential(JSON.stringify({
    issuer: copy.did_key, ed25519Seed: copy.seed_b64, intent: what, now, parentCredential: grant })));
  const read42 = { action: 'read', target: 'crm', resource: 'customers/42' };
  const decide = (cred, revokedList) => JSON.parse(core.verifyDecision(JSON.stringify({
    credential: cred, now, clockSkewSeconds: 30, checkStatus: false, trustedRoot: [parent.did],
    requirePostQuantum: false, // the copies here sign with Ed25519 alone
    ...(revokedList && { revokedList }) })));
  ok('every copy acts under its own grant',
    copies.every((c, i) => decide(signAs(c, grants[i], read42)).valid === true));
  const refusal = (f) => { try { f(); return null; } catch (e) { return String(e.message ?? e); } };
  ok('a copy cannot do more than its parent gave',
    /non-expansion/.test(refusal(() => signAs(copies[0], grants[0], { ...read42, action: 'delete' })) ?? ''));
  const helper = JSON.parse(core.generateEd25519());
  ok('a copy cannot hand its permission on',
    /replica_chain_too_long/.test(refusal(() => signAs(copies[0], grants[0],
      { action: 'read', target: 'crm', resource: 'customers', delegatee: helper.did_key })) ?? ''));
  const list = JSON.stringify({ version: 1, revoked: [{ did: copies[1].did_key, at: now }] });
  ok('one copy is cut off alone',
    decide(signAs(copies[1], grants[1], read42), list).valid === false &&
    decide(signAs(copies[0], grants[0], read42), list).valid === true &&
    decide(signAs(copies[2], grants[2], read42), list).valid === true);
  ok('a replica grant lasts one day unless told',
    Date.parse(grants[0].validUntil ?? grants[0].expirationDate) - Date.parse(now) === 86400 * 1000);
  ok('a copy needs a DID of its own',
    /own/.test(refusal(() => core.issueReplicaGrant(JSON.stringify({ issuer: parent.did,
      ed25519Seed: parent.seed, replica: parent.did, action: 'read', target: 'crm', resource: 'customers', now }))) ?? ''));
  // By default both signatures, so the default check allows the copy.
  const keep = (kp) => ({ postQuantum: true, mldsaSecretKey: kp.secret_b64, mldsaPublicKey: kp.public_b64 });
  const parentPq = JSON.parse(core.generateMldsa()), copyPq = JSON.parse(core.generateMldsa());
  const both = JSON.parse(core.issueReplicaGrant(JSON.stringify({ issuer: parent.did, ed25519Seed: parent.seed,
    mldsaSecretKey: parentPq.secret_b64, mldsaPublicKey: parentPq.public_b64,
    replica: copies[0].did_key, action: 'read', target: 'crm', resource: 'customers', now })));
  const mldsaKeys = { [parent.did]: core.encodeMldsaMultikey(parentPq.public_b64),
    [copies[0].did_key]: core.encodeMldsaMultikey(copyPq.public_b64) };
  const callUnder = (grant) => JSON.parse(core.issueCredential(JSON.stringify({ issuer: copies[0].did_key,
    ed25519Seed: copies[0].seed_b64, ...keep(copyPq), intent: read42, now, parentCredential: grant, mldsaKeys })));
  const byDefault = (cred) => JSON.parse(core.verifyDecision(JSON.stringify({ credential: cred, now,
    clockSkewSeconds: 30, checkStatus: false, trustedRoot: [parent.did], mldsaKeys })));
  ok('a replica grant carries both signatures by default', Array.isArray(both.proof) && both.proof.length === 2);
  ok('the default check allows a copy under it', byDefault(callUnder(both)).valid === true);
  ok('a grant with one signature is refused when the parent has an ML-DSA key',
    /delegation_signature_invalid/.test(refusal(() => callUnder(grants[0])) ?? ''));
  const unaware = JSON.parse(core.issueCredential(JSON.stringify({ issuer: copies[0].did_key,
    ed25519Seed: copies[0].seed_b64, ...keep(copyPq), intent: read42, now, parentCredential: grants[0] })));
  const oneSignature = byDefault(unaware);
  ok('the default check refuses a grant with one signature',
    oneSignature.valid === false && JSON.stringify(oneSignature).includes('delegation_signature_invalid'));
  ok('a replica grant asks for the ML-DSA key',
    /both keys/.test(refusal(() => grantFor(copies[0], { postQuantum: true })) ?? '') &&
    /both keys/.test(refusal(() => grantFor(copies[0], { postQuantum: undefined })) ?? '') &&
    /both keys/.test(refusal(() => grantFor(copies[0], { ...keep(parentPq), mldsaSecretKey: undefined })) ?? '') &&
    /both keys/.test(refusal(() => grantFor(copies[0], { ...keep(parentPq), mldsaPublicKey: undefined })) ?? '') &&
    ['no', null, 0].every((v) => /true or false/.test(refusal(() => grantFor(copies[0], { postQuantum: v })) ?? '')));
  ok('a replica grant refuses two halves of different ML-DSA keys',
    refusal(() => grantFor(copies[0], { ...keep(parentPq), mldsaPublicKey: copyPq.public_b64 })) !== null);
  ok('a replica grant with a null validSeconds lasts one day',
    grantFor(copies[0], { validSeconds: null }).validUntil === '2026-12-28T10:00:00Z');
  const misplaced = refusal(() => grantFor(copies[0], { [parent.seed]: 'x' })) ?? '';
  ok('a refusal does not repeat an unknown member', /takes only these/.test(misplaced) &&
    !misplaced.includes(parent.seed.slice(0, 12)));
  ok('a replica grant takes no other member',
    refusal(() => grantFor(copies[0], { parentCredential: grants[1] })) !== null &&
    refusal(() => grantFor(copies[0], { intent: { action: 'everything' } })) !== null);
}

// Pacing: every case of test-vectors/pacing/<part>.json through limitsRules,
// compared with Python's answer. A sealed concern is new each time, so it is
// opened again instead of compared. Each request goes in as the file's own
// text: JavaScript reads 5.0 as 5, and the cases tell those two apart.
{
  const space = (t, i) => { while (' \t\n\r'.includes(t[i])) i++; return i; };
  // The end of the JSON value that starts at i.
  const end = (t, i) => {
    if (t[i] === '"') { i++; while (t[i] !== '"') i += t[i] === '\\' ? 2 : 1; return i + 1; }
    if (t[i] === '{' || t[i] === '[') {
      const close = t[i] === '{' ? '}' : ']';
      i = space(t, i + 1);
      while (t[i] !== close) {
        if (close === '}') { i = space(t, end(t, i)); i = space(t, i + 1); }
        i = space(t, end(t, i));
        if (t[i] === ',') i = space(t, i + 1);
      }
      return i + 1;
    }
    while (i < t.length && !',}] \t\n\r'.includes(t[i])) i++;
    return i;
  };
  // The text of each member of the object at i.
  const members = (t, i) => {
    const out = {};
    i = space(t, i + 1);
    while (t[i] !== '}') {
      const keyEnd = end(t, i), key = JSON.parse(t.slice(i, keyEnd));
      const at = space(t, space(t, keyEnd) + 1), stop = end(t, at);
      out[key] = t.slice(at, stop);
      i = space(t, stop);
      if (t[i] === ',') i = space(t, i + 1);
    }
    return out;
  };
  const items = (t) => {
    const out = [];
    let i = space(t, 1);
    while (t[i] !== ']') {
      const stop = end(t, i);
      out.push(t.slice(i, stop));
      i = space(t, stop);
      if (t[i] === ',') i = space(t, i + 1);
    }
    return out;
  };
  // Some cases nest deeper than the core's JSON reader allows, so the two
  // answers are compared here, member by member.
  const same = (a, b) => {
    if (a === b) return true;
    if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
    if (Array.isArray(a) !== Array.isArray(b)) return false;
    const ka = Object.keys(a), kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => Object.hasOwn(b, k) && same(a[k], b[k]));
  };
  const parts = ['ordering', 'restraint', 'custody', 'oversight', 'prereg', 'redline',
    'recursion', 'disclosure', 'dissent', 'fuse', 'post_quantum', 'released_5_0_0'];
  for (const part of parts) {
    const text = readFileSync(new URL(`../../test-vectors/pacing/${part}.json`, import.meta.url), 'utf8');
    const file = JSON.parse(text);
    const requests = items(members(text, space(text, 0)).cases).map((c) => members(c, 0).request);
    const wrong = [];
    for (const [n, c] of file.cases.entries()) {
      let answer = null, error = null;
      try { answer = JSON.parse(core.limitsRules(requests[n])); }
      catch (e) { error = String(e.message ?? e); }
      if (c.error !== undefined) {
        if (error === null || (typeof c.error === 'string' && !error.includes(c.error))) wrong.push(c.name);
        continue;
      }
      if (error !== null) { wrong.push(`${c.name}: ${error}`); continue; }
      let expected = c.answer;
      if (c.opens) {
        const opened = JSON.parse(core.limitsRules(JSON.stringify({ fn: 'pacing.dissent.unsealConcern',
          sealed: answer.sealed, escrowPrivateKey: file.escrowPrivateKey })));
        if (!same(opened.concern, c.opens)) wrong.push(`${c.name}: opens`);
        const drop = ({ sealed, entryDigest, ...rest }) => rest;
        answer = drop(answer); expected = drop(expected);
      }
      if (!same(answer, expected)) wrong.push(c.name);
    }
    ok(`pacing.${part}: ${file.cases.length} cases give Python's answer` +
      (wrong.length ? ` (wrong: ${wrong.slice(0, 3).join(' | ')})` : ''), wrong.length === 0);
  }
}

// Job cards: the suggester, the card text and the counter give the bytes in
// the shared vectors (test-vectors/job), as Python and Rust do.
{
  const job = (fn, request = {}) => JSON.parse(core.jobRules(JSON.stringify({ fn, ...request })));
  const suggest = rd('../../test-vectors/job/suggest.json');
  ok('job: the suggester gives every card in the vector',
    suggest.cases.every((c) => {
      const got = job('job.suggest', c.request);
      return core.canonicalize(JSON.stringify(got.body)) === core.canonicalize(JSON.stringify(c.body)) &&
        job('job.toText', { body: c.body }).text === c.text;
    }));
  const wire = rd('../../test-vectors/job/wire.json');
  ok('job: the call resource is the one in the vector',
    wire.callResource.every((c) => job('job.callResource', { cardId: c.cardId, arguments: c.arguments }).resource === c.resource));
  const counter = rd('../../test-vectors/job/counter.json');
  const family = job('job.family', { members: counter.end.members });
  ok('job: the family is the one in the vector',
    core.canonicalize(JSON.stringify(family)) === core.canonicalize(JSON.stringify(counter.end.family)));
  const full = counter.steps.find((s) => s.taken.answer === 'full');
  ok('job: a full line says so in plain words',
    /Stopped: 20 of 20 customers used/.test(job('job.answer', { check: full.check, taken: full.taken }).detail));
}

console.log(`\nTOTAL: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
