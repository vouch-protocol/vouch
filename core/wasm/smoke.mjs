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
const vr = JSON.parse(core.verify(JSON.stringify(eddsa.signed_credential), pub, '2026-04-26T10:02:00Z', 30));
ok('verify within window', vr.valid === true);

// Dual proof (ML-DSA keys from the hybrid vector, no RNG)
const signedDual = core.signDual(JSON.stringify(eddsa.unsigned_credential), seed,
  hybrid.mldsa44.secret_key_b64, hybrid.mldsa44.public_key_b64,
  eddsa.verificationMethod, eddsa.verificationMethod.replace('#key-1', '#key-2'), eddsa.created);
ok('dual proof is an array', Array.isArray(JSON.parse(signedDual).proof));
ok('verifies dual proof', core.verifyDual(signedDual, pub, hybrid.mldsa44.public_key_b64) === true);

// Composite verify of the shared hybrid credential end-to-end
ok('verifies shared composite credential',
  core.verifyComposite(JSON.stringify(hybrid.signed_credential), hybrid.ed25519.public_key_b64, hybrid.mldsa44.public_key_b64) === true);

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
  const v = JSON.parse(core.evaluateAuthorityFreshness(
    c.tier, c.voucher_epoch, c.last_seen_epoch, c.current_status, c.live_cosign_ok));
  if (v.allow !== c.expected_allow) freshnessFailures++;
  if (c.expected_reason !== undefined && v.reason !== c.expected_reason) freshnessFailures++;
}
ok(`authority freshness matches all ${authority.freshness.cases.length} shared cases`, freshnessFailures === 0);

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
for (const c of intent.cases) {
  const cj = JSON.stringify(c.credential);
  ok(`intent-recheck signature verifies: ${c.name}`, core.verifyProof(cj, intentPubB64) === true);
  const reason = core.reasoningRecheckIntentFreshness(cj, c.tier, c.last_pulse, c.now, intent.clock_skew_seconds, escrowPubB64) ?? null;
  ok(`intent-recheck verdict matches: ${c.name}`, reason === c.expected_reason);
  const check = core.reasoningCheckReasonedActionAt(cj, intentPubB64, escrowPubB64, false, c.now, intent.clock_skew_seconds) ?? null;
  ok(`intent-recheck action check matches: ${c.name}`, check === (c.expected_check_reason ?? null));
}
// Execution-time reseal produces an accepted fresh seal in a later interval.
const irSeed = Buffer.from(new Uint8Array(32).fill(7)).toString('base64');
const irIntent = JSON.stringify({ action: 'transfer_funds', target: 'account:9911', resource: 'https://bank.example/v1/xfer' });
const irHash = core.reasoningArtifactDigest(JSON.stringify({ text: 'please move $500 to savings' }));
const irAnchors = JSON.stringify([{ type: 'user_message', claim: 'user asked', ref: 'urn:msg:42', evidenceHash: irHash }]);
const resealed = core.reasoningResealIntent(irSeed, 'did:web:agent.example', 'did:web:agent.example#key-1', irIntent, irAnchors, 3, '2026-08-02T10:05:00Z', 'urn:uuid:aaaa', true);
ok('intent-recheck reseal signature verifies', core.verifyProof(resealed, intentPubB64) === true);
ok('intent-recheck reseal is a valid action', (core.reasoningCheckReasonedAction(resealed, intentPubB64, null, false) ?? null) === null);
ok('intent-recheck high tier needs a witnessed seal',
  core.reasoningRecheckIntentFreshness(resealed, 3, '2026-08-02T10:05:00Z', '2026-08-02T10:05:00Z', 30, null) === 'intent_seal_missing:tier=3');

// Trusted roots: a credential without a chain needs none; the strict status check.
const vrr = JSON.parse(core.verifyWithRoots(JSON.stringify(eddsa.signed_credential), pub, '2026-04-26T10:02:00Z', 30, '[]'));
ok('verifyWithRoots without a chain', vrr.valid === true && vrr.chainValid === true);
const vk = JSON.parse(core.verifyWithKeys(JSON.stringify(hybrid.signed_credential), hybrid.ed25519.public_key_b64, hybrid.mldsa44.public_key_b64, '2026-04-26T10:02:00Z', 30, '[]', false));
ok('verifyWithKeys keeps the composite profile', vk.valid === true);
const vkd = JSON.parse(core.verifyWithKeys(signedDual, pub, hybrid.mldsa44.public_key_b64, '2026-04-26T10:02:00Z', 30, '[]', true));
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
ok('verify takes skew 30', JSON.parse(core.verify(plainCred, pub, '2026-04-26T10:02:00Z', 30)).valid === true);
for (const pq of ['false', 0, 1, null]) {
  ok(`verifyWithKeys refuses requirePostQuantum ${JSON.stringify(pq)}`,
    refuses(() => core.verifyWithKeys(plainCred, pub, null, '2026-04-26T10:02:00Z', 30, '[]', pq)));
}
ok('replayKey is 64 hex characters', /^[0-9a-f]{64}$/.test(core.replayKey('did:web:a.example', 'z3abc')));
// Trusted roots read like the reference: a bare domain means its did:web, and
// an IP literal names nobody (refused as a root).
ok('verifyWithRoots refuses an IP literal root',
  refuses(() => core.verifyWithRoots(plainCred, pub, '2026-04-26T10:02:00Z', 30, '["127.0.0.1"]')));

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
  const r = JSON.parse(core.verifyWithRoots(JSON.stringify(c.credential), issuerKey, c.now, 30, JSON.stringify(c.trustedRoots)));
  if ((r.chainReason ?? null) !== c.expected || r.valid !== (c.expected === null)) {
    flatFailures++;
    console.log(`    flat case ${c.name}: got ${r.chainReason}, want ${c.expected}`);
  }
}
ok(`verifyWithRoots matches all ${flat.cases.length} flat chain cases`, flatFailures === 0);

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
const webvhCredential = JSON.parse(core.sign(JSON.stringify({
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'],
  id: 'urn:uuid:00000000-0000-4000-8000-000000000003',
  type: ['VerifiableCredential', 'VouchCredential'],
  issuer: webvhCreate.did,
  validFrom: '2026-11-29T23:59:00Z',
  validUntil: '2026-11-30T00:04:00Z',
  credentialSubject: { id: webvhCreate.did, vouchVersion: '1.0', intent: { action: 'read', target: 't', resource: 'r' } },
}), seed100, `${webvhCreate.did}#key-1`, '2026-11-30T00:00:00Z'));
const webvhVerify = (log) => JSON.parse(core.verifyWithDidWebvhLog(JSON.stringify({
  credential: webvhCredential, issuerLog: log, now: '2026-11-30T00:00:00Z', trustedRoots: [],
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
const earlyCredential = JSON.parse(core.sign(JSON.stringify({
  ...webvhCredential, proof: undefined, validFrom: '2025-05-31T23:59:00Z', validUntil: '2025-06-01T00:04:00Z',
}), seed100, `${webvhCreate.did}#key-1`, '2025-06-01T00:00:00Z'));
const earlyVerify = (extra) => JSON.parse(core.verifyWithDidWebvhLog(JSON.stringify({
  credential: earlyCredential, issuerLog: webvhCreate.log, now: '2025-06-01T00:00:00Z', ...extra,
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
const webvhGrant = JSON.parse(core.sign(JSON.stringify({
  '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiableCredential', 'VouchCredential'],
  issuer: webvhCreate.did, validFrom: '2026-04-26T09:00:00Z', validUntil: '2026-04-26T12:00:00Z',
  credentialSubject: { id: webvhCreate.did, vouchVersion: '1.0', intent: { action: 'read', target: 't', resource: 'https://x/a', delegatee: leafDid } },
}), seed100, `${webvhCreate.did}#key-1`, '2026-04-26T09:00:00Z'));
const chainedLeaf = core.sign(JSON.stringify({
  '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiableCredential', 'VouchCredential'],
  issuer: leafDid, validFrom: '2026-04-26T10:00:00Z', validUntil: '2026-04-26T10:05:00Z',
  credentialSubject: { id: leafDid, vouchVersion: '1.0', intent: { action: 'read', target: 't', resource: 'https://x/a/b' },
    delegationChain: [{ issuer: webvhCreate.did, subject: leafDid, parentCredential: webvhGrant }] },
}), seed, `${leafDid}#${leafDid.slice('did:key:'.length)}`, '2026-04-26T10:00:00Z');
const general = (extra) => JSON.parse(core.verifyCredentialRequest(JSON.stringify({
  credential: JSON.parse(chainedLeaf), publicKey: pub, now: '2026-04-26T10:01:00Z', clockSkewSeconds: 30, ...extra,
})));
const fromLog = general({ trustedRoots: [webvhCreate.did], grantLogs: { [webvhCreate.did]: webvhCreate.log } });
ok('verifyCredentialRequest takes a did:webvh grant issuer\'s key from its log',
  fromLog.valid === true && fromLog.grantVersionIds[webvhCreate.did] === webvhCreate.expected.latestVersionId);
ok('verifyCredentialRequest: no log, no key',
  general({ trustedRoots: [webvhCreate.did] }).chainReason === 'delegation_issuer_key_unresolved');
const root100 = JSON.parse(core.decodeMultikey(JSON.parse(webvhCreate.log.trim()).state.verificationMethod[0].publicKeyMultibase)).raw_b64;
ok('verifyCredentialRequest: a grant key never makes a trusted root',
  root100 !== undefined && general({ trustedRoots: [], grantKeys: { [webvhCreate.did]: root100 } }).chainReason === 'untrusted_principal'
  && general({ trustedRoots: [webvhCreate.did], grantKeys: { [webvhCreate.did]: root100 } }).valid === true);
ok('verifyCredentialRequest throws on a malformed request', refuses(() => core.verifyCredentialRequest('{}')));

console.log(`\nTOTAL: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
