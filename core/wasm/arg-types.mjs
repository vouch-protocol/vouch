// Argument types for core-wasm: every flag and whole number that decides a
// check's outcome takes only a real boolean or a real whole number, as the
// native SDKs do. A string, an empty array, NaN or a number out of range is
// refused with the native SDK's words, never coerced into another value.
// Run after a build: `node arg-types.mjs`.
import init, * as core from './pkg/vouch_core_wasm.js';
import { readFileSync } from 'fs';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;

await init({ module_or_path: readFileSync(new URL('./pkg/vouch_core_wasm_bg.wasm', import.meta.url)) });

let pass = 0, fail = 0;
const ok = (name, cond) => { console.log(`  ${cond ? 'PASS' : 'FAIL'}  ${name}`); cond ? pass++ : fail++; };
const rd = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url)));
const errorOf = (f) => { try { f(); return null; } catch (e) { return String(e?.message ?? e); } };
// Every junk value is refused, each with exactly the expected words.
const allRefused = (values, call, words) => values.every((v) => {
  const e = errorOf(() => call(v));
  if (e !== words) console.log('    got', JSON.stringify(v), '->', e);
  return e === words;
});

// 1 and 4. evaluateAuthorityFreshness: the co-sign and the two epochs.
{
  const fresh = (pass_, seen, cosign) =>
    JSON.parse(core.evaluateAuthorityFreshness('critical', pass_, seen, null, cosign));
  ok('freshness: a real co-sign still allows a critical action', fresh(9, 9, true).allow === true);
  ok('freshness: false and null still refuse a critical action',
    fresh(9, 9, false).allow === false && fresh(9, 9, null).allow === false && fresh(9, 9, undefined).allow === false);
  ok('freshness: liveCosignOk that is not a boolean is refused',
    allRefused(['false', 'no', 'true', {}, [], 0, 1, NaN], (v) => fresh(9, 9, v), 'liveCosignOk must be true, false or null'));
  const epochWords = (name) => `${name} must be a whole number from 0 to 2^53-1`;
  const junkEpochs = ['', '9', [], [9], false, true, {}, NaN, 2 ** 53, -1, 1.5];
  ok('freshness: livePassEpoch that is not a whole number is refused',
    allRefused(junkEpochs, (v) => fresh(v, 9, true), epochWords('livePassEpoch')));
  ok('freshness: lastSeenEpoch that is not a whole number is refused',
    allRefused(junkEpochs, (v) => fresh(9, v, true), epochWords('lastSeenEpoch')));
  ok('freshness: null epochs still mean unknown',
    typeof fresh(null, null, null).allow === 'boolean' && typeof fresh(undefined, undefined, null).allow === 'boolean');
  ok('freshness: 0 and 2^53-1 are still whole epochs',
    typeof fresh(0, 0, true).allow === 'boolean' && typeof fresh(2 ** 53 - 1, 2 ** 53 - 1, true).allow === 'boolean');
}

// 2. reasoningVerifyIntentFreshness: the tier.
{
  const check = (tier) => core.reasoningVerifyIntentFreshness('{}', tier, '2026-01-01T00:00:00Z');
  ok('intent freshness: a tier that is not a whole number is refused',
    allRefused(['critical', 'high', '4', undefined, null, NaN, Infinity, 2 ** 53, 3.5, true, []],
      check, 'tier must be a whole number'));
  ok('intent freshness: tiers 0 to 2 still need no seal',
    [0, 1, 2].every((t) => check(t) === undefined || check(t) === null));
  ok('intent freshness: tiers 3 and 4 still need a seal',
    check(3) === 'intent_seal_missing:tier=3' && check(4) === 'intent_seal_missing:tier=4');
  ok('intent freshness: 2^32 is read as itself and needs a seal, never as tier 0',
    check(2 ** 32) === 'intent_seal_missing:tier=4294967296');
}

// 3. roboticsVerifyRobotCredential: requirePostQuantum.
{
  const parity = rd('../../test-vectors/robotics/parity_vector.json');
  const c = parity.cases.find((x) => x.kind === 'pq_mldsa_map' && typeof x.mldsaKeys === 'string');
  const [did, x] = Object.entries(c.edKeys)[0];
  const verify = (flag) => core.roboticsVerifyRobotCredential(
    JSON.stringify(c.credential), Buffer.from(x, 'base64url').toString('base64'),
    Buffer.from(c.mldsaKeys).toString('base64'), did, c.now ?? '2026-01-01T00:02:00Z', flag);
  ok('robot credential: true, false, null and left out still verify',
    verify(true) === true && verify(false) === true && verify(null) === true && verify(undefined) === true);
  ok('robot credential: requirePostQuantum that is not a boolean is refused',
    allRefused([0, 1, '', 'false', NaN, [], {}], verify, 'requirePostQuantum must be true or false'));
}

// 5. signAuthorityState: postQuantum and authorityEpoch.
{
  const a = rd('../../test-vectors/authority-state/vector.json');
  const u = a.unsigned_credential, s = u.credentialSubject;
  const pq = JSON.parse(core.generateMldsa());
  const sign = (epoch, flag) => JSON.parse(core.signAuthorityState(
    u.issuer, u.id, epoch, s.status, u.validFrom, u.validUntil, s.id,
    a.ed25519.seed_b64, a.verificationMethod, a.created, pq.secret_b64, pq.public_b64, flag));
  const proofs = (cred) => (Array.isArray(cred.proof) ? cred.proof.length : 1);
  ok('authority state: false still signs with the Ed25519 key alone',
    proofs(sign(s.authorityEpoch, false)) === 1);
  ok('authority state: true, null and left out still sign with both keys',
    [true, null, undefined].every((f) => proofs(sign(s.authorityEpoch, f)) === 2));
  ok('authority state: postQuantum that is not a boolean is refused',
    allRefused([0, 1, '', 'false', NaN, []], (v) => sign(s.authorityEpoch, v), 'postQuantum must be true or false'));
  ok('authority state: an authorityEpoch that is not a whole number is refused',
    allRefused(['', '5', [], false, null, undefined, NaN, 2 ** 53, -1, 0.5],
      (v) => sign(v, true), 'authorityEpoch must be a whole number from 0 to 2^53-1'));
  ok('buildAuthorityState: an authorityEpoch that is not a whole number is refused',
    allRefused(['', [], false, NaN], (v) => core.buildAuthorityState(u.issuer, u.id, v, s.status, u.validFrom, u.validUntil, s.id),
      'authorityEpoch must be a whole number from 0 to 2^53-1'));
}

// 6. thresholdGenerateKey and the recovery splits: no wrapping, no coercion.
{
  ok('threshold: (2, 3) still makes three shares', JSON.parse(core.thresholdGenerateKey(2, 3)).shares.length === 3);
  ok('threshold: minSigners that is not a whole number is refused',
    allRefused([-1, '2', 2.5, NaN, true, null, 2 ** 53], (v) => core.thresholdGenerateKey(v, 3), 'minSigners must be a whole number'));
  ok('threshold: maxSigners that is not a whole number is refused',
    allRefused(['3', [3], undefined, 3.5], (v) => core.thresholdGenerateKey(2, v), 'maxSigners must be a whole number'));
  ok('threshold: a count past 16 bits gets the range message, never wraps',
    errorOf(() => core.thresholdGenerateKey(70000, 3)) === 'require 2 <= min_signers <= max_signers, got min=70000 max=3' &&
    errorOf(() => core.thresholdGenerateKey(65538, 3)) === 'require 2 <= min_signers <= max_signers, got min=65538 max=3' &&
    errorOf(() => core.thresholdGenerateKey(2, 2 ** 32 + 3)) === 'require max_signers <= 65535, got max=4294967299');
  const secret = Buffer.from('a secret of thirty-two bytes!!!!').toString('base64');
  const seed = Buffer.alloc(32, 7).toString('base64');
  ok('recovery: (2, 3) still splits into three shares',
    JSON.parse(core.recoverySplitSecret(secret, 2, 3)).length === 3 && JSON.parse(core.recoverySplitIdentity(seed, 2, 3)).length === 3);
  for (const [name, split] of [
    ['recoverySplitSecret', (t, n) => core.recoverySplitSecret(secret, t, n)],
    ['recoverySplitIdentity', (t, n) => core.recoverySplitIdentity(seed, t, n)],
    ['recoverySplitIdentityKeys', (t, n) => core.recoverySplitIdentityKeys(JSON.stringify({ seed }), t, n)],
  ]) {
    ok(`${name}: a threshold that is not a whole number is refused`,
      allRefused(['2', 2.5, NaN, true, null], (v) => split(v, 3), 'threshold must be a whole number'));
    ok(`${name}: a share count that is not a whole number is refused`,
      allRefused(['3', [], undefined], (v) => split(2, v), 'shares must be a whole number'));
    ok(`${name}: a count past 16 bits gets the range message, never wraps`,
      allRefused([70000, 2 ** 32 + 2], (v) => split(v, 3), 'require 2 <= threshold <= shares <= 255') &&
      allRefused([70000, 2 ** 32 + 3], (v) => split(2, v), 'require 2 <= threshold <= shares <= 255'));
  }
  ok('recovery: an out-of-range count still gets the range message',
    errorOf(() => core.recoverySplitSecret(secret, 1, 3)) === 'require 2 <= threshold <= shares <= 255');
}

// From the sweep: the other numbers that steer a check.
{
  const window = (interval) => JSON.parse(core.reasoningPulseWindow('2026-01-01T00:00:00Z', interval, '2026-01-01T00:00:30Z'));
  ok('pulse window: a real interval still classifies', typeof window(60).in_window === 'boolean');
  ok('pulse window: intervalSeconds that is not a whole number is refused',
    allRefused(['60', 2 ** 53, 60.5, NaN, undefined, true], window, 'intervalSeconds must be a whole number'));
  const just = (level) => core.reasoningBuildJustification('{"goal":"test"}', '[]', level);
  const built = errorOf(() => just(null)), builtLevel = errorOf(() => just(2));
  ok('justification: null and a whole commitment level are not refused for their type',
    !/commitmentLevel must/.test(String(built)) && !/commitmentLevel must/.test(String(builtLevel)));
  ok('justification: commitmentLevel that is not a whole number is refused',
    allRefused(['2', 2 ** 53, 1.5, NaN, true, []], just, 'commitmentLevel must be a whole number'));
  ok('call limits: 0 still means the default',
    typeof JSON.parse(core.roboticsCallLimited('verify_safety_log', '{"entries":[]}', 0, 0)) === 'object');
  ok('call limits: a limit that is not a number is refused',
    allRefused(['', '5', [], false, null, NaN], (v) => core.roboticsCallLimited('verify_safety_log', '{"entries":[]}', v, 0),
      'maxInputBytes must be a whole number from 0'));
  ok('help: a real exit code, null and left out still give help',
    [2, null, undefined].every((c) => typeof core.helpForMessage('no credential', c) === 'string'));
  const odd = 'something odd';
  ok('help: an exit code that is not a whole number is left out, never refused',
    core.helpForMessage(odd, 2) !== core.helpForMessage(odd) &&
    ['2', 2.5, true, [], 2 ** 32, 1n].every((v) => core.helpForMessage(odd, v) === core.helpForMessage(odd)));
  ok('help: a negative exit code still gives help', typeof core.helpForMessage('no credential', -9) === 'string');
}

// The 64-bit counts take a BigInt in range: never a number, text or a boolean,
// and never wrapped.
{
  const bigWords = (name) => `${name} must be a whole number (a BigInt)`;
  const notBigInt = ['', '5', 5, true, false, null, [], NaN];
  const key = Buffer.alloc(32, 9).toString('base64');
  const append = (seq) => core.roboticsBlackboxAppend(key, seq, 'event', '{}', '2026-01-01T00:00:01Z', core.roboticsGenesisPrevHash());
  ok('blackbox: a BigInt seq still appends', typeof JSON.parse(append(0n)).entryHash === 'string' && typeof JSON.parse(append(2n ** 64n - 1n)).entryHash === 'string');
  ok('blackbox: a seq that is not an in-range BigInt is refused',
    allRefused([...notBigInt, undefined, -1n, 2n ** 64n], append, bigWords('seq')));
  const entry = (index) => core.roboticsBuildStatusEntry('https://example.com/status/1', index, 'revocation', undefined);
  ok('status entry: a BigInt index is not refused for its type', !String(errorOf(() => entry(5n))).includes('BigInt'));
  ok('status entry: an index that is not an in-range BigInt is refused',
    allRefused([...notBigInt, undefined, 2n ** 63n, 2n ** 64n], entry, bigWords('statusListIndex')));
  const live = (interval, grace) => core.roboticsIsLive('{}', '2026-01-01T00:00:00Z', interval, grace);
  ok('is live: BigInt counts and a null interval are not refused for their type',
    [[60n, 1n], [null, 1n], [undefined, 0n]].every(([i, g]) => !String(errorOf(() => live(i, g))).includes('BigInt')));
  ok('is live: an interval that is not an in-range BigInt is refused',
    allRefused(['', '60', 60, true, [], 2n ** 64n], (v) => live(v, 1n), bigWords('intervalSeconds')));
  ok('is live: a grace count that is not an in-range BigInt is refused',
    allRefused([...notBigInt, undefined, 2n ** 64n + 1n], (v) => live(60n, v), bigWords('graceIntervals')));
}

console.log(`\nTOTAL: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
