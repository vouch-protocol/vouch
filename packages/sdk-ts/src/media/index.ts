/**
 * Signed media, covenants, and who made what.
 *
 * Your program opens files and decodes pictures and sound. The core signs and
 * checks the bytes it is given, and never decodes a codec. Every function
 * takes the request's members as an object, with the same names in every
 * Vouch Protocol SDK, and gives back the core's answer. `now` is the current
 * time unless you give it.
 */

import { b64, core, coreMessage, ruleCall, stripKind } from '../core';
import { rulesRequest, type Members } from '../rules-request';
import { POST_QUANTUM_DEFAULTS } from '../pq-defaults';
import { pinnedMldsaKeys } from '../mldsa-pins';
import { withSecondKeys } from '../record-proofs';

export type MediaAnswer = Record<string, any>;

const SIGNS = ['recordSign', 'provenanceSign', 'attributionRecord', 'attributionFinalize'];
const CHECKS = ['recordStep', 'provenanceVerify', 'replayCheck', 'attributionVerify', 'attributionBlame'];

function run(fn: string, members: Members, needsNow: boolean): MediaAnswer {
  return ruleCall('mediaRules', withSecondKeys(rulesRequest(fn, members, needsNow), SIGNS, CHECKS));
}

/** One rule on raw bytes. `data` is changed in place by `watermarkEmbed`. */
function runBytes(request: Members, data: Uint8Array): MediaAnswer {
  try {
    return JSON.parse(core().mediaBytes(JSON.stringify(request), data));
  } catch (e) {
    throw new Error(stripKind(coreMessage(e)));
  }
}

/**
 * The SHA-256 digest of a file's bytes, as a record holds it.
 *
 * @example
 * ```ts
 * import { computeFileDigest } from '@vouch-protocol-official/sdk';
 *
 * const file = new TextEncoder().encode('picture bytes');
 * console.log(computeFileDigest(file)); // 64 hex letters
 * ```
 */
export function computeFileDigest(data: Uint8Array): string {
  return runBytes({ fn: 'fileDigest' }, data.slice()).digest;
}

/**
 * Sign a file and get the record that goes beside it. `members` takes `did`,
 * `displayName` and, as you like, `email`, `claim` (`captured`, `signed` or
 * `shared`), `exif`, `parent` (the record text, for `shared`),
 * `credentialType` and `credentials`. The record carries two
 * signatures: give `mldsaSecretKey` and `mldsaPublicKey` too, or
 * `postQuantum: false` to sign with the Ed25519 key alone.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signImageNative } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const file = new TextEncoder().encode('picture bytes');
 * const { record } = signImageNative(file, seed, { did: keys.did, displayName: 'Ana', mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey });
 * console.log(record); // keep it beside the file
 * ```
 */
export function signImageNative(data: Uint8Array, seed: Uint8Array, members: Members): MediaAnswer {
  return run('recordSign', { ...members, seedB64: b64(seed), fileDigest: computeFileDigest(data) }, true);
}

/**
 * Add a signature made elsewhere to the record `recordSign` gave for a public key.
 *
 * @example
 * ```ts
 * import { finishImageNative } from '@vouch-protocol-official/sdk';
 *
 * // unsigned: a record made for keys held elsewhere; the two signatures over it, and the ML-DSA public key.
 * const finish = (unsigned: string, signatureB64: string, mldsaSignatureB64: string, mldsaPublicKey: string) =>
 *   finishImageNative({ unsigned, signatureB64, mldsaSignatureB64, mldsaPublicKey }).record;
 * ```
 */
export function finishImageNative(members: Members): MediaAnswer {
  return run('recordFinish', members, false);
}

/** What only your program can do while a record is checked. */
export interface MediaHost {
  /** The pixel digest of an older record (format 3 or 2), from the frames your codec decoded. */
  pixelDigest?: (version: number) => string | null;
  /** The DID document of a `did:web` signer. */
  fetchDocument?: (did: string) => object | string | null;
}

/**
 * Check the record that goes beside `data`. `members` takes `publicKey` to pin
 * the signer's key, `mldsaPublicKey` its ML-DSA key, and `minVersion`.
 * `requirePostQuantum: false` reads a record with one signature, made with
 * 5.0.0 or older. The answer has `valid`, `reason`, `did`,
 * `claimed`, `keySource` and `warning`. With no `host`, a `did:key` signer of a
 * format 3.2 record is checked offline.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signImageNative, verifyImageNative } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const file = new TextEncoder().encode('picture bytes');
 * const { record } = signImageNative(file, seed, { did: keys.did, displayName: 'Ana', mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey });
 * console.log(verifyImageNative(file, record, { mldsaPublicKey: mldsa.publicKey }).valid); // true
 * ```
 */
export function verifyImageNative(
  data: Uint8Array,
  record: string,
  members: Members = {},
  host: MediaHost = {},
): MediaAnswer {
  const request = withSecondKeys(rulesRequest('recordStep', members, true), SIGNS, CHECKS);
  request.record = record;
  request.canFetch = host.fetchDocument !== undefined;
  const digests: Record<string, string | null> = {};
  const documents: Record<string, object | string | null> = {};
  for (let i = 0; i < 16; i++) {
    request.answers = { digests, documents };
    const answer = ruleCall<MediaAnswer>('mediaRules', request);
    if (answer.next !== 'need') return answer;
    if (answer.digest !== undefined) {
      digests[String(answer.digest)] =
        answer.digest === 4 ? computeFileDigest(data) : (host.pixelDigest?.(answer.digest) ?? null);
    }
    for (const did of (answer.documents ?? []) as string[]) {
      documents[did] = host.fetchDocument?.(did) ?? null;
    }
  }
  throw new Error('the check did not finish');
}

/**
 * The chain of shares that a list of record texts forms (`records`).
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signImageNative, verifyMediaChain } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const file = new TextEncoder().encode('picture bytes');
 * const { record } = signImageNative(file, seed, { did: keys.did, displayName: 'Ana', mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey });
 * console.log(verifyMediaChain({ records: [record] }).linked); // true
 * ```
 */
export const verifyMediaChain = (members: Members) => run('chain', members, false);
/**
 * The claim the camera facts in `exif` suggest.
 *
 * @example
 * ```ts
 * import { suggestClaim } from '@vouch-protocol-official/sdk';
 *
 * console.log(suggestClaim({ exif: null }).claim); // signed
 * ```
 */
export const suggestClaim = (members: Members) => run('suggestClaim', members, true);
/**
 * The short link of a signed file, and where to draw its code.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signImageNative, generateVerifyShortlink } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const file = new TextEncoder().encode('picture bytes');
 * const { record } = signImageNative(file, seed, { did: keys.did, displayName: 'Ana', mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey });
 * console.log(generateVerifyShortlink({ record }).url);
 * ```
 */
export const generateVerifyShortlink = (members: Members) => run('badge', members, false);
/**
 * Sign what made an output (`seedB64`, `output`, `modelWeightsHash` or `chunks`).
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signInferenceProvenance } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const { credential } = signInferenceProvenance({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, output: 'the answer', modelWeightsHash: 'umhKQONmgCu0M9qfqBZylCoE0SQYauHhIzxoT6v3zOyw', chunks: ['first source'] });
 * console.log(credential);
 * ```
 */
export const signInferenceProvenance = (members: Members) => run('provenanceSign', members, true);
/**
 * Check a statement's signature (`credential`, `publicKey`, `chunks`).
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signInferenceProvenance, verifyInferenceProvenance } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const { credential } = signInferenceProvenance({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, output: 'the answer', modelWeightsHash: 'umhKQONmgCu0M9qfqBZylCoE0SQYauHhIzxoT6v3zOyw', chunks: ['first source'] });
 * console.log(verifyInferenceProvenance({ credential, publicKey: keys.did, mldsaPublicKey: mldsa.publicKey, chunks: ['first source'] }).valid); // true
 * ```
 */
export const verifyInferenceProvenance = (members: Members) => run('provenanceVerify', members, false);
/**
 * Whether an output made again fits a signed statement.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signInferenceProvenance, checkReplay } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const { credential } = signInferenceProvenance({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, output: 'the answer', modelWeightsHash: 'umhKQONmgCu0M9qfqBZylCoE0SQYauHhIzxoT6v3zOyw', chunks: ['first source'] });
 * console.log(checkReplay({ credential, publicKey: keys.did, mldsaPublicKey: mldsa.publicKey, output: 'the answer' }).valid); // true
 * ```
 */
export const checkReplay = (members: Members) => run('replayCheck', members, false);
/**
 * The digest of an output, as a statement holds it.
 *
 * @example
 * ```ts
 * import { outputDigest } from '@vouch-protocol-official/sdk';
 *
 * console.log(outputDigest({ output: 'the answer' }).digest);
 * ```
 */
export const outputDigest = (members: Members) => run('outputDigest', members, false);
/**
 * The one digest over the context chunks a model read.
 *
 * @example
 * ```ts
 * import { contextRoot } from '@vouch-protocol-official/sdk';
 *
 * console.log(contextRoot({ chunks: ['first source', 'second source'] }).root);
 * ```
 */
export const contextRoot = (members: Members) => run('contextRoot', members, false);
/**
 * Note a file's text before the AI assistant edits it.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, observeAttribution } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const seedB64 = seed.toString('base64');
 * const { state } = observeAttribution({ seedB64, path: 'add.py', content: 'x = 1\n' });
 * console.log(state); // pass it to the next call
 * ```
 */
export const observeAttribution = (members: Members) => run('attributionObserve', members, true);
/**
 * Sign an edit the AI assistant made.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, observeAttribution, recordAttributionEdit } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const { state } = observeAttribution({ seedB64, path: 'add.py', content: 'x = 1\n' });
 * const edit = recordAttributionEdit({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, state, path: 'add.py', after: 'x = 2\n', model: 'test-model' });
 * console.log(edit.attestation);
 * ```
 */
export const recordAttributionEdit = (members: Members) => run('attributionRecord', members, true);
/**
 * Make the list of who wrote which lines, signed by the person.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, observeAttribution, recordAttributionEdit, finalizeAttribution } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const { state } = observeAttribution({ seedB64, path: 'add.py', content: 'x = 1\n' });
 * const edit = recordAttributionEdit({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, state, path: 'add.py', after: 'x = 2\n', model: 'test-model' });
 * const files = { 'add.py': 'x = 2\n' };
 * const { manifest } = finalizeAttribution({ state: edit.state, aiKey: keys.did, aiMldsaKey: mldsa.publicKey, files, humanSeedB64: seedB64, humanMldsaSecretKey: mldsa.privateKey, humanMldsaPublicKey: mldsa.publicKey });
 * console.log(manifest);
 * ```
 */
export const finalizeAttribution = (members: Members) => run('attributionFinalize', members, true);
/**
 * Check that list against the files.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, observeAttribution, recordAttributionEdit, finalizeAttribution, verifyAttributionManifest } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const { state } = observeAttribution({ seedB64, path: 'add.py', content: 'x = 1\n' });
 * const edit = recordAttributionEdit({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, state, path: 'add.py', after: 'x = 2\n', model: 'test-model' });
 * const files = { 'add.py': 'x = 2\n' };
 * const { manifest } = finalizeAttribution({ state: edit.state, aiKey: keys.did, aiMldsaKey: mldsa.publicKey, files, humanSeedB64: seedB64, humanMldsaSecretKey: mldsa.privateKey, humanMldsaPublicKey: mldsa.publicKey });
 * console.log(verifyAttributionManifest({ manifest, humanKey: keys.did, humanMldsaKey: mldsa.publicKey, aiKey: keys.did, aiMldsaKey: mldsa.publicKey, files }).valid); // true
 * ```
 */
export const verifyAttributionManifest = (members: Members) => run('attributionVerify', members, false);
/**
 * Who wrote each line.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, observeAttribution, recordAttributionEdit, finalizeAttribution, blameAttribution } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const { state } = observeAttribution({ seedB64, path: 'add.py', content: 'x = 1\n' });
 * const edit = recordAttributionEdit({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, state, path: 'add.py', after: 'x = 2\n', model: 'test-model' });
 * const files = { 'add.py': 'x = 2\n' };
 * const { manifest } = finalizeAttribution({ state: edit.state, aiKey: keys.did, aiMldsaKey: mldsa.publicKey, files, humanSeedB64: seedB64, humanMldsaSecretKey: mldsa.privateKey, humanMldsaPublicKey: mldsa.publicKey });
 * console.log(blameAttribution({ manifest, humanKey: keys.did, humanMldsaKey: mldsa.publicKey, aiKey: keys.did, aiMldsaKey: mldsa.publicKey, files, path: 'add.py' }).lines);
 * ```
 */
export const blameAttribution = (members: Members) => run('attributionBlame', members, false);
/**
 * A covenant from a `preset` or from its `parts`.
 *
 * @example
 * ```ts
 * import { covenant } from '@vouch-protocol-official/sdk';
 *
 * console.log(covenant({ preset: 'noAiTraining' }).covenant);
 * ```
 */
export const covenant = (members: Members) => run('covenant', members, false);
/**
 * Whether a file's covenant allows an `operation`. `result` is the finished
 * answer of `c2paStep`, and `whenNone` answers for a file with no covenant.
 *
 * @example
 * ```ts
 * import { c2paStep, checkCovenantCompliance } from '@vouch-protocol-official/sdk';
 *
 * const result = c2paStep({ report: null, readError: 'no manifest', mime: 'audio/wav', media: 'audio', canFetch: false, checkStatus: false, answers: {} });
 * console.log(checkCovenantCompliance({ result, operation: 'ai_training', whenNone: false }).allowed); // false
 * ```
 */
export const checkCovenantCompliance = (members: Members) => run('covenantCheck', members, true);
/** The core's words for the opt-out, and this SDK's spelling of it. */
const CORE_OPT_OUT = '"postQuantum": false (post_quantum: false)';
const OPT_OUT = 'postQuantum: false';

/**
 * Tie an identity to a file for a C2PA manifest.
 *
 * The identity credential carries two proofs by default, Ed25519 and ML-DSA:
 * give the identity's ML-DSA key as `mldsaSecretKey` and `mldsaPublicKey`
 * (the raw key bytes, standard base64). `postQuantum: false` signs with the
 * Ed25519 key alone. A key held elsewhere (`publicKeyB64`) signs the Ed25519
 * proof alone, so it needs `postQuantum: false`.
 *
 * @throws Error the members are not usable, with the core's reason: for
 *   example the identity's ML-DSA key is missing, or a key held elsewhere
 *   was asked for the post-quantum proof.
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, bindMediaIdentity, computeFileDigest, decodeMultikey } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity({ postQuantum: true });
 * const seedB64 = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const [mldsa] = keys.additionalKeys; // the identity's ML-DSA key
 * const bound = bindMediaIdentity({ seedB64, did: keys.did, displayName: 'Ana', media: 'image', content: computeFileDigest(new Uint8Array(8)),
 *   mldsaSecretKey: Buffer.from(mldsa.privateKey).toString('base64'),
 *   mldsaPublicKey: Buffer.from(decodeMultikey(mldsa.publicKey).rawKey).toString('base64'),
 *   claimSigner: 'sha256:' + computeFileDigest(new Uint8Array(4)) }); // your C2PA certificate's SHA-256
 * console.log(bound.assertion);
 * ```
 */
export function bindMediaIdentity(members: Members): MediaAnswer {
  let request = members;
  // The package's default: both proofs. A caller who gives no ML-DSA key and
  // runs with the opt-out as the default signs with the Ed25519 key alone.
  if (
    !POST_QUANTUM_DEFAULTS.sign &&
    isMembers(members) &&
    !('postQuantum' in members) &&
    !('mldsaSecretKey' in members) &&
    !('mldsaPublicKey' in members)
  ) {
    request = { ...members, postQuantum: false };
  }
  try {
    return run('identityBind', request, true);
  } catch (error) {
    const message = (error as Error).message;
    if (message.includes(CORE_OPT_OUT)) throw new Error(message.replace(CORE_OPT_OUT, OPT_OUT));
    throw error;
  }
}

function isMembers(members: unknown): members is Members {
  return typeof members === 'object' && members !== null && !Array.isArray(members);
}
/**
 * The C2PA manifest your C2PA library writes into the file.
 *
 * @example
 * ```ts
 * import { mediaManifest } from '@vouch-protocol-official/sdk';
 *
 * const { manifest } = mediaManifest({ media: 'image', title: 'photo.jpg', did: 'did:web:ana.example.com', displayName: 'Ana' });
 * console.log(manifest); // give this to your C2PA library
 * ```
 */
export const mediaManifest = (members: Members) => run('manifest', members, true);
/**
 * Whether a file that was just signed reads back as signed.
 *
 * @example
 * ```ts
 * import { checkSignedMedia } from '@vouch-protocol-official/sdk';
 *
 * const answer = checkSignedMedia({ report: null, readError: 'no manifest' });
 * console.log(answer.ok, answer.reason); // false, and why
 * ```
 */
export const checkSignedMedia = (members: Members) => run('selfCheck', members, false);
/**
 * One step of checking a signed file, from your C2PA library's report.
 *
 * Post-quantum by default: the identity credential must carry its ML-DSA
 * proof, checked with the key pinned for its issuer in `mldsaKeys`
 * (`{DID: key}`, each key a "u" Multikey or raw bytes; a did:key names
 * only its Ed25519 key).
 * `requirePostQuantum: false` takes an identity credential signed with the
 * Ed25519 key alone, unless its issuer's ML-DSA key is pinned.
 *
 * @example
 * ```ts
 * import { c2paStep } from '@vouch-protocol-official/sdk';
 *
 * const result = c2paStep({ report: null, readError: 'no manifest', mime: 'audio/wav', media: 'audio', canFetch: false, checkStatus: false, answers: {} });
 * console.log(result.next, result.valid); // done false
 * ```
 */
export function c2paStep(members: Members): MediaAnswer {
  // The package's default is to require it; with the opt-out as the default,
  // a step that does not say is checked without it.
  let request = members;
  if (!POST_QUANTUM_DEFAULTS.verify && isMembers(members) && !('requirePostQuantum' in members)) {
    request = { ...members, requirePostQuantum: false };
  }
  // Pinned keys may be raw bytes too: each goes over as a "u" Multikey.
  if (isMembers(request) && request.mldsaKeys !== undefined && request.mldsaKeys !== null) {
    request = { ...request, mldsaKeys: pinnedMldsaKeys(request.mldsaKeys) };
  }
  return run('c2paStep', request, true);
}

/**
 * The C2PA store in the bytes of a PNG, JPEG, WAV or WebP file.
 *
 * @example
 * ```ts
 * import { manifestStore } from '@vouch-protocol-official/sdk';
 *
 * const file = new TextEncoder().encode('plain text');
 * console.log(manifestStore(file, 'text/plain').readsType); // false
 * ```
 */
export function manifestStore(data: Uint8Array, mime: string): MediaAnswer {
  return runBytes({ fn: 'manifestStore', mime }, data.slice());
}

/**
 * Put a mark people do not hear into 16-bit mono sound (`sampleRate`, `did`).
 * `sound` is left as it was; the marked copy comes back.
 *
 * @example
 * ```ts
 * import { embedWatermark } from '@vouch-protocol-official/sdk';
 *
 * const sound = new Uint8Array(441000); // 5 seconds of 16-bit mono sound
 * const marked = embedWatermark(sound, { sampleRate: 44100, did: 'did:web:ana.example.com' });
 * console.log(marked.answer.watermarkId);
 * ```
 */
export function embedWatermark(sound: Uint8Array, members: Members): { answer: MediaAnswer; sound: Uint8Array } {
  const marked = new Uint8Array(sound);
  const answer = runBytes(rulesRequest('watermarkEmbed', members, true), marked);
  return { answer, sound: marked };
}

/**
 * Whether a sound holds a mark (`sampleRate`). A mark never names a signer.
 *
 * @example
 * ```ts
 * import { detectWatermark } from '@vouch-protocol-official/sdk';
 *
 * const sound = new Uint8Array(441000); // 5 seconds of 16-bit mono sound
 * console.log(detectWatermark(sound, { sampleRate: 44100 }).valid); // false: no mark
 * ```
 */
export function detectWatermark(sound: Uint8Array, members: Members): MediaAnswer {
  return runBytes(rulesRequest('watermarkDetect', members, false), new Uint8Array(sound));
}
