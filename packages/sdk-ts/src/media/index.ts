/**
 * Signed media, covenants, and who made what.
 *
 * Your program opens files and decodes pictures and sound. The core signs and
 * checks the bytes it is given, and never decodes a codec. Every function
 * takes the request's members as an object, with the same names in every
 * Vouch Protocol SDK, and gives back the core's answer. `now` is the current
 * time unless you give it.
 */

import { b64, core, coreMessage, ruleCall, stripKind } from "../core";
import { rulesRequest, type Members } from "../rules-request";

export type MediaAnswer = Record<string, any>;

function run(fn: string, members: Members, needsNow: boolean): MediaAnswer {
  return ruleCall("mediaRules", rulesRequest(fn, members, needsNow));
}

/** One rule on raw bytes. `data` is changed in place by `watermarkEmbed`. */
function runBytes(request: Members, data: Uint8Array): MediaAnswer {
  try {
    return JSON.parse(core().mediaBytes(JSON.stringify(request), data));
  } catch (e) {
    throw new Error(stripKind(coreMessage(e)));
  }
}

/** The SHA-256 digest of a file's bytes, as a record holds it. */
export function computeFileDigest(data: Uint8Array): string {
  return runBytes({ fn: "fileDigest" }, data.slice()).digest;
}

/**
 * Sign a file and get the record that goes beside it. `members` takes `did`,
 * `displayName` and, as you like, `email`, `claim` (`captured`, `signed` or
 * `shared`), `exif`, `parent` (the record text, for `shared`),
 * `credentialType` and `credentials`.
 */
export function signImageNative(
  data: Uint8Array,
  seed: Uint8Array,
  members: Members,
): MediaAnswer {
  return run(
    "recordSign",
    { ...members, seedB64: b64(seed), fileDigest: computeFileDigest(data) },
    true,
  );
}

/** Add a signature made elsewhere to the record `recordSign` gave for a public key. */
export function finishImageNative(members: Members): MediaAnswer {
  return run("recordFinish", members, false);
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
 * the signer's key and `minVersion`. The answer has `valid`, `reason`, `did`,
 * `claimed`, `keySource` and `warning`. With no `host`, a `did:key` signer of a
 * format 3.2 record is checked offline.
 */
export function verifyImageNative(
  data: Uint8Array,
  record: string,
  members: Members = {},
  host: MediaHost = {},
): MediaAnswer {
  const request = rulesRequest("recordStep", members, true);
  request.record = record;
  request.canFetch = host.fetchDocument !== undefined;
  const digests: Record<string, string | null> = {};
  const documents: Record<string, object | string | null> = {};
  for (let i = 0; i < 16; i++) {
    request.answers = { digests, documents };
    const answer = ruleCall<MediaAnswer>("mediaRules", request);
    if (answer.next !== "need") return answer;
    if (answer.digest !== undefined) {
      digests[String(answer.digest)] =
        answer.digest === 4
          ? computeFileDigest(data)
          : (host.pixelDigest?.(answer.digest) ?? null);
    }
    for (const did of (answer.documents ?? []) as string[]) {
      documents[did] = host.fetchDocument?.(did) ?? null;
    }
  }
  throw new Error("the check did not finish");
}

/** The chain of shares that a list of record texts forms (`records`). */
export const verifyMediaChain = (members: Members) =>
  run("chain", members, false);
/** The claim the camera facts in `exif` suggest. */
export const suggestClaim = (members: Members) =>
  run("suggestClaim", members, true);
/** The short link of a signed file, and where to draw its code. */
export const generateVerifyShortlink = (members: Members) =>
  run("badge", members, false);
/** Sign what made an output (`seedB64`, `output`, `modelWeightsHash` or `chunks`). */
export const signInferenceProvenance = (members: Members) =>
  run("provenanceSign", members, true);
/** Check a statement's signature (`credential`, `publicKey`, `chunks`). */
export const verifyInferenceProvenance = (members: Members) =>
  run("provenanceVerify", members, false);
/** Whether an output made again fits a signed statement. */
export const checkReplay = (members: Members) =>
  run("replayCheck", members, false);
/** The digest of an output, as a statement holds it. */
export const outputDigest = (members: Members) =>
  run("outputDigest", members, false);
/** The one digest over the context chunks a model read. */
export const contextRoot = (members: Members) =>
  run("contextRoot", members, false);
/** Note a file's text before the assistant edits it. */
export const observeAttribution = (members: Members) =>
  run("attributionObserve", members, true);
/** Sign an edit the assistant made. */
export const recordAttributionEdit = (members: Members) =>
  run("attributionRecord", members, true);
/** Make the list of who wrote which lines, signed by the person. */
export const finalizeAttribution = (members: Members) =>
  run("attributionFinalize", members, true);
/** Check that list against the files. */
export const verifyAttributionManifest = (members: Members) =>
  run("attributionVerify", members, false);
/** Who wrote each line. */
export const blameAttribution = (members: Members) =>
  run("attributionBlame", members, false);
/** A covenant from a `preset` or from its `parts`. */
export const covenant = (members: Members) => run("covenant", members, false);
/**
 * Whether a file's covenant allows an `operation`. `result` is the finished
 * answer of `c2paStep`, and `whenNone` answers for a file with no covenant.
 */
export const checkCovenantCompliance = (members: Members) =>
  run("covenantCheck", members, true);
/** Tie an identity to a file for a C2PA manifest. */
export const bindMediaIdentity = (members: Members) =>
  run("identityBind", members, true);
/** The C2PA manifest your C2PA library writes into the file. */
export const mediaManifest = (members: Members) =>
  run("manifest", members, true);
/** Whether a file that was just signed reads back as signed. */
export const checkSignedMedia = (members: Members) =>
  run("selfCheck", members, false);
/** One step of checking a signed file, from your C2PA library's report. */
export const c2paStep = (members: Members) => run("c2paStep", members, true);

/** The C2PA store in the bytes of a PNG, JPEG, WAV or WebP file. */
export function manifestStore(data: Uint8Array, mime: string): MediaAnswer {
  return runBytes({ fn: "manifestStore", mime }, data.slice());
}

/**
 * Put a mark people do not hear into 16-bit mono sound (`sampleRate`, `did`).
 * `sound` is left as it was; the marked copy comes back.
 */
export function embedWatermark(
  sound: Uint8Array,
  members: Members,
): { answer: MediaAnswer; sound: Uint8Array } {
  const marked = new Uint8Array(sound);
  const answer = runBytes(
    rulesRequest("watermarkEmbed", members, true),
    marked,
  );
  return { answer, sound: marked };
}

/** Whether a sound holds a mark (`sampleRate`). A mark never names a signer. */
export function detectWatermark(
  sound: Uint8Array,
  members: Members,
): MediaAnswer {
  return runBytes(
    rulesRequest("watermarkDetect", members, false),
    new Uint8Array(sound),
  );
}
