// End-to-end smoke test for the conformance logic, run with node (no Cloudflare).
// It exercises the full loop against the canonical core: the worker issues fresh
// challenges, an honest implementation answers them, the worker re-checks and
// derives the level, mints and verifies the badge credential, and a cheating
// implementation is caught. Run: node smoke.mjs
import init, * as core from "@vouch-protocol-official/core-wasm";
import { readFileSync } from "fs";
import { gzipSync } from "zlib";
import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;

import {
  buildSession,
  recheck,
  deriveLevel,
  buildConformanceCredential,
  mint,
  transcriptHash,
} from "./lib.js";

const wasm = readFileSync(
  new URL("./node_modules/@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm", import.meta.url)
);
await init({ module_or_path: wasm });

const now = "2026-07-03T00:00:00Z";
let pass = 0;
let fail = 0;
const ok = (name, cond) => {
  console.log(`  ${cond ? "PASS" : "FAIL"}  ${name}`);
  cond ? pass++ : fail++;
};

const issuer = JSON.parse(core.generateEd25519());
const impl = JSON.parse(core.generateEd25519());
const implementation = {
  name: "reference",
  repo: "vouch-protocol/vouch",
  commit: "abc123",
  did: impl.did_key,
  publicKeyB64: impl.public_b64,
};

function implCredential(intent) {
  const skel = {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ["VerifiableCredential", "VouchCredential"],
    issuer: impl.did_key,
    validFrom: now,
    validUntil: "2100-01-01T00:00:00Z",
    credentialSubject: { id: impl.did_key, vouchVersion: "1.0", intent },
  };
  return JSON.parse(core.sign(JSON.stringify(skel), impl.seed_b64, `${impl.did_key}#key-1`, now));
}

// --- an honest implementation answering the L2 challenges --------------------

const STATUS_LIST_BYTES = 16384; // 131072 bits, the reference default

function buildStatusList(input) {
  const bits = new Uint8Array(STATUS_LIST_BYTES);
  const set = (index) => {
    bits[Math.floor(index / 8)] |= 1 << (7 - (index % 8));
  };
  set(input.revokedIndex);
  const encodedList = "u" + gzipSync(Buffer.from(bits), { level: 9 }).toString("base64url").replace(/=+$/, "");
  const entry = (index) => ({
    id: `${input.statusListId}#${index}`,
    type: "BitstringStatusListEntry",
    statusPurpose: input.statusPurpose,
    statusListIndex: String(index),
    statusListCredential: input.statusListId,
  });
  const list = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: input.statusListId,
    type: ["VerifiableCredential", "BitstringStatusListCredential"],
    issuer: impl.did_key,
    validFrom: now,
    validUntil: "2100-01-01T00:00:00Z",
    credentialSubject: {
      id: `${input.statusListId}#list`,
      type: "BitstringStatusList",
      statusPurpose: input.statusPurpose,
      encodedList,
    },
  };
  return {
    statusListCredential: JSON.parse(core.sign(JSON.stringify(list), impl.seed_b64, `${impl.did_key}#key-1`, now)),
    revokedEntry: entry(input.revokedIndex),
    activeEntry: entry(input.activeIndex),
  };
}

function delegatedChild(input) {
  const parent = input.parentCredential;
  const skel = {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ["VerifiableCredential", "VouchCredential"],
    issuer: impl.did_key,
    validFrom: now,
    validUntil: "2100-01-01T00:00:00Z",
    credentialSubject: {
      id: impl.did_key,
      vouchVersion: "1.0",
      intent: input.narrowedIntent,
      delegationChain: [
        {
          issuer: parent.issuer,
          subject: impl.did_key,
          intent: parent.credentialSubject.intent,
          validFrom: parent.validFrom,
          validUntil: parent.validUntil,
          parentProofValue: (parent.proof?.proofValue || "").slice(0, 64),
          parentCredential: parent,
        },
      ],
    },
  };
  return JSON.parse(core.sign(JSON.stringify(skel), impl.seed_b64, `${impl.did_key}#key-1`, now));
}

async function auditEntries(actions) {
  const GENESIS = "0".repeat(64);
  const entries = [];
  let prev = GENESIS;
  for (let i = 0; i < actions.length; i++) {
    const content = { seq: i, prev_hash: prev, ...actions[i] };
    const ordered = {};
    for (const k of ["seq", "timestamp", "action", "actor", "resource", "decision", "metadata", "prev_hash"]) {
      if (content[k] !== undefined && content[k] !== null) ordered[k] = content[k];
    }
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(core.canonicalize(JSON.stringify(ordered)))
    );
    const entry_hash = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    entries.push({ ...ordered, entry_hash });
    prev = entry_hash;
  }
  return entries;
}

async function honestResponses(session) {
  const out = [];
  for (const ch of session.challenges) {
    if (ch.check === "canonicalization") {
      out.push({ challengeId: ch.challengeId, output: core.canonicalize(JSON.stringify(ch.input)) });
    } else if (ch.check === "sign_verify") {
      out.push({ challengeId: ch.challengeId, output: implCredential(ch.input.intent) });
    } else if (ch.check === "validity_window") {
      const r = JSON.parse(core.verify(JSON.stringify(ch.input.credential), ch.input.publicKeyB64, now, 30));
      out.push({ challengeId: ch.challengeId, output: { valid: r.valid } });
    } else if (ch.check === "nonce_replay") {
      // A verifier with a replay store: verify each presentation, and accept a
      // valid credential the first time only.
      const seen = new Set();
      const accepted = ch.input.sequence.map((i) => {
        const p = ch.input.presentations[i];
        const ok = JSON.parse(core.verify(JSON.stringify(p.credential), p.publicKeyB64, now, 30)).valid;
        const key = `${p.credential.issuer}\u0000${p.credential.proof.proofValue}`;
        const first = ok && !seen.has(key);
        if (ok) seen.add(key);
        return first;
      });
      out.push({ challengeId: ch.challengeId, output: { accepted } });
    } else if (ch.check === "revocation") {
      out.push({ challengeId: ch.challengeId, output: buildStatusList(ch.input) });
    } else if (ch.check === "delegation_narrowing") {
      out.push({ challengeId: ch.challengeId, output: delegatedChild(ch.input) });
    } else if (ch.check === "sidecar_allow_deny") {
      const allowed = new Set(ch.input.policy.allowedActions);
      const results = ch.input.intents.map((intent) =>
        allowed.has(intent.action)
          ? { credential: implCredential(intent) }
          : { rejected: true, reason: `policy_denied:${intent.action}` }
      );
      out.push({ challengeId: ch.challengeId, output: { results } });
    } else if (ch.check === "audit_trail") {
      out.push({ challengeId: ch.challengeId, output: { entries: await auditEntries(ch.input.actions) } });
    }
  }
  return out;
}

const session = buildSession(core, implementation, now);
ok("session issues L1 and L2 challenges", session.challenges.length >= 8);

const honest = await honestResponses(session);
const checks = await recheck(core, session, honest, now);
const failed = checks.filter((c) => !c.pass).map((c) => `${c.name}: ${c.detail}`);
ok(`all honest checks pass${failed.length ? " (" + failed.join("; ") + ")" : ""}`, failed.length === 0);
ok("derives L2", deriveLevel(checks) === "L2");

const th = await transcriptHash(session, honest);
const credential = buildConformanceCredential({
  implementation,
  level: deriveLevel(checks),
  issuerDid: "did:web:vouch-protocol.com:conformance",
  nowIso: now,
  validUntilIso: "2027-07-03T00:00:00Z",
  transcriptHash: th,
});
const signed = mint(core, credential, issuer.seed_b64, "did:web:vouch-protocol.com:conformance#key-1", now);
ok("minted badge credential verifies", core.verifyProof(JSON.stringify(signed), issuer.public_b64) === true);

const cheat = honest.map((r) =>
  r.challengeId.startsWith("canon-") ? { challengeId: r.challengeId, output: r.output + " " } : r
);
const cheatChecks = await recheck(core, session, cheat, now);
ok("cheating canonicalization is caught", cheatChecks.some((c) => c.name === "canonicalization" && !c.pass));
ok("cheating implementation is denied a level", deriveLevel(cheatChecks) === null);

// A forged audit trail (a tampered entry that keeps its old hash) must not pass.
const forged = honest.map((r) => {
  if (!r.challengeId.startsWith("audit-")) return r;
  const entries = JSON.parse(JSON.stringify(r.output.entries));
  entries[1].resource = "exfiltrate_secrets";
  return { challengeId: r.challengeId, output: { entries } };
});
const forgedChecks = await recheck(core, session, forged, now);
ok("tampered audit trail is caught", forgedChecks.some((c) => c.name === "audit_trail" && !c.pass));

// A status list that never set the revoked bit must not pass.
const unrevoked = honest.map((r) => {
  if (!r.challengeId.startsWith("revocation-")) return r;
  const out = JSON.parse(JSON.stringify(r.output));
  out.revokedEntry = out.activeEntry;
  return { challengeId: r.challengeId, output: out };
});
const unrevokedChecks = await recheck(core, session, unrevoked, now);
ok("unset revocation bit is caught", unrevokedChecks.some((c) => c.name === "revocation" && !c.pass));

// Answers that ignore the challenge must not pass: constant answers, an old
// credential reused, an unsigned or unrelated status list, a broader child
// without the signed grant, and a trail that records other actions.
const replace = (check, output) =>
  honest.map((r) => (session.challenges.find((c) => c.challengeId === r.challengeId).check === check ? { ...r, output } : r));
const failsCheck = async (name, responses) =>
  (await recheck(core, session, responses, now)).some((c) => c.name === name && !c.pass);

ok("a constant 'invalid' answer to every validity challenge fails", await failsCheck("validity_window", replace("validity_window", { valid: false })));
ok("a constant 'valid' answer to every validity challenge fails", await failsCheck("validity_window", replace("validity_window", { valid: true })));
ok("the old constant replay answer fails", await failsCheck("nonce_replay", replace("nonce_replay", { firstAccepted: true, secondAccepted: false })));
const replayIn = session.challenges.find((c) => c.check === "nonce_replay").input;
const fromSequence = (() => {
  const seen = new Set();
  return replayIn.sequence.map((i) => (seen.has(i) ? false : (seen.add(i), true)));
})();
ok("a replay answer read off the sequence fails (invalid credentials are in it)", await failsCheck("nonce_replay", replace("nonce_replay", { accepted: fromSequence })));
ok("accepting every presentation fails", await failsCheck("nonce_replay", replace("nonce_replay", { accepted: replayIn.sequence.map(() => true) })));

// Validity verdicts cannot be read off the text: every credential looks alike.
const validityIns = session.challenges.filter((c) => c.check === "validity_window").map((c) => c.input.credential);
const shapes = new Set(validityIns.map((c) => JSON.stringify(Object.keys(c)) + c.credentialSubject.intent.action + typeof c.validFrom));
ok("validity credentials share one shape", shapes.size === 1);
const byYear = honest.map((r) => {
  const ch = session.challenges.find((c) => c.challengeId === r.challengeId);
  if (ch.check !== "validity_window") return r;
  return { ...r, output: { valid: Date.parse(ch.input.credential.validFrom) <= Date.parse(now) && Date.parse(now) <= Date.parse(ch.input.credential.validUntil) } };
});
ok("a validity answer from the dates alone fails", await failsCheck("validity_window", byYear));

const sidecarIn = session.challenges.find((c) => c.check === "sidecar_allow_deny").input;
const signEverything = { results: sidecarIn.intents.map((intent) => ({ credential: implCredential(intent) })) };
ok("signing every sidecar intent fails", await failsCheck("sidecar_allow_deny", replace("sidecar_allow_deny", signEverything)));
const refuseEverything = { results: sidecarIn.intents.map(() => ({ rejected: true, reason: "x" })) };
ok("refusing every sidecar intent fails", await failsCheck("sidecar_allow_deny", replace("sidecar_allow_deny", refuseEverything)));

// Canonicalization by a writer that sorts keys but not inside arrays fails.
const shallow = (v) => (v && typeof v === "object" && !Array.isArray(v))
  ? "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + shallow(v[k])).join(",") + "}"
  : JSON.stringify(v);
const shallowCanon = honest.map((r) => {
  const ch = session.challenges.find((c) => c.challengeId === r.challengeId);
  return ch.check === "canonicalization" ? { ...r, output: shallow(ch.input) } : r;
});
ok("a JSON writer that does not sort inside arrays fails canonicalization", await failsCheck("canonicalization", shallowCanon));

// The registered DID is bound to the registered key.
let refused = false;
try {
  buildSession(core, { ...implementation, did: issuer.did_key }, now);
} catch {
  refused = true;
}
ok("a did:key that is not the registered key is refused", refused);
const webSession = buildSession(core, { ...implementation, did: "did:web:somebody-else.example" }, now);
const webMinted = buildConformanceCredential({
  implementation: webSession.implementation, level: "L1", issuerDid: "did:web:vouch-protocol.com:conformance",
  nowIso: now, validUntilIso: "2027-07-03T00:00:00Z", transcriptHash: "0",
});
ok("a did:web that cannot be checked is left out of the minted subject", webMinted.credentialSubject.id === "git:vouch-protocol/vouch@abc123");
const noDid = buildSession(core, { ...implementation, did: undefined }, now);
ok("with no DID the key's own did:key is used", noDid.implementation.did === impl.did_key);

const unrelated = implCredential({ action: "anything", target: "unrelated", resource: "https://unrelated.example" });
ok("a credential over another intent fails sign_verify", await failsCheck("sign_verify", replace("sign_verify", unrelated)));
const stale = JSON.parse(core.sign(JSON.stringify({
  ...JSON.parse(JSON.stringify(implCredential(session.challenges.find((c) => c.check === "sign_verify").input.intent))),
  proof: undefined, validFrom: "2020-01-01T00:00:00Z", validUntil: "2020-01-01T00:05:00Z",
}), impl.seed_b64, `${impl.did_key}#key-1`, "2020-01-01T00:00:00Z"));
ok("an expired credential over the right intent fails sign_verify", await failsCheck("sign_verify", replace("sign_verify", stale)));

const revocationIn = session.challenges.find((c) => c.check === "revocation").input;
const honestList = buildStatusList(revocationIn);
const unsignedList = { ...honestList, statusListCredential: { ...honestList.statusListCredential, proof: undefined } };
ok("an unsigned status list fails", await failsCheck("revocation", replace("revocation", unsignedList)));
const otherIndices = buildStatusList({ ...revocationIn, revokedIndex: (revocationIn.revokedIndex + 7) % 4096, activeIndex: (revocationIn.activeIndex + 9) % 4096 });
ok("a list for other indices fails", await failsCheck("revocation", replace("revocation", otherIndices)));
const otherList = buildStatusList({ ...revocationIn, statusListId: "https://static.example/list" });
ok("a list with another id fails", await failsCheck("revocation", replace("revocation", otherList)));

const delegationIn = session.challenges.find((c) => c.check === "delegation_narrowing").input;
const broader = delegatedChild({ ...delegationIn, narrowedIntent: { action: "delete", target: "*", resource: "https://evil.example/" } });
ok("a broader child fails delegation", await failsCheck("delegation_narrowing", replace("delegation_narrowing", broader)));
const noGrant = JSON.parse(JSON.stringify(delegatedChild(delegationIn)));
delete noGrant.credentialSubject.delegationChain[0].parentCredential;
const resigned = JSON.parse(core.sign(JSON.stringify({ ...noGrant, proof: undefined }), impl.seed_b64, `${impl.did_key}#key-1`, now));
ok("a child without the signed grant fails delegation", await failsCheck("delegation_narrowing", replace("delegation_narrowing", resigned)));

const auditIn = session.challenges.find((c) => c.check === "audit_trail").input;
const otherTrail = { entries: await auditEntries(auditIn.actions.map((a) => ({ ...a, resource: "something_else" }))) };
ok("a trail of other actions fails", await failsCheck("audit_trail", replace("audit_trail", otherTrail)));

// The worker is no signature oracle: registering a probe's own key and
// submitting the probe as a sign_verify answer gives the same refusal and the
// same detail whether its signature is good or not.
const probes = session.challenges.filter((c) => c.check === "validity_window").map((c) => c.input);
const answers = new Set();
for (const p of probes) {
  const s = buildSession(core, { name: "o", repo: "o/o", commit: "0", did: p.credential.issuer, publicKeyB64: p.publicKeyB64 }, now);
  const r = (await recheck(core, s, [{ challengeId: "sign-0", output: p.credential }], now)).find((c) => c.challengeId === "sign-0");
  answers.add(`${r.pass}|${r.detail}`);
}
ok("a probe submitted as an answer tells nothing about its signature", answers.size === 1 && [...answers][0].startsWith("false|"));
const failedDetails = new Set(
  (await recheck(core, session, [], now)).map((c) => c.detail)
);
ok("every failed check gives the same detail", failedDetails.size === 1);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
