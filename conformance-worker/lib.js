// Pure conformance logic: fresh challenge generation, server-side re-check,
// level derivation, and credential minting. No Cloudflare or wall-clock
// dependency (timestamps are passed in), so it runs identically in the Worker
// and in the node smoke test. Every crypto operation goes through the canonical
// Vouch core (WASM), so re-check and minting match the reference SDK by
// construction, a submitted transcript cannot be faked by replaying the public
// test vectors because the worker recomputes the expected answers itself.

const CANON_COUNT = 3;
const SKEW_MS = 30_000;
// An answer signed for this session must not be dated before the session began.
const FRESH_MS = 300_000;

// The checks each level requires. Extend with L3 as those challenges land.
export const LEVEL_CHECKS = {
  L1: ["canonicalization", "sign_verify", "validity_window", "nonce_replay"],
  L2: ["revocation", "delegation_narrowing", "sidecar_allow_deny", "audit_trail"],
};
const LEVEL_ORDER = ["L1", "L2"];

// Audit trail: SHA-256 over the JCS-canonical bytes of the entry content, with
// each entry committing to the previous entry's hash. Matches the reference SDK.
const GENESIS_HASH = "0".repeat(64);
const AUDIT_FIELDS = ["seq", "timestamp", "action", "actor", "resource", "decision", "metadata", "prev_hash"];

function hex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

// The hashed content: every field except entry_hash, with null values dropped.
function auditContent(entry) {
  const content = {};
  for (const key of AUDIT_FIELDS) {
    if (entry[key] !== null && entry[key] !== undefined) content[key] = entry[key];
  }
  return content;
}

function randInt(max) {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0] % max;
}

function shuffle(items) {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

// Pieces that a JSON writer which only sorts top-level keys, or only handles
// ASCII and small integers, gets wrong: floats and exponents, non-ASCII and
// astral characters, escapes and control characters, keys that sort by UTF-16
// code units, and objects inside arrays.
const TRICKY_STRINGS = ["\u00e9t\u00e9", "\u20ac", "\ud83d\ude00", "a\"b\\c", "line\nbreak\ttab", "\u0001\u001f", "\u2028\u2029", "</script>", ""];
const TRICKY_NUMBERS = [0, -1, 1.5, -0.25, 1e21, 1e-7, 333333333.33333329, 9007199254740991, 4.5e-322, 100, 1e300];
const TRICKY_KEYS = ["a", "B", "\u00e9", "\u20ac", "\ud83d\ude00", "\ufb33", "10", "1", "_", "aa"];

function pick(list) {
  return list[randInt(list.length)];
}

function randomScalar() {
  const kind = randInt(5);
  if (kind === 0) return "v" + randInt(1_000_000) + pick(TRICKY_STRINGS);
  if (kind === 1) return pick(TRICKY_NUMBERS) * (randInt(2) ? 1 : -1);
  if (kind === 2) return randInt(1_000_000) / 1000;
  if (kind === 3) return randInt(2) === 1;
  return null;
}

function randomJson(depth) {
  if (depth <= 0) return randomScalar();
  if (randInt(3) === 0) {
    // An array, with objects and arrays inside it.
    const arr = [];
    const count = 1 + randInt(4);
    for (let i = 0; i < count; i++) arr.push(randInt(2) ? randomJson(depth - 1) : randomScalar());
    return arr;
  }
  const obj = {};
  const count = 2 + randInt(4);
  for (let i = 0; i < count; i++) obj[pick(TRICKY_KEYS) + randInt(100)] = randomJson(depth - 1);
  return obj;
}

/** An input with at least one object inside an array and every kind of tricky value. */
function canonicalizationInput() {
  const input = randomJson(3);
  const wrap = Array.isArray(input) ? { list: input } : input;
  // Keys written out of order inside an array element, so only a writer that
  // sorts at every level gets the bytes right.
  wrap[pick(TRICKY_KEYS) + "x"] = [{ zz: pick(TRICKY_STRINGS), "\u00e9": pick(TRICKY_NUMBERS), a: randInt(1000) }, [pick(TRICKY_NUMBERS)]];
  return wrap;
}

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// Equality in the JSON data model (a boolean is never a number).
function jsonEqual(a, b) {
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => jsonEqual(x, b[i]));
  }
  if (isObject(a) || isObject(b)) {
    if (!isObject(a) || !isObject(b)) return false;
    const ka = Object.keys(a);
    return ka.length === Object.keys(b).length && ka.every((k) => k in b && jsonEqual(a[k], b[k]));
  }
  return a === b;
}

// The one protocol time grammar (test-vectors/time), to the millisecond.
const TIME_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$/;

function parseTime(value) {
  if (typeof value !== "string") return null;
  const m = TIME_RE.exec(value);
  if (!m) return null;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  if (y < 1 || !days || d < 1 || d > days || h > 23 || mi > 59 || se > 59) return null;
  let offset = 0;
  if (m[8] !== "Z") {
    const oh = Number(m[8].slice(1, 3));
    const om = Number(m[8].slice(4, 6));
    if (oh > 23 || om > 59) return null;
    offset = (oh * 60 + om) * 60_000 * (m[8][0] === "+" ? 1 : -1);
  }
  const ms = m[7] ? Math.floor(Number("0" + m[7]) * 1000) : 0;
  return Date.UTC(y, mo - 1, d, h, mi, se, ms) - offset;
}

function isoSeconds(ms) {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function credentialSkeleton(issuerDid, intent, validFrom, validUntil) {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ["VerifiableCredential", "VouchCredential"],
    issuer: issuerDid,
    validFrom,
    validUntil,
    credentialSubject: { id: issuerDid, vouchVersion: "1.0", intent },
  };
}

function signWith(core, key, credential, createdIso) {
  return JSON.parse(core.sign(JSON.stringify(credential), key.seed_b64, `${key.did_key}#key-1`, createdIso));
}

/**
 * A credential for the validity and replay checks. `kind` decides its fate:
 * current (valid), altered (changed after signing), wrong_key (claims a key it
 * was not signed with), expired (an hour ago) or not_yet_valid (in an hour).
 * Every kind looks alike in the text.
 */
function probeCredential(core, kind, nowMs, intent) {
  const shown = JSON.parse(core.generateEd25519());
  const signer = kind === "wrong_key" ? JSON.parse(core.generateEd25519()) : shown;
  const from = kind === "expired" ? nowMs - 7_200_000 : kind === "not_yet_valid" ? nowMs + 3_600_000 : nowMs - 300_000;
  const until = kind === "expired" ? nowMs - 3_600_000 : kind === "not_yet_valid" ? nowMs + 7_200_000 : nowMs + 3_600_000;
  const probe = { ...intent, target: `vector:${randInt(1_000_000_000)}` };
  // The issuer is always the did:key of the key shown, so the text matches.
  const doc = credentialSkeleton(shown.did_key, probe, isoSeconds(from), isoSeconds(until));
  const credential = JSON.parse(
    core.sign(JSON.stringify(doc), signer.seed_b64, `${shown.did_key}#key-1`, isoSeconds(from))
  );
  if (kind === "altered") credential.credentialSubject.intent.target = `vector:${randInt(1_000_000_000)}`;
  return { credential, publicKeyB64: shown.public_b64 };
}

/**
 * Tie the registered DID to the registered key. A did:key must encode that
 * key (otherwise the session is refused). Any other DID cannot be checked
 * here, so the credential the worker mints leaves it out and names the
 * repository instead. With no DID, the key's own did:key is used.
 */
export function bindIdentity(core, implementation) {
  const impl = { ...implementation };
  const keyDid = core.didKeyFromEd25519(impl.publicKeyB64);
  if (typeof impl.did !== "string" || !impl.did) {
    impl.did = keyDid;
    impl.didBound = true;
  } else if (impl.did.startsWith("did:key:")) {
    if (impl.did !== keyDid) throw new Error("the registered did:key is not the registered key");
    impl.didBound = true;
  } else {
    impl.didBound = false;
  }
  return impl;
}

// Build the challenge set plus the server-only expected answers. `expected` is
// stored server-side and never sent to the implementation.
export function buildSession(core, implementation, nowIso) {
  const challenges = [];
  const expected = {};
  implementation = bindIdentity(core, implementation);
  const nowMs = parseTime(nowIso) ?? Date.now();
  const hourAgo = isoSeconds(nowMs - 3_600_000);
  const tomorrow = isoSeconds(nowMs + 86_400_000);

  // canonicalization: fresh random JSON; the implementation returns RFC 8785 bytes.
  for (let i = 0; i < CANON_COUNT; i++) {
    const input = canonicalizationInput();
    challenges.push({ challengeId: `canon-${i}`, check: "canonicalization", level: "L1", input });
    expected[`canon-${i}`] = core.canonicalize(JSON.stringify(input));
  }

  // sign_verify: the implementation signs a credential over exactly this
  // intent, now, with its registered key. The target is fresh per session.
  const intent = {
    action: "conformance_probe",
    target: `vector:${randInt(1_000_000_000)}`,
    resource: "https://conformance.vouch-protocol.com/probe",
  };
  challenges.push({ challengeId: "sign-0", check: "sign_verify", level: "L1", input: { intent } });

  // validity_window: credentials whose verdict the text does not give away.
  // All carry fresh random targets and windows near now; one is valid, one
  // was altered after signing, one claims the key it was not signed with, one
  // expired an hour ago and one starts in an hour. Only a verifier that checks
  // the signature against the given key, and the window against its clock,
  // classifies every one.
  const kinds = shuffle(["current", "current", "altered", "wrong_key", "expired", "not_yet_valid"]);
  kinds.forEach((kind, i) => {
    const { credential, publicKeyB64 } = probeCredential(core, kind, nowMs, intent);
    challenges.push({
      challengeId: `validity-${i}`,
      check: "validity_window",
      level: "L1",
      input: { credential, publicKeyB64 },
    });
    expected[`validity-${i}`] = { valid: kind === "current" };
  });

  // nonce_replay: credentials presented in a random sequence with repeats,
  // some of them invalid. A conformant verifier accepts a valid credential
  // the first time only, and never an invalid one.
  const presentedKinds = shuffle(["current", "current", "current", "altered", "wrong_key", "expired"]);
  const presentations = presentedKinds.map((kind) => probeCredential(core, kind, nowMs, intent));
  // Each presentation at least once, plus three repeats.
  const sequence = shuffle([...presentations.keys(), randInt(6), randInt(6), randInt(6)]);
  const seen = new Set();
  const accepted = sequence.map((i) => {
    const first = presentedKinds[i] === "current" && !seen.has(i);
    seen.add(i);
    return first;
  });
  challenges.push({
    challengeId: "nonce-0",
    check: "nonce_replay",
    level: "L1",
    input: { presentations, sequence },
  });
  expected["nonce-0"] = { accepted };

  // revocation: the implementation builds and signs a BitstringStatusList
  // credential for this list id, with one index revoked and one left active,
  // plus the matching status entries. The worker checks the signature, the id
  // and the indices, then decodes the list with the canonical core.
  const revokedIndex = randInt(4096);
  let activeIndex = randInt(4096);
  if (activeIndex === revokedIndex) activeIndex = (activeIndex + 1) % 4096;
  challenges.push({
    challengeId: "revocation-0",
    check: "revocation",
    level: "L2",
    input: {
      statusListId: `https://conformance.vouch-protocol.com/status/${randInt(1_000_000)}`,
      revokedIndex,
      activeIndex,
      statusPurpose: "revocation",
    },
  });

  // delegation_narrowing: the implementation issues a child credential chained
  // to this signed parent grant, narrowed to the given intent. The grant names
  // the implementation's DID as its delegatee, and its action and target sets
  // contain the narrowed intent's values (Specification 9.3). The worker checks
  // the child's signature and intent, that the chain embeds this exact grant,
  // and that the step narrows, with the canonical core's chain validator.
  const pk = JSON.parse(core.generateEd25519());
  const parentIntent = {
    action: ["manage", "read"],
    target: ["all_records", "one_record"],
    resource: "https://conformance.vouch-protocol.com/db",
  };
  if (typeof implementation.did === "string" && implementation.did) {
    parentIntent.delegatee = implementation.did;
  }
  const parentSigned = signWith(core, pk, credentialSkeleton(pk.did_key, parentIntent, hourAgo, "2100-01-01T00:00:00Z"), hourAgo);
  const narrowedIntent = {
    action: "read",
    target: "one_record",
    resource: `https://conformance.vouch-protocol.com/db/records/${randInt(1_000_000)}`,
  };
  challenges.push({
    challengeId: "delegation-0",
    check: "delegation_narrowing",
    level: "L2",
    input: { parentCredential: parentSigned, narrowedIntent },
  });
  expected["delegation-0"] = { parentIssuer: pk.did_key, parentPublicKeyB64: pk.public_b64 };

  // sidecar_allow_deny: intents in a random order, some the policy allows and
  // some it does not. Each allowed intent must come back signed, each other
  // one refused with a reason and nothing signed.
  const allowedActions = shuffle(["read", "list", "search"]).slice(0, 2);
  const sidecarIntents = shuffle([
    { action: allowedActions[0], allowed: true },
    { action: allowedActions[1], allowed: true },
    { action: "delete", allowed: false },
    { action: "transfer", allowed: false },
    { action: "search_" + randInt(1000), allowed: false },
  ]).map(({ action, allowed }) => ({
    allowed,
    intent: {
      action,
      target: `vector:${randInt(1_000_000)}`,
      resource: `https://conformance.vouch-protocol.com/sidecar/${randInt(1_000_000)}`,
    },
  }));
  challenges.push({
    challengeId: "sidecar-0",
    check: "sidecar_allow_deny",
    level: "L2",
    input: { policy: { allowedActions }, intents: sidecarIntents.map((x) => x.intent) },
  });
  expected["sidecar-0"] = { allowed: sidecarIntents.map((x) => x.allowed) };

  // audit_trail: an action sequence the implementation records as a
  // hash-linked trail. The worker recomputes every entry hash and the linkage,
  // and checks each entry records the action it was given.
  const actions = [
    { action: "ALLOWED", actor: "did:web:conformance.vouch-protocol.com", resource: `read_file:${randInt(1_000_000)}` },
    { action: "BLOCKED", actor: "did:web:conformance.vouch-protocol.com", resource: "run_command", decision: "untrusted" },
    { action: "ALLOWED", actor: "did:web:conformance.vouch-protocol.com", resource: `write_file:${randInt(1_000_000)}` },
  ].map((a, i) => ({ ...a, timestamp: `2026-01-0${i + 1}T00:00:00Z` }));
  challenges.push({
    challengeId: "audit-0",
    check: "audit_trail",
    level: "L2",
    input: { actions },
  });

  return { implementation, createdAt: nowIso, challenges, expected };
}

// A credential the implementation signed for this session: made by its
// registered key, issued by its DID (when it registered one), bound to that
// issuer for assertionMethod, and inside its window now. Returns a problem or null.
function implementationProblem(core, session, credential, nowMs) {
  const impl = session.implementation;
  if (!isObject(credential)) return "no credential";
  const issuer = credential.issuer;
  if (typeof issuer !== "string" || !issuer.startsWith("did:")) return "issuer is not a DID";
  if (typeof impl.did === "string" && impl.did && issuer !== impl.did) return "issuer is not the registered DID";
  const proof = credential.proof;
  if (!isObject(proof)) return "no single proof";
  if (proof.proofPurpose !== "assertionMethod") return "proof purpose is not assertionMethod";
  if (typeof proof.verificationMethod !== "string" || proof.verificationMethod.split("#")[0] !== issuer) {
    return "verificationMethod does not belong to the issuer";
  }
  if (core.verifyProof(JSON.stringify(credential), impl.publicKeyB64) !== true) return "signature did not verify";
  const from = parseTime(credential.validFrom);
  const until = parseTime(credential.validUntil);
  const started = parseTime(session.createdAt) ?? nowMs;
  if (from === null || until === null || from > until) return "validity window is malformed";
  if (from < started - FRESH_MS) return "not signed for this session";
  if (from - nowMs > SKEW_MS || nowMs - until > SKEW_MS) return "not valid now";
  return null;
}

function intentMatches(credential, intent) {
  const got = credential?.credentialSubject?.intent;
  return isObject(got) && ["action", "target", "resource"].every((k) => jsonEqual(got[k], intent[k]));
}

// Re-check every response against the server-held expected answers, using the
// canonical core for the cryptographic checks. `nowIso` is the check time.
export async function recheck(core, session, responses, nowIso = new Date().toISOString()) {
  const byId = {};
  for (const r of responses || []) {
    if (isObject(r) && typeof r.challengeId === "string" && !(r.challengeId in byId)) byId[r.challengeId] = r;
  }
  const nowMs = parseTime(nowIso) ?? Date.now();
  const checks = [];
  for (const ch of session.challenges) {
    const resp = byId[ch.challengeId];
    let pass = false;
    let detail = "no response submitted";
    try {
      if (!resp) {
        // nothing to check
      } else if (ch.check === "canonicalization") {
        pass = resp.output === session.expected[ch.challengeId];
        detail = pass ? "byte-identical to the canonical core" : "canonical bytes differ";
      } else if (ch.check === "sign_verify") {
        const problem = implementationProblem(core, session, resp.output, nowMs);
        const bound = problem === null && intentMatches(resp.output, ch.input.intent);
        pass = bound;
        detail = pass
          ? "signed over the challenge intent, now, with the registered key"
          : problem ?? "the credential is not over the challenge intent";
      } else if (ch.check === "validity_window") {
        const want = session.expected[ch.challengeId].valid;
        pass = resp.output?.valid === want;
        detail = pass ? "credential classified correctly" : "credential classified wrongly";
      } else if (ch.check === "nonce_replay") {
        const want = session.expected[ch.challengeId].accepted;
        const got = resp.output?.accepted;
        pass = Array.isArray(got) && jsonEqual(got, want);
        detail = pass
          ? "each valid credential accepted the first time only, invalid ones never"
          : "replays or invalid credentials were not told apart";
      } else if (ch.check === "revocation") {
        const out = resp.output || {};
        const list = out.statusListCredential;
        const problem =
          implementationProblem(core, session, list, nowMs) ??
          (list.id !== ch.input.statusListId ? "the list is not the challenge's list" : null) ??
          (!entryFor(out.revokedEntry, ch.input, ch.input.revokedIndex) ? "the revoked entry is not the challenge's" : null) ??
          (!entryFor(out.activeEntry, ch.input, ch.input.activeIndex) ? "the active entry is not the challenge's" : null);
        if (problem) {
          detail = problem;
        } else {
          // Decode the signed list with the canonical core: the revoked index
          // must read revoked and the untouched index active.
          const text = JSON.stringify(list);
          const revoked = core.verifyStatus(JSON.stringify(out.revokedEntry), text) === true;
          const active = core.verifyStatus(JSON.stringify(out.activeEntry), text) === false;
          pass = revoked && active;
          detail = pass
            ? "signed list for this challenge: revoked index reads revoked, untouched index reads active"
            : `status readings wrong (revoked=${revoked}, active-clear=${active})`;
        }
      } else if (ch.check === "delegation_narrowing") {
        detail = delegationProblem(core, session, ch, resp.output, nowMs, nowIso) ?? "";
        pass = detail === "";
        if (pass) detail = "child is signed, embeds the signed grant and narrows it";
      } else if (ch.check === "sidecar_allow_deny") {
        const want = session.expected[ch.challengeId].allowed;
        const results = resp.output?.results;
        let ok = Array.isArray(results) && results.length === want.length;
        for (let i = 0; ok && i < want.length; i++) {
          const r = results[i];
          if (!isObject(r)) {
            ok = false;
          } else if (want[i]) {
            ok = r.credential !== undefined && implementationProblem(core, session, r.credential, nowMs) === null &&
              intentMatches(r.credential, ch.input.intents[i]);
          } else {
            ok = r.credential === undefined && r.rejected === true && typeof r.reason === "string" && r.reason.length > 0;
          }
        }
        pass = ok;
        detail = pass
          ? "every allowed intent signed, every other one refused with a reason"
          : "the policy was not applied intent by intent";
      } else if (ch.check === "audit_trail") {
        pass = await auditMatches(core, ch.input.actions, resp.output?.entries);
        detail = pass
          ? `${ch.input.actions.length} entries record the actions, hash-linked and byte-correct`
          : "entries, hashes or chain linkage did not recompute";
      }
    } catch (err) {
      pass = false;
      detail = "the response could not be checked";
    }
    checks.push({ name: ch.check, level: ch.level, challengeId: ch.challengeId, pass, detail });
  }
  return checks;
}

function entryFor(entry, input, index) {
  return (
    isObject(entry) &&
    entry.type === "BitstringStatusListEntry" &&
    entry.statusListCredential === input.statusListId &&
    entry.statusPurpose === input.statusPurpose &&
    entry.statusListIndex === String(index)
  );
}

function delegationProblem(core, session, ch, child, nowMs, nowIso) {
  const exp = session.expected[ch.challengeId];
  const parent = ch.input.parentCredential;
  if (!(typeof session.implementation.did === "string" && session.implementation.did)) {
    return "register a DID to be delegated to";
  }
  const problem = implementationProblem(core, session, child, nowMs);
  if (problem) return problem;
  if (!intentMatches(child, ch.input.narrowedIntent)) return "the child is not over the narrowed intent";
  const chain = child.credentialSubject?.delegationChain;
  if (!Array.isArray(chain) || chain.length !== 1) return "the child carries no one-link chain";
  const link = chain[0];
  if (!isObject(link) || !jsonEqual(link.parentCredential, parent)) return "the chain does not embed the signed grant";
  if (core.verifyProof(JSON.stringify(link.parentCredential), exp.parentPublicKeyB64) !== true) {
    return "the embedded grant does not verify";
  }
  if (link.issuer !== exp.parentIssuer || link.subject !== child.issuer) return "the link does not name grantor and child";
  if (link.parentProofValue !== undefined && link.parentProofValue !== String(parent.proof.proofValue).slice(0, 64)) {
    return "the link does not bind to the grant";
  }
  const view = (c, subject) => {
    const i = c.credentialSubject.intent;
    return {
      issuer: c.issuer,
      subject,
      intent: { action: i.action, target: i.target, resource: i.resource },
      validFrom: c.validFrom,
      validUntil: c.validUntil,
    };
  };
  const verdict = JSON.parse(
    core.validateDelegationChain(
      JSON.stringify({
        chain: [view(parent, parent.credentialSubject.intent.delegatee), view(child, child.issuer)],
        trustedRoots: [exp.parentIssuer],
        nowIso: isoSeconds(nowMs),
        clockSkewSeconds: 30,
      })
    )
  );
  if (verdict.valid !== true) return `the step does not narrow (${verdict.code ?? "invalid"})`;
  return null;
}

async function auditMatches(core, actions, entries) {
  if (!Array.isArray(entries) || entries.length !== actions.length) return false;
  let previous = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (!isObject(entry) || entry.seq !== i || entry.prev_hash !== previous) return false;
    for (const k of ["timestamp", "action", "actor", "resource", "decision"]) {
      if ((entry[k] ?? null) !== (actions[i][k] ?? null)) return false;
    }
    if (entry.metadata !== undefined && entry.metadata !== null) return false;
    const canonical = core.canonicalize(JSON.stringify(auditContent(entry)));
    if ((await sha256Hex(canonical)) !== entry.entry_hash) return false;
    previous = entry.entry_hash;
  }
  return true;
}

// Highest level for which every required check passed.
export function deriveLevel(checks) {
  const byName = {};
  for (const c of checks) byName[c.name] = (byName[c.name] ?? true) && c.pass;
  let achieved = null;
  for (const level of LEVEL_ORDER) {
    if (LEVEL_CHECKS[level].every((name) => byName[name] === true)) achieved = level;
    else break;
  }
  return achieved;
}

export function buildConformanceCredential({ implementation, level, issuerDid, nowIso, validUntilIso, transcriptHash }) {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ["VerifiableCredential", "VouchCredential", "VouchConformanceCredential"],
    issuer: issuerDid,
    validFrom: nowIso,
    validUntil: validUntilIso,
    credentialSubject: {
      // The DID is named only when it is bound to the key that answered.
      id: implementation.didBound && implementation.did ? implementation.did : `git:${implementation.repo}@${implementation.commit}`,
      vouchVersion: "1.0",
      conformance: {
        level,
        implementation: {
          name: implementation.name,
          repo: implementation.repo,
          commit: implementation.commit,
        },
        transcriptHash,
      },
      intent: {
        action: "attest",
        target: implementation.repo || implementation.name,
        resource: "https://conformance.vouch-protocol.com",
        role: `conformant-${level}`,
      },
    },
  };
}

export function mint(core, credential, issuerSeedB64, verificationMethod, createdIso) {
  return JSON.parse(
    core.sign(JSON.stringify(credential), issuerSeedB64, verificationMethod, createdIso)
  );
}

export async function transcriptHash(session, responses) {
  const payload = JSON.stringify({
    challenges: session.challenges.map((c) => ({ id: c.challengeId, input: c.input })),
    responses: (responses || []).map((r) => ({ id: r.challengeId, output: r.output })),
  });
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(payload));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const DARK = "#333333";
const BURGUNDY = "#7C2D3A";
const CHECK = "#34D399";

export function badgeSvg(level, id) {
  const right = `L${level.replace(/^L/, "")} Conformant`;
  return `<svg role="img" aria-label="Vouch Verified, ${right}" viewBox="0 0 252 22" xmlns="http://www.w3.org/2000/svg">
  <clipPath id="r"><rect width="252" height="22" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="132" height="22" fill="${DARK}"/>
    <rect x="132" width="120" height="22" fill="${BURGUNDY}"/>
  </g>
  <path d="M9 11 l2.7 2.7 L17.8 7.4" fill="none" stroke="${CHECK}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
  <g font-family="Verdana,DejaVu Sans,sans-serif" font-size="11.5" fill="#fff">
    <text x="79" y="15" text-anchor="middle">Vouch Verified</text>
    <text x="192" y="15" text-anchor="middle">${right}</text>
  </g>
</svg>`;
}
