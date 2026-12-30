// Runs the shared grader vectors (test-vectors/grade/vector.json) through the
// worker's identity and evidence checks, then the worker itself over a stand-in
// network. Run with: node --test agent-trust-index/grader-worker/test/
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  didSignals,
  hostIsPublic,
  identitySignals,
  jcs,
  KEY_FORMATS,
  parseJson,
  postQuantumSignal,
  resolveDocument,
  revocationSignal,
  scoreSignals,
} from "../evidence.js";
import worker from "../worker.js";

const vector = JSON.parse(
  readFileSync(new URL("../../../test-vectors/grade/vector.json", import.meta.url), "utf8")
);
const now = new Date(vector.now);

test("the worker reads the same key formats as the Python grader", () => {
  assert.deepEqual(KEY_FORMATS, vector.keyFormats);
});

for (const c of vector.cases) {
  test(`grade vector: ${c.name}`, async () => {
    const fetchJson = async (u) => (u in c.documents ? c.documents[u] : null);
    const document =
      "didDocumentBody" in c ? parseJson(new TextEncoder().encode(c.didDocumentBody)) : c.didDocument;
    const got = await didSignals(c.did, document, c.cards, fetchJson, now);
    assert.deepEqual(got, c.expected);
    assert.deepEqual(scoreSignals(got), c.scored);
  });
}

const byName = (name) => vector.cases.find((c) => c.name === name);
const DID = "did:web:grade.example";

test("any other id is not this DID's document", async () => {
  const good = byName("real-mldsa44-key");
  const ids = [
    undefined,
    null,
    "",
    "did:web:Grade.Example",
    "DID:WEB:grade.example",
    "did:web:grade.example:agents:one",
    "did:web:grade.example/agents/one",
    "did:web:grade.example#key-1",
    "did:web:grade.example.",
    "did:web:grade.example ",
    "did:web:grade.example\n",
    "did:web:grade.example\u0000",
    "did:web:grade.exampl\u0435",
    "did:web:www.grade.example",
    "https://grade.example",
    ["did:web:grade.example"],
    { id: "did:web:grade.example" },
    true,
    0,
  ];
  for (const id of ids) {
    const doc = { ...good.didDocument, id };
    const asked = [];
    const fetchJson = async (u) => {
      asked.push(u);
      return good.documents[u] ?? null;
    };
    const got = await didSignals(DID, doc, good.cards, fetchJson, now);
    assert.deepEqual(scoreSignals(got), byName("no-document").scored, JSON.stringify(id));
    assert.equal(got.did, null);
    assert.equal(got.pq_ready || got.has_revocation || got.has_card_identity, false);
    assert.ok(got.reasons.has_did.startsWith("DID document "));
    assert.deepEqual(asked, []);
  }
});

test("each check refuses another DID's document", async () => {
  const good = byName("real-mldsa44-key");
  const doc = { ...good.didDocument, id: "did:web:other.example" };
  const why = "DID document id is did:web:other.example, not did:web:grade.example";
  assert.deepEqual(postQuantumSignal(doc, DID), [false, why]);
  assert.deepEqual(await revocationSignal(doc, DID, async () => null, now.getTime()), [false, why]);
});

test("a reason quotes only a short printable id", () => {
  for (const id of ["did:web:grade.example\u001b[2J", "did:web:" + "a".repeat(250), "did:web:gr\u00e4de"]) {
    assert.deepEqual(resolveDocument({ id }, DID), [null, "DID document id is not did:web:grade.example"]);
  }
});

test("a malformed verificationMethod is not a DID document", () => {
  for (const listed of [null, {}, "", "#key-1", 7, ["#key-1"], [null], [[]]]) {
    assert.deepEqual(resolveDocument({ id: DID, verificationMethod: listed }, DID), [
      null,
      "DID document has a malformed verificationMethod",
    ]);
  }
});

test("a verification method holding a private key never counts", () => {
  const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
  const privateKeys = [
    { type: "JsonWebKey2020", publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: "AA", d: "AA" } },
    { type: "Multikey", publicKeyMultibase: "u" + b64u([0x9d, 0x26, ...new Array(64).fill(0)]) },
  ];
  for (const vm of privateKeys) {
    const doc = { id: DID, verificationMethod: [{ ...vm, id: `${DID}#key-1`, controller: DID }] };
    const signals = identitySignals(DID, doc);
    assert.equal(signals.has_verification_method, false);
    assert.equal(signals.reasons.has_verification_method, "verification method #key-1 holds a private key");
    assert.equal(scoreSignals(signals).score, 60);
  }
});

// ---------------------------------------------------------------------------
// The worker over a stand-in network
// ---------------------------------------------------------------------------

/** Replace fetch: DNS-over-HTTPS answers a public address for every name, and
 * `routes` maps a URL to a JSON body or to { redirect: url }. */
async function withNetwork(routes, run) {
  const real = globalThis.fetch;
  const asked = [];
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      const type = new URL(url).searchParams.get("type");
      const Answer = type === "A" ? [{ type: 1, data: "93.184.216.34" }] : [];
      return new Response(JSON.stringify({ Answer }), { status: 200 });
    }
    asked.push(url);
    if (!(url in routes)) return new Response("not found", { status: 404 });
    const route = routes[url];
    if (route && route.redirect) {
      return new Response(null, { status: 302, headers: { Location: route.redirect } });
    }
    return new Response(JSON.stringify(route), { status: 200 });
  };
  try {
    return await run(asked);
  } finally {
    globalThis.fetch = real;
  }
}

async function gradeOver(routes, domain = "grade.example") {
  return withNetwork(routes, async (asked) => {
    const resp = await worker.fetch(new Request(`https://grader.example/grade?domain=${domain}`));
    assert.equal(resp.status, 200);
    return { report: await resp.json(), asked };
  });
}

const DID_URL = "https://grade.example/.well-known/did.json";
const CARD_URL = "https://grade.example/.well-known/agent-card.json";

test("worker: a domain serving its own document keeps its grade", async () => {
  const good = byName("real-mldsa44-key");
  const routes = { [DID_URL]: good.didDocument, [CARD_URL]: good.cards[0], ...good.documents };
  for (const domain of ["grade.example", "Grade.EXAMPLE"]) {
    const { report } = await gradeOver(routes, domain);
    assert.equal(report.score, 100);
    assert.equal(report.grade, "A");
    assert.equal(report.signals.did, DID);
    assert.equal(report.signals.method, "did:web, Ed25519 (JWK)");
    assert.equal(report.signals.reasons.has_did, "DID document id is did:web:grade.example");
  }
});

test("worker: another domain's document earns nothing", async () => {
  const other = byName("document-of-another-domain");
  const routes = { [DID_URL]: other.didDocument, [CARD_URL]: other.cards[0], ...other.documents };
  const { report, asked } = await gradeOver(routes);
  const why = "DID document id is did:web:other.example, not did:web:grade.example";
  assert.equal(report.score, 0);
  assert.equal(report.grade, "F");
  assert.deepEqual(report.breakdown, { resolvable_did: 0, valid_verification_method: 0 });
  assert.equal(report.signals.has_did, false);
  assert.equal(report.signals.has_verification_method, false);
  assert.equal(report.signals.did, null);
  assert.equal(report.signals.method, null);
  assert.equal(report.signals.pq_ready, false);
  assert.equal(report.signals.has_revocation, false);
  assert.equal(report.signals.reasons.has_did, why);
  assert.ok(report.fixes[0].endsWith(`Found: ${why}.`));
  assert.ok(!asked.some((u) => u in other.documents));
});

test("worker: the DID document is not fetched through a redirect", async () => {
  const good = byName("real-mldsa44-key");
  const elsewhere = "https://www.grade.example/.well-known/did.json";
  const { report, asked } = await gradeOver({
    [DID_URL]: { redirect: elsewhere },
    [elsewhere]: good.didDocument,
  });
  assert.equal(report.score, 0);
  assert.equal(report.signals.reasons.has_did, "no DID document");
  assert.ok(!asked.includes(elsewhere));
});

test("jcs matches the shared JCS vectors", () => {
  const jv = JSON.parse(
    readFileSync(new URL("../../../test-vectors/jcs/vectors.json", import.meta.url), "utf8")
  );
  const cases = jv.vectors || jv.cases || jv;
  let checked = 0;
  for (const v of cases) {
    const input = v.input;
    const expected = v.canonical ?? v.expected ?? v.output;
    if (input === undefined || typeof expected !== "string") continue;
    assert.equal(jcs(input), expected, v.name || v.description);
    checked++;
  }
  assert.ok(checked > 0);
});

test("hostIsPublic refuses literals and internal names without a lookup", async () => {
  for (const h of ["127.0.0.1", "10.0.0.1", "[::1]", "localhost", "a.local", "metadata.internal"]) {
    assert.equal(await hostIsPublic(h), false, h);
  }
});
