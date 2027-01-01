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
  guardedFetchJson,
  jcs,
  KEY_FORMATS,
  normalizeDomain,
  parseJson,
  readTyped,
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

test("a typed domain is read as the Python grader reads it", () => {
  assert.ok(vector.typedDomains.length > 10);
  for (const [typed, expected, note] of vector.typedDomains) {
    assert.equal(normalizeDomain(typed), expected, JSON.stringify(typed));
    assert.deepEqual(readTyped(typed), expected === null ? null : { domain: expected, note }, JSON.stringify(typed));
  }
});

test("worker: the answer says when a port or path was dropped, and an error is never cached", async () => {
  const { report } = await gradeOver({}, encodeURIComponent("https://grade.example:8443/a2a"));
  assert.equal(report.domain, "grade.example");
  assert.equal(report.note, "graded grade.example (the port and path are not part of this DID)");
  const plain = await gradeOver({}, "grade.example");
  assert.equal("note" in plain.report, false);
  const refused = await worker.fetch(new Request("https://grader.example/grade?domain=localhost"));
  assert.equal(refused.headers.get("Cache-Control"), "no-store");
});

test("hostIsPublic refuses every special IPv6 range and checks both lookups", async () => {
  const refused = [
    "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:db8::1", "2001:10::1", "2001:2f::1",
    "2001:2::1", "2002:c000:204::1", "3fff::1", "fc00::1", "fe80::1", "ff02::1", "::", "::1",
    "::ffff:10.0.0.1", "::ffff:a00:1", "64:ff9b::a00:1", "100::1", "not-an-address", "1::2::3",
  ];
  for (const ip of refused) {
    const answer = async (url) => {
      const type = new URL(url).searchParams.get("type");
      const Answer = type === "AAAA" ? [{ type: 28, data: ip }] : [{ type: 1, data: "93.184.216.34" }];
      return new Response(JSON.stringify({ Answer }), { status: 200 });
    };
    const real = globalThis.fetch;
    globalThis.fetch = answer;
    try {
      assert.equal(await hostIsPublic("a.example"), false, ip);
    } finally {
      globalThis.fetch = real;
    }
  }
  const real = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const type = new URL(url).searchParams.get("type");
    const Answer = type === "AAAA" ? [{ type: 28, data: "2606:4700::6810:84e5" }] : [{ type: 1, data: "93.184.216.34" }];
    return new Response(JSON.stringify({ Answer }), { status: 200 });
  };
  try {
    assert.equal(await hostIsPublic("a.example"), true);
  } finally {
    globalThis.fetch = real;
  }
});

test("worker: a domain that is not a public host name is refused", async () => {
  for (const domain of ["127.0.0.1", "localhost", "a.internal", "b%C3%BCcher.example", ""]) {
    const resp = await worker.fetch(new Request(`https://grader.example/grade?domain=${domain}`));
    assert.equal(resp.status, 400, domain);
    assert.equal(resp.headers.get("Access-Control-Allow-Origin"), "*");
  }
});

// ---------------------------------------------------------------------------
// Hostile hosts: slow, redirecting, oversized, broken
// ---------------------------------------------------------------------------

/** Replace fetch with `answer(url, init)`; DNS-over-HTTPS says `ip` for every
 * name, or the address `ips[host]` names. */
async function withHosts(answer, run, ips = {}) {
  const real = globalThis.fetch;
  const asked = [];
  let lookups = 0;
  globalThis.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      lookups++;
      const q = new URL(url).searchParams;
      const ip = ips[q.get("name")] ?? "93.184.216.34";
      const Answer = q.get("type") === "A" ? [{ type: 1, data: ip }] : [];
      return new Response(JSON.stringify({ Answer }), { status: 200 });
    }
    asked.push(url);
    return answer(url, init);
  };
  // Node does not wait for AbortSignal.timeout's timer, so keep it running.
  const alive = setInterval(() => {}, 50);
  try {
    return await run(asked, () => lookups);
  } finally {
    clearInterval(alive);
    globalThis.fetch = real;
  }
}

/** A body that sends one byte, then waits until the request is stopped. */
function stalledBody(signal) {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array([0x7b]));
      signal?.addEventListener("abort", () => controller.error(signal.reason));
    },
  });
}

const SLOW = { maxBytes: 1000, timeoutMs: 100 };

test("fetch: a host that never answers is given up at the deadline", async () => {
  const never = (url, init) =>
    new Promise((_, reject) => init.signal?.addEventListener("abort", () => reject(init.signal.reason)));
  await withHosts(never, async () => {
    const start = Date.now();
    assert.equal(await guardedFetchJson("https://slow.example/x.json", SLOW), null);
    assert.ok(Date.now() - start < 3000);
  });
});

test("fetch: a host that sends its body slowly is given up, with no error", async () => {
  const drip = (url, init) => new Response(stalledBody(init.signal), { status: 200 });
  await withHosts(drip, async () => {
    const start = Date.now();
    assert.equal(await guardedFetchJson("https://slow.example/x.json", SLOW), null);
    assert.ok(Date.now() - start < 3000);
  });
});

test("fetch: a connection dropped in the body is nothing fetched", async () => {
  const broken = () =>
    new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array([0x7b]));
          controller.error(new TypeError("connection reset"));
        },
      }),
      { status: 200 }
    );
  await withHosts(broken, async () => {
    assert.equal(await guardedFetchJson("https://a.example/x.json", SLOW), null);
  });
});

test("fetch: redirects are checked hop by hop and capped", async () => {
  const hops = (target) => () => new Response(null, { status: 302, headers: { Location: target } });
  // A loop stops at the cap.
  await withHosts(hops("/again"), async (asked) => {
    assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000 }), null);
    assert.equal(asked.length, 4);
  });
  // No redirect at all for the DID document.
  await withHosts(hops("https://a.example/y.json"), async (asked) => {
    assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000, maxRedirects: 0 }), null);
    assert.equal(asked.length, 1);
  });
  // Never to http, to a user name, to a private address, or to a bad URL.
  for (const target of ["http://a.example/y.json", "https://u:p@a.example/y", "https://inside.example/", "https://[::1]/", "https://%zz/"]) {
    await withHosts(
      hops(target),
      async (asked) => {
        assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000 }), null, target);
        assert.deepEqual(asked, ["https://a.example/x.json"], target);
      },
      { "inside.example": "10.0.0.7" }
    );
  }
});

test("fetch: a body larger than the cap is refused, declared or not", async () => {
  const big = "[" + "0,".repeat(600) + "0]";
  await withHosts(
    () => new Response("{}", { status: 200, headers: { "Content-Length": "999999" } }),
    async () => assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000 }), null)
  );
  await withHosts(
    () => new Response(big, { status: 200 }),
    async () => assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000 }), null)
  );
});

test("fetch: a body nested too deeply is not JSON", async () => {
  const deep = "[".repeat(513) + "]".repeat(513);
  await withHosts(
    () => new Response(deep, { status: 200 }),
    async () => {
      const got = await guardedFetchJson("https://a.example/x.json", { maxBytes: 4096, notJson: "NOT" });
      assert.equal(got, "NOT");
    }
  );
});

test("worker: a slow card host does not stop the grade, and each host is looked up once", async () => {
  const good = byName("real-mldsa44-key");
  const routes = { [DID_URL]: good.didDocument, ...good.documents };
  const answer = (url, init) => {
    if (url in routes) return new Response(JSON.stringify(routes[url]), { status: 200 });
    if (url.includes("agent")) return new Response(stalledBody(init.signal), { status: 200 });
    return new Response("not found", { status: 404 });
  };
  const real = AbortSignal.timeout;
  AbortSignal.timeout = () => real.call(AbortSignal, 200);
  try {
    await withHosts(answer, async (asked, lookups) => {
      const resp = await worker.fetch(new Request("https://grader.example/grade?domain=grade.example"));
      assert.equal(resp.status, 200);
      const report = await resp.json();
      assert.equal(report.grade, "A");
      assert.equal(report.signals.card_identity, "no");
      assert.equal(lookups(), 2); // one A and one AAAA lookup for grade.example
    });
  } finally {
    AbortSignal.timeout = real;
  }
});

test("worker: when every fetch fails, the answer is still a grade", async () => {
  const real = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error("network down");
  };
  try {
    // Every fetch fails: still a grade, with nothing found.
    const resp = await worker.fetch(new Request("https://grader.example/grade?domain=grade.example"));
    assert.equal(resp.status, 200);
    assert.equal((await resp.json()).grade, "F");
  } finally {
    globalThis.fetch = real;
  }
});

test("a hostile DID document of long base58 keys is read quickly", () => {
  const vms = [];
  for (let i = 0; i < 120; i++) {
    vms.push({ id: `#k${i}`, type: "Multikey", controller: DID, publicKeyMultibase: "z" + "2".repeat(8192) });
  }
  const doc = { id: DID, verificationMethod: vms, assertionMethod: vms.map((vm) => vm.id) };
  const start = Date.now();
  assert.equal(identitySignals(DID, doc).has_verification_method, false);
  assert.equal(postQuantumSignal(doc, DID)[0], false);
  assert.ok(Date.now() - start < 4000, `${Date.now() - start} ms`);
});

test("a proof @context of 130,000 values gives the same answer as Python, not an error", async () => {
  const good = byName("real-mldsa44-key");
  const [url, lst] = Object.entries(good.documents)[0];
  const wide = new Array(130000).fill("a");
  const expected = {
    text: `status list ${url} has a proof that does not verify against #key-1`,
    number: `status list ${url} has a proof whose @context holds a number`,
  };
  for (const [kind, context] of [["text", wide], ["number", [...wide, 1]]]) {
    const changed = { ...lst, proof: { ...lst.proof, "@context": context } };
    assert.ok(JSON.stringify(changed).length < 1024 * 1024);
    const got = await revocationSignal(good.didDocument, DID, async (u) => (u === url ? changed : null), now.getTime());
    assert.deepEqual(got, [false, expected[kind]], kind);
  }
});
