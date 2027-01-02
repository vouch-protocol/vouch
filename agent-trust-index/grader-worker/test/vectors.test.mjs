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
  TOO_LARGE,
  TOO_MANY_VALUES,
  tooManyValues,
} from "../evidence.js";
import worker from "../worker.js";
import { costliestSite, measure, summary } from "../bench/costliest-grade.mjs";

const vector = JSON.parse(
  readFileSync(new URL("../../../test-vectors/grade/vector.json", import.meta.url), "utf8")
);
const now = new Date(vector.now);

test("the worker reads the same key formats as the Python grader", () => {
  assert.deepEqual(KEY_FORMATS, vector.keyFormats);
});

for (const c of vector.cases) {
  test(`grade vector: ${c.name}`, async () => {
    // fetchedAs names what the fetch refused, by where it was.
    const markers = { TOO_LARGE, TOO_MANY_VALUES };
    const marked = Object.fromEntries(Object.entries(c.fetchedAs ?? {}).map(([where, what]) => [where, markers[what]]));
    const fetchJson = async (u) => (u in marked ? marked[u] : u in c.documents ? c.documents[u] : null);
    const document =
      "didDocumentBody" in c
        ? parseJson(new TextEncoder().encode(c.didDocumentBody))
        : "didDocument" in marked
          ? marked.didDocument
          : c.didDocument;
    const cards = c.cards.map((card, i) => marked[`card ${i}`] ?? card);
    const got = await didSignals(c.did, document, cards, fetchJson, now);
    assert.deepEqual(got, c.expected);
    assert.deepEqual(scoreSignals(got), c.scored);
  });
}

const byName = (name) => vector.cases.find((c) => c.name === name);

test("the worker counts a body's values as the Python grader does", () => {
  for (const [body, over] of vector.valueCounts) {
    assert.equal(tooManyValues(new TextEncoder().encode(body)), over, body.slice(0, 20));
  }
});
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
  // A loop stops at the cap: the first fetch and two redirects.
  await withHosts(hops("/again"), async (asked) => {
    assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000 }), null);
    assert.equal(asked.length, 3);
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
  const opts = { maxBytes: 1000, tooLarge: "BIG" };
  await withHosts(
    () => new Response("{}", { status: 200, headers: { "Content-Length": "999999" } }),
    async () => {
      assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000 }), null);
      assert.equal(await guardedFetchJson("https://a.example/x.json", opts), "BIG");
    }
  );
  await withHosts(
    () => new Response(big, { status: 200 }),
    async () => {
      assert.equal(await guardedFetchJson("https://a.example/x.json", { maxBytes: 1000 }), null);
      assert.equal(await guardedFetchJson("https://a.example/x.json", opts), "BIG");
    }
  );
  // Exactly the cap is read.
  const full = "[" + "0,".repeat(498) + "10]";
  assert.equal(full.length, 1000);
  await withHosts(
    () => new Response(full, { status: 200 }),
    async () => assert.equal((await guardedFetchJson("https://a.example/x.json", opts)).length, 499)
  );
});

test("worker: a document larger than 32 KB or of more than 500 values gets a grade that says so", async () => {
  const good = byName("real-mldsa44-key");
  const pad = "x".repeat(64 * 1024);
  const routes = {
    [DID_URL]: { ...good.didDocument, pad },
    [CARD_URL]: { ...good.cards[0], pad },
  };
  const answer = (url) =>
    url in routes ? new Response(JSON.stringify(routes[url]), { status: 200 }) : new Response("", { status: 404 });
  await withHosts(answer, async () => {
    const resp = await worker.fetch(new Request("https://grader.example/grade?domain=grade.example"));
    assert.equal(resp.status, 200);
    const report = await resp.json();
    assert.equal(report.grade, "F");
    assert.equal(report.signals.reasons.has_did, "DID document is larger than 32 KB");
    assert.equal(report.signals.reasons.card_identity, "agent card is larger than 32 KB");
  });
  // A DID document and card of more than 500 values.
  const many = Array(1001).fill(0);
  const answer3 = (url) =>
    new Response(JSON.stringify(url === DID_URL ? { ...good.didDocument, many } : { ...good.cards[0], many }), {
      status: 200,
    });
  await withHosts(answer3, async () => {
    const report = await (await worker.fetch(new Request("https://grader.example/grade?domain=grade.example"))).json();
    assert.equal(report.signals.reasons.has_did, "DID document holds more than 500 values");
    assert.equal(report.signals.reasons.card_identity, "agent card holds more than 500 values");
  });
  // A status list larger than 32 KB.
  const lists = Object.fromEntries(Object.entries(good.documents).map(([u, l]) => [u, { ...l, pad }]));
  const answer2 = (url) => {
    const body = url === DID_URL ? good.didDocument : lists[url];
    return body ? new Response(JSON.stringify(body), { status: 200 }) : new Response("", { status: 404 });
  };
  await withHosts(answer2, async () => {
    const report = await (await worker.fetch(new Request("https://grader.example/grade?domain=grade.example"))).json();
    const [url] = Object.keys(lists);
    assert.equal(report.signals.reasons.has_revocation, `status list ${url} is larger than 32 KB`);
  });
});

test("worker: one grade makes at most 35 requests, under the Free plan's 50", async () => {
  // Every status list and card redirects to a new host each time, and every
  // DID document lists two status lists (the most that are fetched).
  const good = byName("real-mldsa44-key");
  const doc = {
    ...good.didDocument,
    service: [1, 2, 3].map((i) => ({
      id: `${DID}#s${i}`,
      type: "BitstringStatusList",
      serviceEndpoint: `https://list${i}.example/s.json`,
    })),
  };
  let n = 0;
  const answer = (url) => {
    if (url === DID_URL) return new Response(JSON.stringify(doc), { status: 200 });
    n++;
    return new Response(null, { status: 302, headers: { Location: `https://hop${n}.example/x.json` } });
  };
  await withHosts(answer, async (asked, lookups) => {
    const resp = await worker.fetch(new Request("https://grader.example/grade?domain=grade.example"));
    assert.equal(resp.status, 200);
    const total = asked.length + lookups();
    // The DID document: 1 fetch and 2 lookups. Each card: a fetch on the
    // domain, already looked up, then 2 redirects to new hosts (1 fetch and 2
    // lookups each). Each status list: 3 fetches on 3 new hosts.
    assert.equal(total, 3 + 2 * (1 + 2 * 3) + 2 * (3 * 3));
  });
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

test("a DID document of 120 long base58 keys is refused before any key is read", () => {
  const vms = [];
  for (let i = 0; i < 120; i++) {
    vms.push({ id: `#k${i}`, type: "Multikey", controller: DID, publicKeyMultibase: "z" + "2".repeat(8192) });
  }
  const doc = { id: DID, verificationMethod: vms, assertionMethod: vms.map((vm) => vm.id) };
  assert.equal(identitySignals(DID, doc).reasons.has_did, "DID document has more than 8 verification methods");
  assert.equal(postQuantumSignal(doc, DID)[1], "DID document has more than 8 verification methods");
});

test("the costliest grade under the limits runs every check to its end, in a few ms", async () => {
  for (const body of Object.values(costliestSite(0))) {
    assert.ok(body.length <= 32 * 1024, `${body.length} bytes`);
    assert.ok(!tooManyValues(body), "too many values");
  }
  const { report, ms } = await measure(15);
  // Every check ran to its end: the keys were read, both lists decoded and
  // their proofs checked, and the cards' proofs checked and their digests
  // compared.
  assert.match(report.signals.reasons.has_revocation, /credentials\/status\/2\.json has a proof that does not verify/);
  assert.match(report.signals.reasons.card_identity, /changed after it was signed/);
  const s = summary(ms);
  console.log(
    `costliest grade: median ${s.median.toFixed(2)} ms of CPU, 90th percentile ${s.p90.toFixed(2)} ms, ` +
      `slowest ${s.slowest.toFixed(2)} ms`
  );
  // bench/costliest-grade.mjs is the real gate; this catches a check that
  // grows many times slower, with room for a busy test machine.
  assert.ok(s.median < 40, `${s.median} ms`);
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
    const got = await revocationSignal(good.didDocument, DID, async (u) => (u === url ? changed : null), now.getTime());
    assert.deepEqual(got, [false, expected[kind]], kind);
  }
});
