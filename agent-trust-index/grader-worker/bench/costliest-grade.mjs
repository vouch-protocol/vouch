// The costliest grade a site can ask for under the grader's limits, and how
// much CPU one request for it takes on Node, the closest stand-in for a
// Cloudflare Worker. The Workers Free plan allows 10 ms of CPU per request.
//
// Run with: node agent-trust-index/grader-worker/bench/costliest-grade.mjs
// It sends the request through the whole worker (worker.fetch) with the site
// and DNS stood in for, prints the median, the 90th percentile and the slowest
// run, and stops with an error when the median reaches 8 ms. The worker's
// tests build the same grade and check that every check in it runs to its end.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

import { CARD_MAX_BYTES, DID_DOCUMENT_MAX_BYTES, MAX_VALUES, STATUS_LIST_MAX_BYTES } from "../evidence.js";
import worker from "../worker.js";

const DOMAIN = "grade.example";
const DID = `did:web:${DOMAIN}`;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const vector = JSON.parse(readFileSync(new URL("../../../test-vectors/grade/vector.json", import.meta.url), "utf8"));

// Commas and brackets, the count the value limit is checked with.
const marks = (text) => [...text].filter((ch) => ch === "," || ch === "[" || ch === "{").length;

/** Fill a JSON object to `size` bytes and MAX_VALUES values with padding. */
function fill(value, size) {
  const text = JSON.stringify(value);
  const n = MAX_VALUES - marks(text) - 2;
  const each = Math.floor((size - text.length - 16) / n) - 3;
  return { ...value, padding: Array.from({ length: n }, (_, i) => `${i}`.padEnd(each, "x")) };
}

/**
 * What the costliest grade's site serves, by URL: a DID document with the
 * most verification methods the grader reads, 6 of them base58 key texts of
 * the longest length it reads (1,800 characters, the costliest key to read),
 * two status lists and two agent cards as large as the grader reads, in bytes
 * and in values, every list 64 KB once decoded, and every proof checked to its
 * end. `run` changes the key texts, so no run reuses another's work.
 */
export function costliestSite(run) {
  const good = vector.cases.find((c) => c.name === "card-best-of-two");
  const [url, lst] = Object.entries(good.documents)[0];
  const other = `https://${DOMAIN}/credentials/status/2.json`;
  const vms = [];
  for (let i = 0; i < 6; i++) {
    const text = "z5" + B58[run % 58] + B58[i % 58] + "R".repeat(1797);
    vms.push({ id: `${DID}#long-${i}`, type: "Multikey", controller: DID, publicKeyMultibase: text });
  }
  const doc = {
    ...good.didDocument,
    verificationMethod: [...vms, ...good.didDocument.verificationMethod],
    service: [
      { id: `${DID}#s1`, type: "BitstringStatusList", serviceEndpoint: url },
      { id: `${DID}#s2`, type: "BitstringStatusList", serviceEndpoint: other },
    ],
  };
  const encoded = "u" + Buffer.from(gzipSync(Buffer.alloc(64 * 1024))).toString("base64url");
  const list = fill(
    { ...lst, credentialSubject: { ...lst.credentialSubject, encodedList: encoded } },
    STATUS_LIST_MAX_BYTES
  );
  const [card1, card2] = good.cards.map((card) => fill(card, CARD_MAX_BYTES));
  const body = (v) => new TextEncoder().encode(JSON.stringify(v));
  const site = {
    [`https://${DOMAIN}/.well-known/did.json`]: body(doc),
    [`https://${DOMAIN}/.well-known/agent.json`]: body(card1),
    [`https://${DOMAIN}/.well-known/agent-card.json`]: body(card2),
    [url]: body(list),
    [other]: body(list),
  };
  if (site[`https://${DOMAIN}/.well-known/did.json`].length > DID_DOCUMENT_MAX_BYTES) {
    throw new Error("the costliest DID document is over the limit");
  }
  return site;
}

/** Serve `site` and public DNS answers in place of the network. */
function standIn(site) {
  return async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      const type = new URL(url).searchParams.get("type");
      const Answer = type === "A" ? [{ type: 1, data: "93.184.216.34" }] : [];
      return new Response(JSON.stringify({ Answer }), { status: 200 });
    }
    return url in site ? new Response(site[url], { status: 200 }) : new Response("", { status: 404 });
  };
}

/**
 * Ask the worker for the costliest grade `runs` times, after two runs to warm
 * up. Returns the last report and the CPU time of the whole process for each
 * request, in ms. Node runs hashing, signature checks and decompression on
 * helper threads, and this time counts them too.
 */
export async function measure(runs = 25) {
  const real = globalThis.fetch;
  const ms = [];
  let report = null;
  try {
    for (let run = 0; run < runs + 2; run++) {
      globalThis.fetch = standIn(costliestSite(run));
      const start = process.cpuUsage();
      const resp = await worker.fetch(new Request(`https://grade.vouch-protocol.com/grade?domain=${DOMAIN}`));
      report = await resp.json();
      const used = process.cpuUsage(start);
      if (run >= 2) ms.push((used.user + used.system) / 1000);
    }
  } finally {
    globalThis.fetch = real;
  }
  return { report, ms };
}

export function summary(ms) {
  const sorted = [...ms].sort((a, b) => a - b);
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
  return { median: at(0.5), p90: at(0.9), slowest: sorted.at(-1) };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { ms } = await measure(40);
  const s = summary(ms);
  console.log(
    `costliest grade, CPU per request: median ${s.median.toFixed(2)} ms, ` +
      `90th percentile ${s.p90.toFixed(2)} ms, slowest ${s.slowest.toFixed(2)} ms (${ms.length} runs)`
  );
  // A median of 8 ms leaves room under the 10 ms line for the spread.
  if (s.median >= 8) {
    console.error("the costliest grade's median is 8 ms of CPU or more");
    process.exit(1);
  }
}
