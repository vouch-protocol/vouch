// Writes what the test revocation registry serves, for the Python tests
// (tests/test_revocation_registry.py): every document goes through the real
// routes and Durable Object code with the published test seed, on the host
// revocation.example, at a fixed time. Run: node fixtures.mjs --write
// (or with no flag, to print the JSON).
import { writeFileSync } from "node:fs";
import { handle } from "./app.js";
import * as lib from "./lib.js";
import { TEST_SEED_B64, loadNodeCore, request, testEnv } from "./stubs.mjs";

const core = await loadNodeCore();
const env = testEnv();
const cfg = lib.configFrom(env);
const keys = await lib.deriveKeys(core, TEST_SEED_B64);
const START = Date.parse("2026-11-30T10:00:00Z");
let now = START;

async function call(path, body) {
  const init = body === undefined ? {} : { method: "POST", body };
  const res = await handle(request(path, init), env, core, now);
  if (res.status >= 300) throw new Error(`${path} answered ${res.status}`);
  now += 1000;
  return res.json();
}

const documents = {};
for (const path of [
  "/index.json",
  "/samples/index.json",
  "/.well-known/did.json",
  "/.well-known/did-revocations.json",
  "/status/fixed",
  ...lib.PREISSUED_AGENTS.map((n) => `/agents/${n}/did.json`),
  ...lib.SAMPLES.map((s) => `/samples/${s.name}.json`),
]) {
  documents[`${cfg.base}${path}`] = await call(path);
}

const minted = await call("/api/credentials", {});
const listPath = new URL(minted.statusListCredential).pathname;
const listBefore = await call(listPath);
const revoked = await call("/api/credentials/revoke", minted.revoke.body);
const listAfter = await call(listPath);

const out = {
  about: "What the test revocation registry serves, made by revocation-registry-worker/fixtures.mjs with the published test seed. Never the live registry's keys.",
  notice: lib.NOTICE,
  seedB64: TEST_SEED_B64,
  host: cfg.host,
  issuerDid: cfg.issuerDid,
  start: lib.isoSeconds(START),
  checkAt: lib.isoSeconds(now),
  keys: {
    issuer: keys.issuer.multikey,
    agents: Object.fromEntries(lib.PREISSUED_AGENTS.map((n) => [n, keys.agents[n].multikey])),
  },
  documents,
  live: { minted, listBefore, revoked, listAfter },
};

const text = JSON.stringify(out, null, 2) + "\n";
if (process.argv.includes("--write")) {
  writeFileSync(new URL("./test/fixtures.json", import.meta.url), text);
  console.log("wrote test/fixtures.json");
} else {
  process.stdout.write(text);
}
