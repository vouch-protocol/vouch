// End-to-end smoke test of the test revocation registry, run with node (no
// Cloudflare): every request goes through the real routes and the real Durable
// Object code, with in-memory storage, and every answer is checked with the
// canonical core the way a verifier checks it. Run: node smoke.mjs
import { handle } from "./app.js";
import * as lib from "./lib.js";
import { loadNodeCore, request, testEnv } from "./stubs.mjs";

const core = await loadNodeCore();
const env = testEnv();
let now = Date.parse("2026-11-30T10:00:00Z");
let pass = 0;
let fail = 0;
const ok = (name, cond) => {
  console.log(`  ${cond ? "PASS" : "FAIL"}  ${name}`);
  cond ? pass++ : fail++;
};

async function get(path) {
  now += 1000;
  const res = await handle(request(path), env, core, now);
  return { status: res.status, body: res.headers.get("content-type").startsWith("application/json") ? await res.json() : await res.text() };
}

async function post(path, body) {
  now += 1000;
  const res = await handle(request(path, { method: "POST", body }), env, core, now);
  return { status: res.status, body: await res.json() };
}

const keyOf = (doc) => JSON.parse(core.decodeMultikey(doc.verificationMethod[0].publicKeyMultibase)).raw_b64;
const verifies = (cred, pub) => JSON.parse(core.verify(JSON.stringify(cred), pub, lib.isoSeconds(now), 0)).valid === true;
const status = (cred, list, pub) =>
  JSON.parse(core.checkCredentialStatus(JSON.stringify(cred), JSON.stringify({ [list.id]: list }), pub, null, lib.isoSeconds(now), 0)).reason;

console.log("index and issuer");
const page = await get("/");
ok("GET / is an HTML page that says it is a test registry", page.status === 200 && page.body.includes("Test registry."));
const index = (await get("/index.json")).body;
ok("index.json names the issuer, the lists, the samples and the API, and warns against trust by domain", index.testRegistry === true && index.trustByDomain === false && index.samples.length === 5 && index.api.length === 2);
const issuerDoc = (await get("/.well-known/did.json")).body;
const issuerPub = keyOf(issuerDoc);
ok("the issuer DID document publishes the key index.json names", issuerDoc.verificationMethod[0].publicKeyMultibase === index.issuer.publicKeyMultibase);

console.log("fixed list and samples");
const fixed = (await get("/status/fixed")).body;
const reasons = [0, 1, 2, 3].map((i) => lib.statusOf(core, lib.configFrom(env), issuerPub, fixed, i, now).reason);
ok("fixed list: 0 clear, 1 revoked, 2 clear, 3 revoked", reasons.join() === "status_ok,revoked,status_ok,revoked");
for (const entry of index.samples) {
  const cred = (await get(new URL(entry.url).pathname)).body;
  const agent = entry.issuer.includes(":agents:") ? entry.issuer.split(":").pop() : null;
  const pub = agent ? keyOf((await get(`/agents/${agent}/did.json`)).body) : issuerPub;
  let good = verifies(cred, pub);
  if (entry.statusList) good = good && status(cred, fixed, issuerPub) === (entry.expect.verify === "revoked" ? "revoked" : "status_ok");
  ok(`${entry.name}: ${entry.expect.verify}, DID-level ${entry.expect.didRevocation}`, good);
}
const didList = (await get("/.well-known/did-revocations.json")).body;
const listed = Object.fromEntries(didList.revocations.map((r) => [r.did.split(":").pop(), r]));
ok("DID-level list: revoked now, scheduled for 2030, good absent", listed.revoked && listed.revoked.effective_from === null && listed.scheduled.effective_from === lib.SCHEDULED_FROM && !listed.good);

console.log("live credential: mint, verify, revoke, verify");
const minted = await post("/api/credentials", {});
ok("mint returns a credential and a revoke token", minted.status === 201 && lib.isToken(minted.body.revokeToken));
const cred = minted.body.credential;
const listPath = new URL(minted.body.statusListCredential).pathname;
ok("the minted credential verifies", verifies(cred, issuerPub));
ok("its bit on the live list is clear", status(cred, (await get(listPath)).body, issuerPub) === "status_ok");
const stranger = await post("/api/credentials/revoke", { ...minted.body.revoke.body, revokeToken: lib.newToken() });
ok("someone without the token cannot revoke it", stranger.status === 403 && status(cred, (await get(listPath)).body, issuerPub) === "status_ok");
const revoked = await post("/api/credentials/revoke", minted.body.revoke.body);
ok("its holder revokes it with the token", revoked.status === 200 && revoked.body.revoked === true);
ok("the live list now reads it as revoked", status(cred, (await get(listPath)).body, issuerPub) === "revoked");

console.log("test agents: the three pre-issued ones only");
const mine = JSON.parse(core.generateEd25519());
const selfService = await post("/api/agents", { publicKeyMultibase: mine.multikey });
ok("there is no self-service agent registration", selfService.status === 404);
const agentDocs = await Promise.all(["good", "revoked", "scheduled"].map((n) => get(`/agents/${n}/did.json`)));
ok("good, revoked and scheduled have DID documents", agentDocs.every((d) => d.status === 200));

console.log("rate limits: one IPv6 /64 is one client");
let sixtyFour = 0;
for (let i = 0; i < lib.LIMITS.mint + 5; i++) {
  now += 1000;
  const res = await handle(request("/api/credentials", { method: "POST", ip: `2001:db8:5:6::${i.toString(16)}` }), env, core, now);
  if (res.status === 201) sixtyFour++;
}
ok(`${lib.LIMITS.mint + 5} mints from ${lib.LIMITS.mint + 5} addresses in one /64: ${sixtyFour} minted`, sixtyFour === lib.LIMITS.mint);

console.log("rotating the secret");
env.REVOCATION_SEED_B64 = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)));
const rotatedDoc = (await get("/.well-known/did.json")).body;
const rotatedPub = keyOf(rotatedDoc);
const rotatedList = await get(listPath);
ok("the live list answers at once, signed with the new key", rotatedList.status === 200 && status(cred, rotatedList.body, rotatedPub) === "revoked");
const rotatedMint = await post("/api/credentials", {});
ok("a mint answers at once, and its credential verifies with the new key", rotatedMint.status === 201 && verifies(rotatedMint.body.credential, rotatedPub));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
