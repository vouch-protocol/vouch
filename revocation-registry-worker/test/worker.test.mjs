import assert from "node:assert/strict";
import { test } from "node:test";

import { handle } from "../app.js";
import * as lib from "../lib.js";
import { MemoryNamespace, MemoryState, TEST_SEED_B64, loadNodeCore, request, testEnv } from "../stubs.mjs";
import { RevocationRegistry, configureCore } from "../registry.js";

const core = await loadNodeCore();
const keys = await lib.deriveKeys(core, TEST_SEED_B64);
const PUB = keys.issuer.public_b64;
const NOW = Date.parse("2026-11-30T10:00:00Z"); // a Monday
const MONDAY = "2026-11-30";
const LIVE = `https://revocation.example/status/live/${MONDAY}`;
const OTHER_SEED = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)));

async function call(env, path, opts = {}, now = NOW) {
  const res = await handle(request(path, opts), env, core, now);
  const text = await res.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {}
  return { status: res.status, headers: res.headers, body, text };
}

function statusReason(credential, list, now = NOW, pub = PUB) {
  return JSON.parse(
    core.checkCredentialStatus(JSON.stringify(credential), JSON.stringify({ [list.id]: list }), pub, null, lib.isoSeconds(now), 0)
  ).reason;
}

async function mint(env, ip = "192.0.2.10", now = NOW) {
  const res = await call(env, "/api/credentials", { method: "POST", ip }, now);
  assert.equal(res.status, 201, JSON.stringify(res.body));
  return res.body;
}

const week = (env) => env.REGISTRY.object(`live:${MONDAY}`);

/** What a week's object has handed out: its count, and how many token hashes it keeps. */
async function handedOut(env) {
  const s = week(env).state.storage;
  return { count: (await s.get("count")) || 0, tokens: (await s.list({ prefix: "token:" })).size };
}

test("the issuer DID document binds the derived key for assertions and says it is a test registry", async () => {
  const { status, body, headers } = await call(testEnv(), "/.well-known/did.json");
  assert.equal(status, 200);
  assert.equal(headers.get("access-control-allow-origin"), "*");
  assert.equal(body.id, "did:web:revocation.example");
  assert.equal(body.verificationMethod[0].publicKeyMultibase, keys.issuer.multikey);
  assert.equal(body.verificationMethod[0].controller, body.id);
  assert.deepEqual(body.assertionMethod, ["did:web:revocation.example#key-1"]);
  const statusService = body.service.find((s) => s.type === "BitstringStatusList");
  assert.equal(statusService.serviceEndpoint, "https://revocation.example/status/fixed");
  for (const s of body.service) assert.equal(s.description, lib.NOTICE);
  assert.match(lib.NOTICE, /Never trust this host or its DIDs by domain\./);
});

test("the index page and index.json describe the registry and warn against trust by domain", async () => {
  const env = testEnv();
  const page = await call(env, "/");
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-type"), /^text\/html/);
  assert.match(page.headers.get("content-security-policy"), /default-src 'none'/);
  for (const text of [
    "Test registry.",
    "no org or domain trust rule should cover vouch-protocol.com subdomains",
    "did:web:revocation.example",
    "/status/fixed",
    `/status/live/${MONDAY}`,
    "credential-revoked",
    "/api/credentials/revoke",
    "vouch verify credential-good.json",
    "--offline",
  ]) {
    assert.ok(page.text.includes(text), text);
  }
  assert.ok(!page.text.includes("/api/agents"));
  const doc = (await call(env, "/index.json")).body;
  assert.equal(doc.testRegistry, true);
  assert.equal(doc.trustByDomain, false);
  assert.equal(doc.trustNote, lib.TRUST_NOTE);
  assert.equal(doc.issuer.publicKeyMultibase, keys.issuer.multikey);
  assert.deepEqual(doc.statusLists.fixed.revokedIndexes, ["1", "3"]);
  assert.deepEqual(
    doc.api.map((a) => a.url),
    ["https://revocation.example/api/credentials", "https://revocation.example/api/credentials/revoke"]
  );
  assert.deepEqual(Object.keys(doc.agents), ["good", "revoked", "scheduled"]);
  const samples = (await call(env, "/samples/index.json")).body;
  assert.deepEqual(samples.samples, doc.samples);
});

test("every pre-issued sample is served and checks out as the index says", async () => {
  const env = testEnv();
  const fixed = (await call(env, "/status/fixed")).body;
  const index = (await call(env, "/samples/index.json")).body;
  for (const entry of index.samples) {
    const { status, body } = await call(env, new URL(entry.url).pathname);
    assert.equal(status, 200, entry.name);
    assert.ok(body.description.includes(lib.NOTICE));
    const signer = entry.issuer === "did:web:revocation.example" ? null : entry.issuer.split(":").pop();
    const doc = (await call(env, signer ? `/agents/${signer}/did.json` : "/.well-known/did.json")).body;
    const pub = JSON.parse(core.decodeMultikey(doc.verificationMethod[0].publicKeyMultibase)).raw_b64;
    assert.equal(JSON.parse(core.verify(JSON.stringify(body), pub, lib.isoSeconds(NOW), 0)).valid, true, entry.name);
    if (entry.statusList) {
      assert.equal(statusReason(body, fixed), entry.expect.verify === "revoked" ? "revoked" : "status_ok", entry.name);
    }
  }
  assert.equal((await call(env, "/samples/nope.json")).status, 404);
  assert.equal((await call(env, "/samples/__proto__.json")).status, 404);
});

test("the DID-level list carries the revoked and scheduled agents, with no Durable Object behind it", async () => {
  // No REGISTRY binding at all: the Worker writes this list itself.
  const env = testEnv({ REGISTRY: undefined });
  const { status, body, headers } = await call(env, "/.well-known/did-revocations.json");
  assert.equal(status, 200);
  assert.equal(headers.get("cache-control"), "public, max-age=60");
  const dids = body.revocations.map((r) => r.did);
  assert.deepEqual(dids, ["did:web:revocation.example:agents:revoked", "did:web:revocation.example:agents:scheduled"]);
  assert.equal(body.updated_at, lib.PREISSUED_REVOKED_AT);
  const later = (await call(env, "/.well-known/did-revocations.json", {}, NOW + 9 * lib.DAY)).text;
  assert.equal(later, (await call(env, "/.well-known/did-revocations.json")).text, "the same bytes every time");
});

test("self-service test agents are gone: only the three pre-issued agents exist", async () => {
  const env = testEnv();
  const mine = JSON.parse(core.generateEd25519());
  const reg = await call(env, "/api/agents", { method: "POST", body: { publicKeyMultibase: mine.multikey } });
  assert.equal(reg.status, 404);
  const rev = await call(env, "/api/agents/revoke", {
    method: "POST",
    body: { did: "did:web:revocation.example:agents:good", revokeToken: lib.newToken() },
  });
  assert.equal(rev.status, 404);
  for (const name of ["good", "revoked", "scheduled"]) {
    const doc = await call(env, `/agents/${name}/did.json`);
    assert.equal(doc.status, 200, name);
    assert.equal(doc.body.verificationMethod[0].publicKeyMultibase, keys.agents[name].multikey);
  }
  for (const path of ["/agents/live-0123456789abcdef0123/did.json", "/agents/Good/did.json", "/agents/issuer/did.json", "/agents/__proto__/did.json"]) {
    assert.equal((await call(env, path)).status, 404, path);
  }
  assert.deepEqual([...env.REGISTRY.objects.keys()].filter((n) => !n.startsWith("rate:")), [], "no agent state anywhere");
});

test("a minted credential verifies, then reads revoked once its token revokes it", async () => {
  const env = testEnv();
  const minted = await mint(env);
  assert.equal(minted.notice, lib.NOTICE);
  assert.ok(lib.isToken(minted.revokeToken));
  const cred = minted.credential;
  assert.equal(cred.credentialStatus.statusListCredential, LIVE);
  assert.equal(cred.credentialStatus.statusListIndex, minted.statusListIndex);
  assert.equal(Date.parse(cred.validUntil) - NOW, lib.LIVE_CREDENTIAL_HOURS * lib.HOUR);
  assert.equal(JSON.parse(core.verify(JSON.stringify(cred), PUB, lib.isoSeconds(NOW), 0)).valid, true);

  const before = (await call(env, `/status/live/${MONDAY}`, {}, NOW + 1000)).body;
  assert.equal(statusReason(cred, before, NOW + 1000), "status_ok");

  // The wrong token changes nothing.
  const wrong = await call(env, "/api/credentials/revoke", { method: "POST", body: { ...minted.revoke.body, revokeToken: lib.newToken() } });
  assert.equal(wrong.status, 403);
  const still = (await call(env, `/status/live/${MONDAY}`, {}, NOW + 2000)).body;
  assert.equal(statusReason(cred, still, NOW + 2000), "status_ok");

  const ok = await call(env, "/api/credentials/revoke", { method: "POST", body: minted.revoke.body }, NOW + 3000);
  assert.equal(ok.status, 200);
  assert.equal(ok.body.revoked, true);
  assert.equal(ok.body.alreadyRevoked, false);
  const after = (await call(env, `/status/live/${MONDAY}`, {}, NOW + 4000)).body;
  assert.equal(statusReason(cred, after, NOW + 4000), "revoked");
  assert.notEqual(after.proof.proofValue, before.proof.proofValue, "signed again on change");

  const again = await call(env, "/api/credentials/revoke", { method: "POST", body: minted.revoke.body }, NOW + 5000);
  assert.equal(again.status, 200);
  assert.equal(again.body.alreadyRevoked, true);
});

test("one credential's token never revokes another", async () => {
  const env = testEnv();
  const a = await mint(env, "192.0.2.11");
  const b = await mint(env, "192.0.2.12");
  assert.notEqual(a.statusListIndex, b.statusListIndex);
  const cross = await call(env, "/api/credentials/revoke", {
    method: "POST",
    body: { ...b.revoke.body, revokeToken: a.revokeToken },
  });
  assert.equal(cross.status, 403);
  const unminted = String((Number(a.statusListIndex) + 1) % lib.STATUS_LIST_BITS);
  const free = await call(env, "/api/credentials/revoke", {
    method: "POST",
    body: { ...a.revoke.body, statusListIndex: unminted === b.statusListIndex ? "0" : unminted },
  });
  assert.equal(free.status, 403);
  const list = (await call(env, `/status/live/${MONDAY}`)).body;
  assert.equal(statusReason(a.credential, list), "status_ok");
  assert.equal(statusReason(b.credential, list), "status_ok");
});

test("revoke requests are checked before anything changes", async () => {
  const env = testEnv();
  const minted = await mint(env);
  const body = minted.revoke.body;
  const cases = [
    [{ ...body, statusListCredential: "https://revocation.example/status/fixed" }, 400],
    [{ ...body, statusListCredential: "https://revocation.example/status/live/2026-11-16" }, 400],
    [{ ...body, statusListCredential: "https://other.example/status/live/2026-11-30" }, 400],
    [{ ...body, statusListIndex: Number(body.statusListIndex) }, 400],
    [{ ...body, statusListIndex: "0" + body.statusListIndex }, 400],
    [{ ...body, revokeToken: "x" }, 403],
    [{ ...body, revokeToken: undefined }, 403],
    ["[]", 400],
    ["not json", 400],
    ["", 400],
  ];
  for (const [payload, want] of cases) {
    const res = await call(env, "/api/credentials/revoke", { method: "POST", body: payload });
    assert.equal(res.status, want, JSON.stringify(payload).slice(0, 120));
  }
  const list = (await call(env, `/status/live/${MONDAY}`)).body;
  assert.equal(statusReason(minted.credential, list), "status_ok");
});

test("live lists are signed again every 12 hours, are valid 24 hours, and only two weeks are served", async () => {
  const env = testEnv();
  const first = (await call(env, `/status/live/${MONDAY}`)).body;
  assert.equal(Date.parse(first.validUntil) - NOW, lib.LIVE_LIST_HOURS * lib.HOUR);
  assert.equal(NOW - Date.parse(first.validFrom), lib.BACKDATE_MS);
  const same = (await call(env, `/status/live/${MONDAY}`, {}, NOW + 11 * lib.HOUR)).body;
  assert.deepEqual(same, first);
  const fresh = (await call(env, `/status/live/${MONDAY}`, {}, NOW + 12 * lib.HOUR)).body;
  assert.notEqual(fresh.validFrom, first.validFrom);

  const nextWeek = NOW + 7 * lib.DAY;
  assert.equal((await call(env, `/status/live/${MONDAY}`, {}, nextWeek)).status, 200, "last week's list");
  assert.equal((await call(env, `/status/live/${MONDAY}`, {}, NOW + 14 * lib.DAY)).status, 404, "older weeks");
  for (const path of ["/status/live/2026-12-07", "/status/live/2026-12-01", "/status/live/2026-13-01", "/status/live/latest"]) {
    assert.equal((await call(env, path)).status, 404, path);
  }
});

test("a stored list that no longer checks out is signed again, never served", async () => {
  const env = testEnv();
  const minted = await mint(env);
  const obj = week(env);
  const stored = await obj.state.storage.get("signed");
  assert.deepEqual(stored.signer, lib.signerOf(lib.configFrom(env), keys), "the signer is stored with the list");
  // Damage the stored copy and forget the one in memory, as after a restart.
  stored.list.credentialSubject.encodedList = await lib.encodeBits(lib.fixedBits());
  await obj.state.storage.put("signed", stored);
  obj.memo = null;
  const res = await call(env, `/status/live/${MONDAY}`, {}, NOW + 1000);
  assert.equal(res.status, 200);
  assert.equal(statusReason(minted.credential, res.body, NOW + 1000), "status_ok");
  assert.notEqual(res.body.proof.proofValue, stored.list.proof.proofValue);
});

test("after the secret is rotated, the live list and a mint answer at once with the new key", async () => {
  const env = testEnv();
  const old = await mint(env, "192.0.2.30");
  const oldList = (await call(env, `/status/live/${MONDAY}`, {}, NOW + 1000)).body;
  env.REVOCATION_SEED_B64 = OTHER_SEED; // the Worker and the Durable Object both see the new secret
  const fresh = await lib.deriveKeys(core, OTHER_SEED);
  const at = NOW + 2000;

  const list = await call(env, `/status/live/${MONDAY}`, {}, at);
  assert.equal(list.status, 200, JSON.stringify(list.body));
  assert.equal(statusReason(old.credential, list.body, at, fresh.issuer.public_b64), "status_ok", "signed with the new key");
  assert.notEqual(list.body.proof.proofValue, oldList.proof.proofValue);

  const minted = await call(env, "/api/credentials", { method: "POST", ip: "192.0.2.31" }, at + 1000);
  assert.equal(minted.status, 201, JSON.stringify(minted.body));
  const cred = minted.body.credential;
  assert.equal(JSON.parse(core.verify(JSON.stringify(cred), fresh.issuer.public_b64, lib.isoSeconds(at + 1000), 0)).valid, true);

  // The token minted before the rotation still revokes, and the new list shows it.
  const revoked = await call(env, "/api/credentials/revoke", { method: "POST", body: old.revoke.body }, at + 2000);
  assert.equal(revoked.status, 200);
  const after = (await call(env, `/status/live/${MONDAY}`, {}, at + 3000)).body;
  assert.equal(statusReason(old.credential, after, at + 3000, fresh.issuer.public_b64), "revoked");
  assert.equal(statusReason(cred, after, at + 3000, fresh.issuer.public_b64), "status_ok");
});

test("while the Worker and the Durable Object hold different keys, nothing is minted and 503 asks for a retry", async () => {
  const env = testEnv();
  // The objects see a secret the Worker does not have yet.
  env.REGISTRY = new MemoryNamespace({ ...env, REVOCATION_SEED_B64: OTHER_SEED });
  const res = await call(env, "/api/credentials", { method: "POST", ip: "192.0.2.40" });
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("retry-after"), "5");
  assert.equal((await call(env, `/status/live/${MONDAY}`)).status, 503);
  assert.deepEqual(await handedOut(env), { count: 0, tokens: 0 });
  assert.equal(await week(env).state.storage.get("allocated"), undefined);
});

test("a mint that fails inside the Durable Object hands out no index", async () => {
  const env = testEnv();
  await mint(env, "192.0.2.50");
  const before = await handedOut(env);
  const allocatedBefore = await week(env).state.storage.get("allocated");
  // A core whose signing fails, for the Durable Object only.
  const broken = new Proxy(core, {
    get(target, prop) {
      if (prop === "sign") return () => { throw new Error("signing failed"); };
      return target[prop];
    },
  });
  configureCore(async () => broken);
  try {
    week(env).memo = null;
    await week(env).state.storage.delete("signed");
    const res = await call(env, "/api/credentials", { method: "POST", ip: "192.0.2.51" }, NOW + 1000);
    assert.equal(res.status, 500);
  } finally {
    configureCore(loadNodeCore);
  }
  assert.deepEqual(await handedOut(env), before);
  assert.deepEqual(await week(env).state.storage.get("allocated"), allocatedBefore);
  assert.equal((await call(env, "/api/credentials", { method: "POST", ip: "192.0.2.52" }, NOW + 2000)).status, 201);
});

test("a week's state is deleted by its alarm, 16 days after its Monday", async () => {
  const env = testEnv();
  await mint(env);
  const obj = week(env);
  assert.equal(await obj.state.storage.getAlarm(), Date.parse(`${MONDAY}T00:00:00Z`) + lib.WEEK_KEEP_DAYS * lib.DAY);
  assert.ok((await obj.state.storage.get("count")) === 1);
  await obj.alarm();
  assert.equal((await obj.state.storage.list()).size, 0);
  assert.equal(obj.memo, null);
});

test("concurrent mints get distinct indexes", async () => {
  const env = testEnv();
  const all = await Promise.all(Array.from({ length: 30 }, (_, i) => mint(env, `198.51.100.${i}`)));
  assert.equal(new Set(all.map((m) => m.statusListIndex)).size, 30);
  assert.equal(await week(env).state.storage.get("count"), 30);
});

test("per-address limits: 20 mints an hour, and the address is never stored", async () => {
  const env = testEnv();
  for (let i = 0; i < lib.LIMITS.mint; i++) await mint(env, "203.0.113.7");
  const refused = await call(env, "/api/credentials", { method: "POST", ip: "203.0.113.7" });
  assert.equal(refused.status, 429);
  assert.ok(Number(refused.headers.get("retry-after")) > 0);
  assert.equal((await call(env, "/api/credentials", { method: "POST", ip: "203.0.113.8" })).status, 201);
  assert.equal((await call(env, "/api/credentials", { method: "POST", ip: "203.0.113.7" }, NOW + lib.HOUR)).status, 201);
  for (const [name, obj] of env.REGISTRY.objects) {
    assert.ok(!name.includes("203.0.113"), name);
    for (const [key, value] of await obj.state.storage.list()) {
      assert.ok(!`${key} ${JSON.stringify(value)}`.includes("203.0.113"), key);
    }
  }
});

test("40 parallel mints from one address get exactly 20 through, even with slow storage", async () => {
  const env = testEnv({}, { latencyMs: 3 });
  const res = await Promise.all(Array.from({ length: 40 }, () => call(env, "/api/credentials", { method: "POST", ip: "203.0.113.50" })));
  const byStatus = res.reduce((m, r) => ((m[r.status] = (m[r.status] || 0) + 1), m), {});
  assert.deepEqual(byStatus, { 201: lib.LIMITS.mint, 429: 40 - lib.LIMITS.mint });
  assert.equal(await week(env).state.storage.get("count"), lib.LIMITS.mint);
});

test("one IPv6 /64 is one client; an IPv4-mapped address counts as its IPv4 address", async () => {
  const env = testEnv();
  const ips = ["2001:db8:1:2::a", "2001:DB8:1:2:ffff::b", "2001:0db8:0001:0002:0:0:0:c"];
  let ok = 0;
  for (let i = 0; i < 30; i++) {
    const res = await call(env, "/api/credentials", { method: "POST", ip: ips[i % 3] }, NOW + i);
    if (res.status === 201) ok++;
    else assert.equal(res.status, 429);
  }
  assert.equal(ok, lib.LIMITS.mint, "three addresses in one /64 share one limit");
  assert.equal((await call(env, "/api/credentials", { method: "POST", ip: "2001:db8:1:3::a" })).status, 201, "the next /64 is another client");

  for (let i = 0; i < lib.LIMITS.mint; i++) await mint(env, i % 2 ? "198.51.100.200" : "::ffff:198.51.100.200");
  assert.equal((await call(env, "/api/credentials", { method: "POST", ip: "::ffff:c633:64c8" })).status, 429);
});

test("revocations are limited to 60 an hour per client", async () => {
  const env = testEnv();
  const minted = await mint(env, "192.0.2.60");
  const wrong = { ...minted.revoke.body, revokeToken: lib.newToken() };
  for (let i = 0; i < lib.LIMITS.revoke; i++) {
    assert.equal((await call(env, "/api/credentials/revoke", { method: "POST", body: wrong, ip: "192.0.2.61" })).status, 403);
  }
  const limited = await call(env, "/api/credentials/revoke", { method: "POST", body: minted.revoke.body, ip: "192.0.2.61" });
  assert.equal(limited.status, 429);
  assert.equal((await call(env, "/api/credentials/revoke", { method: "POST", body: minted.revoke.body, ip: "192.0.2.62" })).status, 200);
});

test("at most 500 mints an hour across every client, and a refused mint counts nothing", async () => {
  const env = testEnv();
  await mint(env);
  const s = week(env).state.storage;
  const hour = Math.floor(NOW / lib.HOUR);
  await s.put("hourly", { hour, count: lib.HOURLY_MINT_BUDGET });
  const before = await handedOut(env);
  const busy = await call(env, "/api/credentials", { method: "POST", ip: "192.0.2.70" }, NOW + 1000);
  assert.equal(busy.status, 503);
  assert.equal(Number(busy.headers.get("retry-after")), Math.ceil(((hour + 1) * lib.HOUR - NOW - 1000) / 1000));
  assert.deepEqual(await handedOut(env), before);
  const next = await call(env, "/api/credentials", { method: "POST", ip: "192.0.2.70" }, (hour + 1) * lib.HOUR);
  assert.equal(next.status, 201);
  assert.deepEqual(await s.get("hourly"), { hour: hour + 1, count: 1 });
  assert.ok(lib.HOURLY_MINT_BUDGET * 168 < lib.WEEKLY_MINT_CAP, "a week of full hours stays under the weekly cap");
});

test("the weekly mint cap is enforced inside the Durable Object", async () => {
  const env = testEnv();
  await mint(env);
  await week(env).state.storage.put("count", lib.WEEKLY_MINT_CAP);
  const res = await call(env, "/api/credentials", { method: "POST", ip: "192.0.2.99" });
  assert.equal(res.status, 503);
});

test("a client's counts are deleted once their hour is over", async () => {
  const env = testEnv();
  await mint(env, "192.0.2.80");
  const name = await lib.rateObjectName(keys, "192.0.2.80");
  const obj = env.REGISTRY.object(name);
  const hour = Math.floor(NOW / lib.HOUR);
  assert.deepEqual(await obj.state.storage.get("rate"), { hour, counts: { mint: 1 } });
  assert.equal(await obj.state.storage.getAlarm(), (hour + 1) * lib.HOUR + lib.MINUTE);
  await obj.sweep(NOW + 1000);
  assert.ok(await obj.state.storage.get("rate"), "kept while its hour lasts");
  await obj.sweep((hour + 1) * lib.HOUR + lib.MINUTE);
  assert.equal((await obj.state.storage.list()).size, 0);
});

test("bodies over 4 KiB are refused", async () => {
  const env = testEnv();
  const big = JSON.stringify({ pad: "x".repeat(lib.MAX_BODY_BYTES) });
  assert.equal((await call(env, "/api/credentials", { method: "POST", body: big })).status, 413);
  assert.equal((await call(env, "/api/credentials/revoke", { method: "POST", body: big })).status, 413);
});

test("without its secret or bindings the registry answers 503", async () => {
  for (const env of [
    testEnv({ REVOCATION_SEED_B64: undefined }),
    testEnv({ REVOCATION_SEED_B64: "dG9vIHNob3J0" }),
    testEnv({ ISSUER_DID: "did:key:z6Mk" }),
  ]) {
    assert.equal((await call(env, "/.well-known/did.json")).status, 503);
  }
  const noObjects = testEnv({ REGISTRY: undefined });
  assert.equal((await call(noObjects, "/api/credentials", { method: "POST" })).status, 503);
  assert.equal((await call(noObjects, `/status/live/${MONDAY}`)).status, 503);
});

test("methods, HEAD and unknown paths", async () => {
  const env = testEnv();
  const opts = await handle(request("/api/credentials", { method: "OPTIONS" }), env, core, NOW);
  assert.equal(opts.status, 204);
  const head = await handle(request("/status/fixed", { method: "HEAD" }), env, core, NOW);
  assert.equal(head.status, 200);
  assert.equal(await head.text(), "");
  assert.equal((await call(env, "/status/fixed", { method: "PUT", body: "{}" })).status, 405);
  assert.equal((await call(env, "/api/nothing", { method: "POST", body: "{}" })).status, 404);
  assert.equal((await call(env, "/__proto__", { method: "POST", body: "{}" })).status, 404);
  assert.equal((await call(env, "/nothing")).status, 404);
  assert.equal((await call(env, "/api/credentials")).status, 404);
});

test("a Durable Object refuses malformed operations without changing state", async () => {
  const obj = new RevocationRegistry(new MemoryState(), testEnv());
  const send = async (body) => (await obj.fetch(new Request("https://x/op", { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) }))).json();
  assert.deepEqual(await send("nope"), { error: "bad_request" });
  assert.deepEqual(await send({ op: "mint" }), { error: "bad_request" });
  assert.deepEqual(await send({ op: "mint", monday: MONDAY, nowMs: NOW, tokenHash: "short" }), { error: "bad_request" });
  assert.deepEqual(await send({ op: "mint", monday: MONDAY, nowMs: NOW, tokenHash: "G".repeat(64) }), { error: "bad_request" });
  assert.deepEqual(await send({ op: "revoke-credential", monday: MONDAY, nowMs: NOW, index: -1, tokenHash: "0".repeat(64) }), { error: "bad_request" });
  for (const kind of ["agent", "__proto__", "toString", 7]) {
    assert.deepEqual(await send({ op: "rate", kind, nowMs: NOW }), { error: "bad_request" }, String(kind));
  }
  for (const op of ["register-agent", "revoke-agent", "agent", "agent-revocations", "drop-everything"]) {
    assert.deepEqual(await send({ op, nowMs: NOW }), { error: "bad_request" }, op);
  }
  assert.equal((await obj.state.storage.list()).size, 0);
});

test("a week's object never counts requests, and a client's object never holds a week", async () => {
  const env = testEnv();
  await mint(env);
  const weekObj = week(env);
  const send = async (o, body) => (await o.fetch(new Request("https://x/op", { method: "POST", body: JSON.stringify(body) }))).json();
  assert.deepEqual(await send(weekObj, { op: "rate", kind: "mint", nowMs: NOW }), { error: "bad_request" });
  const rateObj = env.REGISTRY.object(await lib.rateObjectName(keys, "192.0.2.10"));
  const signer = lib.signerOf(lib.configFrom(env), keys);
  assert.deepEqual(await send(rateObj, { op: "live-list", monday: MONDAY, nowMs: NOW, signer }), { error: "internal" });
  assert.equal(await rateObj.state.storage.get("monday"), undefined);
});
