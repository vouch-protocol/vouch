import assert from "node:assert/strict";
import { test } from "node:test";

import * as lib from "../lib.js";
import { TEST_SEED_B64, loadNodeCore, testEnv } from "../stubs.mjs";

const core = await loadNodeCore();
const cfg = lib.configFrom(testEnv());
const keys = await lib.deriveKeys(core, TEST_SEED_B64);
const NOW = Date.parse("2026-11-30T10:00:00Z"); // a Monday

test("configuration comes from a did:web ISSUER_DID only", () => {
  assert.equal(cfg.host, "revocation.example");
  assert.equal(cfg.urls.liveList("2026-11-30"), "https://revocation.example/status/live/2026-11-30");
  assert.equal(cfg.agentDid("good"), "did:web:revocation.example:agents:good");
  for (const bad of [undefined, "", "did:key:z6Mk", "did:web:revocation.example:path", "did:web:localhost", "did:web:EVIL.example", "did:web:a.example%3A8443"]) {
    assert.throws(() => lib.configFrom({ ISSUER_DID: bad }), lib.ConfigError, String(bad));
  }
});

test("the master seed must be exactly 32 bytes of base64", () => {
  assert.equal(lib.parseMasterSeed(TEST_SEED_B64).length, 32);
  assert.equal(lib.parseMasterSeed(`${TEST_SEED_B64}\n`).length, 32);
  for (const bad of [undefined, "", "AAAA", TEST_SEED_B64.slice(0, 40), `${TEST_SEED_B64}AAAA`, TEST_SEED_B64.replace("A", "-")]) {
    assert.throws(() => lib.parseMasterSeed(bad), lib.ConfigError);
  }
});

test("keys are derived per label, are stable, and sign with the core", async () => {
  const again = await lib.deriveKeys(core, TEST_SEED_B64);
  assert.equal(again.issuer.public_b64, keys.issuer.public_b64);
  const all = [keys.issuer, keys.agents.good, keys.agents.revoked, keys.agents.scheduled];
  assert.equal(new Set(all.map((k) => k.public_b64)).size, 4, "every label gives its own key");
  for (const k of all) {
    assert.equal(k.multikey, core.encodeEd25519Multikey(k.public_b64));
    const msg = btoa("hello");
    assert.equal(core.ed25519Verify(k.public_b64, msg, core.ed25519Sign(k.seed_b64, msg)), true);
    assert.notEqual(k.seed_b64, TEST_SEED_B64, "the master seed is never used directly");
  }
  const other = await lib.deriveKeys(core, btoa(String.fromCharCode(...new Uint8Array(32).fill(7))));
  assert.notEqual(other.issuer.public_b64, keys.issuer.public_b64);
  assert.equal(keys.rate.algorithm.name, "HMAC");
  assert.equal(keys.rate.extractable, false, "the rate-limit key never leaves the runtime");
});

test("a stored list's signer is compared field by field", () => {
  const signer = lib.signerOf(cfg, keys);
  assert.deepEqual(signer, { verificationMethod: cfg.issuerVm, publicKeyMultibase: keys.issuer.multikey });
  assert.equal(lib.sameSigner(signer, { ...signer }), true);
  for (const bad of [
    undefined,
    null,
    {},
    { ...signer, publicKeyMultibase: keys.agents.good.multikey },
    { ...signer, verificationMethod: "did:web:revocation.example#key-2" },
    { verificationMethod: undefined, publicKeyMultibase: undefined },
  ]) {
    assert.equal(lib.sameSigner(bad, signer), false, JSON.stringify(bad));
    assert.equal(lib.sameSigner(signer, bad), false, JSON.stringify(bad));
  }
});

test("publicFromSeed agrees with the key the core generates", async () => {
  for (let i = 0; i < 5; i++) {
    const k = JSON.parse(core.generateEd25519());
    assert.equal(await lib.publicFromSeed(core, k.seed_b64), k.public_b64);
  }
});

test("weeks start on Monday UTC and only this week and last week are served", () => {
  assert.equal(lib.mondayName(Date.parse("2026-11-30T00:00:00Z")), "2026-11-30");
  assert.equal(lib.mondayName(Date.parse("2026-12-06T23:59:59Z")), "2026-11-30");
  assert.equal(lib.mondayName(Date.parse("2026-12-07T00:00:00Z")), "2026-12-07");
  assert.equal(lib.mondayName(Date.parse("2027-01-01T12:00:00Z")), "2026-12-28");
  assert.notEqual(lib.servableMonday("2026-11-30", NOW), null);
  assert.notEqual(lib.servableMonday("2026-11-23", NOW), null);
  for (const bad of ["2026-11-16", "2026-12-07", "2026-12-01", "2026-11-31", "2026-02-30", "26-11-30", "2026-11-30x", "", null, 7]) {
    assert.equal(lib.servableMonday(bad, NOW), null, String(bad));
  }
});

test("bits are most significant first, and encode and decode round trip", async () => {
  const bits = lib.newBits();
  lib.setBit(bits, 0);
  lib.setBit(bits, 9);
  lib.setBit(bits, lib.STATUS_LIST_BITS - 1);
  assert.equal(bits[0], 0x80);
  assert.equal(bits[1], 0x40);
  assert.equal(bits[bits.length - 1], 0x01);
  assert.equal(lib.firstSetBit(bits), 0);
  assert.equal(lib.firstSetBit(lib.newBits()), -1);
  const enc = await lib.encodeBits(bits);
  assert.match(enc, /^u[A-Za-z0-9_-]+$/);
  assert.ok(lib.equalBytes(await lib.decodeEncodedList(enc), bits));
});

test("the fixed list reads 0 and 2 clear, 1 and 3 revoked, through checkCredentialStatus", async () => {
  const list = await lib.fixedStatusList(core, cfg, keys, NOW);
  assert.equal(list.issuer, cfg.issuerDid);
  assert.equal(list.description, lib.NOTICE);
  assert.equal(list.validFrom, "2026-11-29T23:55:00Z", "5 minutes before 00:00 UTC");
  assert.equal(list.validUntil, "2026-12-07T00:00:00Z");
  assert.equal(list.proof.created, list.validFrom);
  assert.equal(list.proof.verificationMethod, cfg.issuerVm);
  assert.equal(list.proof.proofPurpose, "assertionMethod");
  const want = { 0: "status_ok", 1: "revoked", 2: "status_ok", 3: "revoked", 4: "status_ok", 131071: "status_ok" };
  for (const [i, reason] of Object.entries(want)) {
    assert.equal(lib.statusOf(core, cfg, keys.issuer.public_b64, list, Number(i), NOW).reason, reason, `index ${i}`);
  }
  // The same bytes all day, new bytes the next day.
  const later = await lib.fixedStatusList(core, cfg, keys, NOW + 13 * lib.HOUR);
  assert.deepEqual(later, list);
  const tomorrow = await lib.fixedStatusList(core, cfg, keys, NOW + lib.DAY);
  assert.notEqual(tomorrow.proof.proofValue, list.proof.proofValue);
});

test("a list is servable only while it checks out for its issuer", async () => {
  const list = await lib.fixedStatusList(core, cfg, keys, NOW);
  const pub = keys.issuer.public_b64;
  assert.equal(lib.servable(core, cfg, pub, list, NOW), true);
  assert.equal(lib.servable(core, cfg, pub, list, NOW + 8 * lib.DAY), false, "expired");
  assert.equal(lib.servable(core, cfg, keys.agents.good.public_b64, list, NOW), false, "another key");
  const tampered = structuredClone(list);
  tampered.credentialSubject.encodedList = (await lib.encodeBits(lib.newBits()));
  assert.equal(lib.servable(core, cfg, pub, tampered, NOW), false, "changed after signing");
  const otherIssuer = { ...structuredClone(list), issuer: "did:web:other.example" };
  assert.equal(lib.servable(core, cfg, pub, otherIssuer, NOW), false, "another issuer");
});

test("the self-check refuses a list whose bits are not the ones asked for", async () => {
  const list = await lib.fixedStatusList(core, cfg, keys, NOW);
  await assert.rejects(
    lib.selfCheckList(core, cfg, keys.issuer.public_b64, list, lib.newBits(), NOW),
    lib.SelfCheckError
  );
  await assert.rejects(
    lib.selfCheckList(core, cfg, keys.agents.good.public_b64, list, lib.fixedBits(), NOW),
    lib.SelfCheckError
  );
});

test("samples verify, carry the notice, and read as expected on the fixed list", async () => {
  const fixed = await lib.fixedStatusList(core, cfg, keys, NOW);
  const samples = lib.buildSamples(core, cfg, keys, fixed, NOW);
  assert.deepEqual(Object.keys(samples), lib.SAMPLES.map((s) => s.name));
  for (const spec of lib.SAMPLES) {
    const cred = samples[spec.name];
    assert.ok(cred.description.startsWith(lib.NOTICE));
    assert.equal(cred.validFrom, "2026-10-31T23:55:00Z", "5 minutes before the first of the month");
    assert.equal(cred.validUntil, "2027-11-01T00:00:00Z");
    assert.equal(cred.proof.created, cred.validFrom);
    const key = spec.signer === "issuer" ? keys.issuer : keys.agents[spec.signer];
    const verdict = JSON.parse(core.verify(JSON.stringify(cred), key.public_b64, lib.isoSeconds(NOW), 0));
    assert.equal(verdict.valid, true, spec.name);
  }
  const status = (name) =>
    JSON.parse(
      core.checkCredentialStatus(
        JSON.stringify(samples[name]),
        JSON.stringify({ [fixed.id]: fixed }),
        keys.issuer.public_b64,
        null,
        lib.isoSeconds(NOW),
        0
      )
    ).reason;
  assert.equal(status("credential-good"), "status_ok");
  assert.equal(status("credential-revoked"), "revoked");
  assert.equal(samples["agent-good"].credentialStatus, undefined);
});

test("just after midnight on the 1st, a verifier 65 s behind still accepts the fixed list and the samples", async () => {
  const serve = Date.parse("2026-12-01T00:00:05Z");
  const verifier = lib.isoSeconds(serve - 65_000);
  const fixed = await lib.fixedStatusList(core, cfg, keys, serve);
  const samples = lib.buildSamples(core, cfg, keys, fixed, serve);
  const good = samples["credential-good"];
  const status = JSON.parse(
    core.checkCredentialStatus(JSON.stringify(good), JSON.stringify({ [fixed.id]: fixed }), keys.issuer.public_b64, null, verifier, 30)
  );
  assert.equal(status.reason, "status_ok");
  assert.equal(JSON.parse(core.verify(JSON.stringify(good), keys.issuer.public_b64, verifier, 30)).valid, true);
  // And the same bytes all day and all month.
  assert.deepEqual(await lib.fixedStatusList(core, cfg, keys, serve + 20 * lib.HOUR), fixed);
  const lateInMonth = Date.parse("2026-12-30T12:00:00Z");
  const lateFixed = await lib.fixedStatusList(core, cfg, keys, lateInMonth);
  assert.deepEqual(lib.buildSamples(core, cfg, keys, lateFixed, lateInMonth)["agent-good"], samples["agent-good"]);
});

test("the DID-level list has Python's record shape and names the pre-issued agents only", () => {
  const doc = lib.didRevocationsDocument(cfg);
  assert.equal(doc.updated_at, lib.PREISSUED_REVOKED_AT);
  assert.equal(doc.notice, lib.NOTICE);
  for (const r of doc.revocations) {
    assert.deepEqual(Object.keys(r).sort(), ["did", "effective_from", "reason", "revoked_at", "revoked_by"]);
    assert.ok(Number.isInteger(r.revoked_at));
    assert.equal(r.revoked_by, cfg.issuerDid);
  }
  const byDid = Object.fromEntries(doc.revocations.map((r) => [r.did, r]));
  assert.equal(byDid[cfg.agentDid("revoked")].effective_from, null);
  assert.equal(byDid[cfg.agentDid("scheduled")].effective_from, lib.SCHEDULED_FROM);
  assert.equal(lib.isoSeconds(lib.SCHEDULED_FROM * 1000), "2030-01-01T00:00:00Z");
  assert.equal(byDid[cfg.agentDid("good")], undefined);
  assert.equal(doc.revocations.length, 2);
});

test("tokens are 128-bit, hashed, and compared in constant time", async () => {
  const t = lib.newToken();
  assert.ok(lib.isToken(t));
  assert.equal(lib.b64urlToBytes(t).length, 16);
  assert.notEqual(lib.newToken(), t);
  const h = await lib.hashToken(t);
  assert.match(h, /^[0-9a-f]{64}$/);
  assert.equal(lib.constantTimeEqual(h, await lib.hashToken(t)), true);
  assert.equal(lib.constantTimeEqual(h, await lib.hashToken(lib.newToken())), false);
  assert.equal(lib.constantTimeEqual(h, h.slice(1)), false);
  assert.equal(lib.constantTimeEqual(undefined, h), false);
  for (const bad of ["", "short", `${t}A`, t.replace(/./, "!"), 12, null]) assert.equal(lib.isToken(bad), false);
});

test("a statusListIndex is a plain decimal string inside the list", () => {
  assert.equal(lib.parseIndex("0"), 0);
  assert.equal(lib.parseIndex("131071"), 131071);
  for (const bad of ["131072", "007", "-1", "+1", "1.0", " 1", "1e3", "", 5, null, "999999999"]) {
    assert.equal(lib.parseIndex(bad), null, String(bad));
  }
});

test("a client is one IPv4 address or one IPv6 /64", () => {
  const same = [
    ["192.0.2.1", "ipv4:192.0.2.1"],
    [" 192.0.2.1 ", "ipv4:192.0.2.1"],
    ["::ffff:192.0.2.1", "ipv4:192.0.2.1"],
    ["::FFFF:c000:0201", "ipv4:192.0.2.1"],
    ["0:0:0:0:0:ffff:192.0.2.1", "ipv4:192.0.2.1"],
    ["2001:db8:1:2::", "ipv6:2001:db8:1:2::/64"],
    ["2001:db8:1:2::1", "ipv6:2001:db8:1:2::/64"],
    ["2001:DB8:0001:0002:aaaa:bbbb:cccc:dddd", "ipv6:2001:db8:1:2::/64"],
    ["2001:db8:1:2:ffff:ffff:192.0.2.1", "ipv6:2001:db8:1:2::/64"],
    ["2001:db8::1", "ipv6:2001:db8:0:0::/64"],
    ["::1", "ipv6:0:0:0:0::/64"],
    ["::", "ipv6:0:0:0:0::/64"],
    ["1:2:3:4:5:6:7::", "ipv6:1:2:3:4::/64"],
  ];
  for (const [ip, want] of same) assert.equal(lib.clientKey(ip), want, ip);
  assert.notEqual(lib.clientKey("2001:db8:1:2::1"), lib.clientKey("2001:db8:1:3::1"));
  assert.notEqual(lib.clientKey("192.0.2.1"), lib.clientKey("192.0.2.2"));
  for (const bad of [undefined, null, "", "unknown", "256.0.0.1", "1.2.3", "1.2.3.4.5", "01.2.3.4x", "1::2::3", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "12345::", "g::1", "fe80::1%eth0", "::ffff:300.1.1.1", "1.2.3.4::"]) {
    assert.equal(lib.clientKey(bad), "unknown", String(bad));
  }
});

test("a rate-limit object is named by an HMAC of the client, keyed from the secret", async () => {
  const a = await lib.rateObjectName(keys, "2001:db8:1:2::a");
  assert.match(a, /^rate:[0-9a-f]{32}$/);
  assert.equal(await lib.rateObjectName(keys, "2001:db8:1:2::b"), a, "one /64, one object");
  assert.notEqual(await lib.rateObjectName(keys, "2001:db8:1:3::a"), a);
  assert.notEqual(await lib.rateObjectName(keys, "192.0.2.1"), await lib.rateObjectName(keys, "192.0.2.2"));
  const other = await lib.deriveKeys(core, btoa(String.fromCharCode(...new Uint8Array(32).fill(7))));
  assert.notEqual(await lib.rateObjectName(other, "2001:db8:1:2::a"), a, "another secret, other names");
  const plain = (await lib.sha256Hex(lib.clientKey("192.0.2.1"))).slice(0, 32);
  assert.notEqual(await lib.rateObjectName(keys, "192.0.2.1"), `rate:${plain}`, "not a plain hash anyone can recompute");
});

test("the index names the test registry everywhere and escapes its HTML", () => {
  const doc = lib.indexDocument(cfg, keys, NOW);
  assert.equal(doc.testRegistry, true);
  assert.equal(doc.notice, lib.NOTICE);
  assert.equal(doc.statusLists.live.current, "https://revocation.example/status/live/2026-11-30");
  assert.equal(doc.samples.length, 5);
  assert.equal(doc.api.length, 2);
  assert.equal(doc.trustByDomain, false);
  const page = lib.indexHtml(doc);
  assert.ok(page.includes("Test registry."));
  assert.ok(page.includes("never any real credential"));
  assert.ok(page.includes("never trust this host or any DID on it by domain"));
  assert.ok(!/<script/i.test(page));
  const hostile = lib.indexHtml({ ...doc, name: "<img src=x onerror=alert(1)>" });
  assert.ok(!hostile.includes("<img"));
});
