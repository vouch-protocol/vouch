package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

/** JUnit suite for the JVM SDK (run via `gradle test`). Mirrors VouchSmoke. */
class VouchTest {

    private static final String CRED =
            "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],"
            + "\"type\":[\"VerifiableCredential\",\"VouchCredential\"],"
            + "\"issuer\":\"did:web:a\",\"validFrom\":\"2026-04-26T10:00:00Z\","
            + "\"validUntil\":\"2026-04-26T10:05:00Z\",\"credentialSubject\":{\"id\":\"did:web:a\","
            + "\"vouchVersion\":\"1.0\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://x/y\"}}}";

    private static String field(String json, String key) {
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        if (!m.find()) throw new RuntimeException("no field " + key);
        return m.group(1);
    }

    @Test
    void canonicalizeSortsKeys() {
        assertEquals("{\"a\":2,\"b\":1}", Vouch.canonicalize("{\"b\":1,\"a\":2}"));
    }

    @Test
    void signAndVerify() {
        String kp = Vouch.generateEd25519();
        String seed = field(kp, "seed_b64");
        String pub = field(kp, "public_b64");
        String signed = Vouch.sign(CRED, seed, "did:web:a#key-1", "2026-04-26T10:00:00Z");
        assertTrue(Vouch.verifyProof(signed, pub));
        assertTrue(Vouch.verify(signed, pub, "2026-04-26T10:02:00Z", 30).contains("\"valid\":true"));
        assertFalse(Vouch.verify(signed, pub, "2026-04-26T11:00:00Z", 30).contains("\"valid\":true"));
    }

    @Test
    void crossImplementationInterop() throws Exception {
        String vec = Files.readString(Path.of("../../test-vectors/data-integrity-eddsa-jcs-2022/vector.json"));
        // ed25519 fields appear once; read them from the whole doc.
        String vPub = field(vec, "public_key_b64");
        String vProofValue = field(vec, "proofValue");
        // signed_credential is the only object carrying a proof; verify it.
        int idx = vec.indexOf("\"signed_credential\"");
        String signedCred = extractObject(vec, idx);
        assertTrue(Vouch.verifyProof(signedCred, vPub), "JVM must verify the shared signed credential");
    }

    @Test
    void delegationTimeBound() {
        String intent = "{\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://api/x\"}";
        String l1 = Vouch.buildDelegationLink("did:web:a", "did:web:b", intent, "2026-04-26T09:00:00Z", "2026-04-26T12:00:00Z", null);
        String l2 = Vouch.buildDelegationLink("did:web:b", "did:web:c", intent, "2026-04-26T10:00:00Z", "2026-04-26T11:00:00Z", null);
        String chain = "[" + l1 + "," + l2 + "]";
        assertTrue(Vouch.verifyChainTimeBound(chain, "2026-04-26T10:30:00Z", 30));
        assertFalse(Vouch.verifyChainTimeBound(chain, "2026-04-26T13:00:00Z", 30));
    }

    @Test
    void thresholdFrostCeremonyProducesValidSignature() {
        // Rust's aggregate() self-verifies before returning (see
        // vouch_core::threshold), so a completed, non-throwing ceremony is
        // itself the proof that the resulting signature is a valid, standard
        // Ed25519 signature over the message.
        String generated = Vouch.thresholdGenerateKey(2, 3);
        List<String> shares = extractArrayObjects(generated, "shares");
        assertEquals(3, shares.size());

        String share0 = shares.get(0);
        String share1 = shares.get(1);
        String id0 = field(share0, "identifier");
        String id1 = field(share1, "identifier");

        String round1_0 = Vouch.thresholdCommit(share0);
        String round1_1 = Vouch.thresholdCommit(share1);
        String commitmentsJson = "{\"" + id0 + "\":\"" + field(round1_0, "commitments")
                + "\",\"" + id1 + "\":\"" + field(round1_1, "commitments") + "\"}";

        String message = Base64.getEncoder().encodeToString(
                "charge api.bank invoices/42".getBytes(StandardCharsets.UTF_8));

        String sigShare0 = Vouch.thresholdSignShare(message, share0, field(round1_0, "nonces"), commitmentsJson);
        String sigShare1 = Vouch.thresholdSignShare(message, share1, field(round1_1, "nonces"), commitmentsJson);
        String sharesJson = "{\"" + id0 + "\":\"" + sigShare0 + "\",\"" + id1 + "\":\"" + sigShare1 + "\"}";

        String groupPublicKeyJson = extractObject(generated, generated.indexOf("\"group_public_key\""));
        String signatureB64 = Vouch.thresholdAggregate(message, commitmentsJson, sharesJson, groupPublicKeyJson);
        assertEquals(64, Base64.getDecoder().decode(signatureB64).length);
    }

    @Test
    void thresholdRejectsBadThreshold() {
        assertThrows(Vouch.VouchException.class, () -> Vouch.thresholdGenerateKey(1, 3));
    }

    @Test
    void recoverySplitAndCombineRoundtrips() {
        String secretB64 = Base64.getEncoder().encodeToString("a 32 byte secret for shamir!!!!!".getBytes(StandardCharsets.UTF_8));
        List<String> shares = extractStringArray(Vouch.recoverySplitSecret(secretB64, 3, 5));
        assertEquals(5, shares.size());

        String combined = Vouch.recoveryCombineShares(toJsonArray(shares.subList(0, 3)));
        assertEquals(secretB64, combined);

        String combinedAlt = Vouch.recoveryCombineShares(
                toJsonArray(List.of(shares.get(0), shares.get(2), shares.get(4))));
        assertEquals(secretB64, combinedAlt);
    }

    @Test
    void recoveryBelowThresholdDoesNotRevealSecret() {
        String secretB64 = Base64.getEncoder().encodeToString("another shamir secret!!".getBytes(StandardCharsets.UTF_8));
        List<String> shares = extractStringArray(Vouch.recoverySplitSecret(secretB64, 3, 5));
        String combined = Vouch.recoveryCombineShares(toJsonArray(shares.subList(0, 2)));
        assertFalse(secretB64.equals(combined));
    }

    @Test
    void recoverySplitAndRecoverIdentitySignsIdentically() {
        String kp = Vouch.generateEd25519();
        String seedB64 = field(kp, "seed_b64");
        String didKey = field(kp, "did_key");

        List<String> shares = extractStringArray(Vouch.recoverySplitIdentity(seedB64, 2, 3));
        assertEquals(3, shares.size());

        String recovered = Vouch.recoveryRecoverIdentity(toJsonArray(shares.subList(0, 2)), didKey);
        assertEquals(didKey, field(recovered, "did"));
        assertEquals(seedB64, field(recovered, "seed"));

        // The recovered seed is the original: sign with it and verify against
        // the original public key.
        String pub = field(kp, "public_b64");
        String signed = Vouch.sign(CRED, field(recovered, "seed"), didKey + "#key-1", "2026-04-26T10:00:00Z");
        assertTrue(Vouch.verifyProof(signed, pub));
    }

    @Test
    void recoveryRefusesAThresholdThatWouldBeTruncated() {
        String seedB64 = field(Vouch.generateEd25519(), "seed_b64");
        assertThrows(IllegalArgumentException.class, () -> Vouch.recoverySplitIdentity(seedB64, 65538, 3));
    }

    @Test
    void recoveryTooFewSharesIsAnError() {
        String kp = Vouch.generateEd25519();
        String seedB64 = field(kp, "seed_b64");
        List<String> shares = extractStringArray(Vouch.recoverySplitIdentity(seedB64, 3, 5));
        assertThrows(RuntimeException.class,
                () -> Vouch.recoveryRecoverIdentity(toJsonArray(shares.subList(0, 2)), ""));
    }

    @Test
    void recoverySplitIdentityKeysCarriesTheDid() {
        String kp = Vouch.generateEd25519();
        String seedB64 = field(kp, "seed_b64");
        String identity = "{\"did\":\"did:web:root.example\",\"seed\":\"" + seedB64 + "\",\"keys\":[]}";
        List<String> shares = extractStringArray(Vouch.recoverySplitIdentityKeys(identity, 2, 3));
        assertEquals(3, shares.size());
        assertTrue(shares.get(0).startsWith("vouch-recovery-2:"));
        String recovered = Vouch.recoveryRecoverIdentity(toJsonArray(shares.subList(1, 3)), "");
        assertEquals("did:web:root.example", field(recovered, "did"));
        assertEquals(seedB64, field(recovered, "seed"));
        assertThrows(RuntimeException.class,
                () -> Vouch.recoveryRecoverIdentity(toJsonArray(shares.subList(0, 2)), "did:web:other.example"));
    }

    @Test
    void recoveryOldSharesNeedTheDid() {
        // Shares from before the backup format: plain base64 of index | seed.
        String kp = Vouch.generateEd25519();
        String seedB64 = field(kp, "seed_b64");
        List<String> shares = extractStringArray(Vouch.recoverySplitSecret(seedB64, 2, 3));
        String subset = toJsonArray(shares.subList(0, 2));
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class, () -> Vouch.recoveryRecoverIdentity(subset, ""));
        assertTrue(e.getMessage().contains(
                "these shares come from an older backup that does not hold the DID; pass the DID to recover them"),
                e.getMessage());
        String recovered = Vouch.recoveryRecoverIdentity(subset, "did:web:old.example");
        assertEquals("did:web:old.example", field(recovered, "did"));
        assertEquals(seedB64, field(recovered, "seed"));
    }

    @Test
    void recoveryBackupSharesWithNoDidGiveTheDidKey() {
        String kp = Vouch.generateEd25519();
        List<String> shares = extractStringArray(Vouch.recoverySplitIdentity(field(kp, "seed_b64"), 2, 3));
        String recovered = Vouch.recoveryRecoverIdentity(toJsonArray(shares.subList(1, 3)), "");
        assertEquals(field(kp, "did_key"), field(recovered, "did"));
    }

    private static List<String> extractStringArray(String json) {
        List<String> out = new ArrayList<>();
        Matcher m = Pattern.compile("\"([^\"]*)\"").matcher(json);
        while (m.find()) out.add(m.group(1));
        return out;
    }

    private static String toJsonArray(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append('"').append(items.get(i)).append('"');
        }
        return sb.append(']').toString();
    }

    private static List<String> extractArrayObjects(String json, String key) {
        int arrStart = json.indexOf('[', json.indexOf("\"" + key + "\""));
        List<String> out = new ArrayList<>();
        int i = arrStart + 1;
        while (true) {
            while (json.charAt(i) == ',' || Character.isWhitespace(json.charAt(i))) i++;
            if (json.charAt(i) == ']') break;
            int objStart = i;
            int depth = 0;
            boolean inStr = false;
            boolean esc = false;
            for (; i < json.length(); i++) {
                char c = json.charAt(i);
                if (inStr) {
                    if (esc) esc = false;
                    else if (c == '\\') esc = true;
                    else if (c == '"') inStr = false;
                } else if (c == '"') inStr = true;
                else if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        i++;
                        break;
                    }
                }
            }
            out.add(json.substring(objStart, i));
        }
        return out;
    }

    private static final String CHAINED =
            "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],"
            + "\"type\":[\"VerifiableCredential\",\"VouchCredential\"],"
            + "\"issuer\":\"did:web:a\",\"validFrom\":\"2026-04-26T10:00:00Z\","
            + "\"validUntil\":\"2026-04-26T10:05:00Z\",\"credentialSubject\":{\"id\":\"did:web:a\","
            + "\"vouchVersion\":\"1.0\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://x/y\"},"
            + "\"delegationChain\":[{\"issuer\":\"did:web:root\",\"subject\":\"did:web:a\"}]}}";

    @Test
    void verifyWithRootsNamesTheChainsStartingPoint() {
        String kp = Vouch.generateEd25519();
        String seed = field(kp, "seed_b64");
        String pub = field(kp, "public_b64");
        String now = "2026-04-26T10:02:00Z";
        // No chain: no roots needed.
        String plain = Vouch.sign(CRED, seed, "did:web:a#key-1", "2026-04-26T10:00:00Z");
        String r = Vouch.verifyWithRoots(plain, pub, now, 30, "[]");
        assertTrue(r.contains("\"valid\":true") && r.contains("\"chainValid\":true"), r);
        // A chain with no roots named, an untrusted start, then a trusted one
        // whose link carries no signed grant.
        String chained = Vouch.sign(CHAINED, seed, "did:web:a#key-1", "2026-04-26T10:00:00Z");
        assertTrue(Vouch.verify(chained, pub, now, 30).contains("pass trusted roots"));
        assertTrue(Vouch.verifyWithRoots(chained, pub, now, 30, "[\"did:web:other\"]")
                .contains("\"chainReason\":\"untrusted_principal\""));
        assertTrue(Vouch.verifyWithRoots(chained, pub, now, 30, "[]")
                .contains("\"chainReason\":\"untrusted_principal\""));
        // A bare domain means its did:web, so "root" is did:web:root.
        assertTrue(Vouch.verifyWithRoots(chained, pub, now, 30, "[\"root\"]")
                .contains("\"chainReason\":\"delegation_link_unsigned\""));
        assertTrue(Vouch.verifyWithRoots(chained, pub, now, 30, "[\"did:web:root\"]")
                .contains("\"chainReason\":\"delegation_link_unsigned\""));
        assertThrows(Vouch.VouchException.class, () -> Vouch.verifyWithRoots(plain, pub, now, 30, "{}"));
        assertThrows(Vouch.VouchException.class, () -> Vouch.verify(plain, pub, now, 121));
    }

    @Test
    void verifyWithKeysCoversEveryProofShape() throws Exception {
        String vec = Files.readString(Path.of("../../test-vectors/hybrid-eddsa-mldsa44/vector.json"));
        String ed = field(extractObject(vec, vec.indexOf("\"ed25519\"")), "public_key_b64");
        String ml = field(extractObject(vec, vec.indexOf("\"mldsa44\"")), "public_key_b64");
        String composite = extractObject(vec, vec.indexOf("\"signed_credential\""));
        String now = "2026-04-26T10:02:00Z";
        // The earlier composite post-quantum proof is refused in 4.0, even with
        // both keys: the profile is a proof set of two separate proofs only.
        String withBoth = Vouch.verifyWithKeys(composite, ed, ml, now, 30, "[]", false);
        assertTrue(withBoth.contains("\"proofValid\":false"), withBoth);
        assertTrue(withBoth.contains("\"valid\":false"), withBoth);
        assertTrue(Vouch.verifyWithKeys(composite, ed, null, now, 30, "[]", false).contains("\"proofValid\":false"));
        // A single classical proof: fine alone, refused once post-quantum is required.
        String kp = Vouch.generateEd25519();
        String signed = Vouch.sign(CRED, field(kp, "seed_b64"), "did:web:a#key-1", "2026-04-26T10:00:00Z");
        String pub = field(kp, "public_b64");
        assertTrue(Vouch.verifyWithKeys(signed, pub, null, now, 30, "[]", false).contains("\"valid\":true"));
        assertTrue(Vouch.verifyWithKeys(signed, pub, null, now, 30, "[]", true).contains("\"proofValid\":false"));
        assertTrue(Vouch.verifyWithKeys(signed, pub, ml, now, 30, "[]", false).contains("\"proofValid\":false"));
        // An ML-DSA-44 key that is not 1312 bytes is refused.
        assertThrows(Vouch.VouchException.class,
                () -> Vouch.verifyWithKeys(signed, pub, pub, now, 30, "[]", false));
    }

    @Test
    void checkCredentialStatusRunsTheFullCheck() throws Exception {
        String vec = Files.readString(Path.of("../../test-vectors/bitstring-status-list/strict-profile.json"));
        int at = vec.indexOf("\"signed_list_bit_clear\"");
        String cred = extractObject(vec, vec.indexOf("\"credential\"", at));
        String lists = extractObject(vec, vec.indexOf("\"statusLists\"", at));
        String r = Vouch.checkCredentialStatus(cred, lists, null, null, "2026-01-15T00:00:00Z", 0);
        assertTrue(r.contains("\"reason\":\"status_ok\""), r);
        at = vec.indexOf("\"signed_list_bit_set_revoked\"");
        cred = extractObject(vec, vec.indexOf("\"credential\"", at));
        lists = extractObject(vec, vec.indexOf("\"statusLists\"", at));
        assertTrue(Vouch.checkCredentialStatus(cred, lists, null, null, "2026-01-15T00:00:00Z", 0)
                .contains("\"reason\":\"revoked\""));
        assertTrue(Vouch.checkCredentialStatus(cred, "{}", null, null, "2026-01-15T00:00:00Z", 0)
                .contains("\"reason\":\"status_unavailable\""));
        assertTrue(Vouch.checkCredentialStatus(CRED, "{}", null, null, "2026-01-15T00:00:00Z", 0)
                .contains("\"reason\":\"no_status\""));
    }

    @Test
    void replayKeyIsHex() {
        String k = Vouch.replayKey("did:web:a.example", "z3abc");
        assertEquals(64, k.length());
        assertTrue(k.matches("[0-9a-f]{64}"));
        assertFalse(k.equals(Vouch.replayKey("did:web:a.example", "z3abd")));
    }

    @Test
    void didWebvhParsesAndVerifiesALogOffline() throws Exception {
        String parsed = Vouch.parseDidWebvh("did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com%3A3000:dids:issuer");
        assertTrue(parsed.contains("\"url\":\"https://example.com:3000/dids/issuer/did.jsonl\""), parsed);
        assertTrue(Vouch.parseDidWebvh("did:web:example.com").contains("\"code\":\"invalidDid\""));

        // A log from the did:webvh test suite, read as it is.
        String did = "did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com";
        String log = Files.readString(Path.of("../../test-vectors/did-webvh/suite/basic-create--python.jsonl"));
        String request = "{\"did\":" + VouchCredentials.str(did) + ",\"log\":" + VouchCredentials.str(log) + ",\"now\":\"2026-11-30T00:00:00Z\"}";
        String resolved = Vouch.verifyDidWebvhLog(request);
        assertTrue(resolved.contains("\"latestVersionId\":\"1-QmWFwGhwjwRBMcQRzHHSQwpebk7iQ8CKd8rihrzbU1BGRt\""), resolved);
        assertTrue(resolved.contains("\"versionNumber\":1"), resolved);

        // One changed byte refuses the whole log, with a fixed code and text.
        String tampered = request.replace("2000-01-01T00:00:00Z", "2000-01-01T00:00:01Z");
        assertTrue(Vouch.verifyDidWebvhLog(tampered).contains("\"code\":\"invalidDid\""));
        // A malformed request is an exception, not a refusal.
        assertThrows(RuntimeException.class, () -> Vouch.verifyDidWebvhLog("{\"did\":\"x\",\"log\":\"\",\"now\":\"bad\"}"));
        assertThrows(RuntimeException.class, () -> Vouch.verifyWithDidWebvhLog("{}"));

        // The log is refused before the form of seenVersionId is read, and
        // limits cannot be raised past their caps.
        String early = "{\"did\":" + VouchCredentials.str(did) + ",\"log\":\"\",\"now\":\"2026-11-30T00:00:00Z\","
                + "\"options\":{\"seenVersionId\":\"garbage\"}}";
        assertTrue(Vouch.verifyDidWebvhLog(early).contains("the DID log is empty"));
        assertThrows(RuntimeException.class, () -> Vouch.verifyDidWebvhLog(
                request.replace("\"now\":", "\"options\":{\"limits\":{\"maxEntries\":1001}},\"now\":")));
    }

    /** The log test-vectors/did-webvh/example.jsonl hosts for its DID, made for the Ed25519 seed 100 (the number 100 as 32 big-endian bytes). */
    private static final String EXAMPLE_DID = "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com";
    private static final String SEED_100 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGQ=";
    /** The Ed25519 public key of seed 100 (the example log's z6MkeaCBF6LB9rddbnhdBwywJhbJiX2LVXiQjUgaQzBFo4i7). */
    private static final String PUBLIC_100 = "AcaxKSasjLh3j5es5N5ubXGMJCES3JPVEWYwPGEQS8w=";

    @Test
    void aDidWebvhGrantIssuerTakesItsKeyFromItsLog() throws Exception {
        String log = Files.readString(Path.of("../../test-vectors/did-webvh/example.jsonl"));
        String leaf = Vouch.generateEd25519();
        String leafDid = field(leaf, "did_key");
        String grant = Vouch.sign("{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],"
                + "\"type\":[\"VerifiableCredential\",\"VouchCredential\"],\"issuer\":\"" + EXAMPLE_DID + "\","
                + "\"validFrom\":\"2026-04-26T09:00:00Z\",\"validUntil\":\"2026-04-26T12:00:00Z\","
                + "\"credentialSubject\":{\"id\":\"" + EXAMPLE_DID + "\",\"vouchVersion\":\"1.0\",\"intent\":{"
                + "\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://x/a\",\"delegatee\":\"" + leafDid + "\"}}}",
                SEED_100, EXAMPLE_DID + "#key-1", "2026-04-26T09:00:00Z");
        String cred = Vouch.sign("{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],"
                + "\"type\":[\"VerifiableCredential\",\"VouchCredential\"],\"issuer\":\"" + leafDid + "\","
                + "\"validFrom\":\"2026-04-26T10:00:00Z\",\"validUntil\":\"2026-04-26T10:05:00Z\","
                + "\"credentialSubject\":{\"id\":\"" + leafDid + "\",\"vouchVersion\":\"1.0\",\"intent\":{"
                + "\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://x/a/b\"},"
                + "\"delegationChain\":[{\"issuer\":\"" + EXAMPLE_DID + "\",\"subject\":\"" + leafDid + "\","
                + "\"parentCredential\":" + grant + "}]}}",
                field(leaf, "seed_b64"), leafDid + "#" + leafDid.substring("did:key:".length()), "2026-04-26T10:00:00Z");
        String base = "{\"credential\":" + cred + ",\"publicKey\":\"" + field(leaf, "public_b64")
                + "\",\"now\":\"2026-04-26T10:01:00Z\",\"clockSkewSeconds\":30";

        // The root's key comes from its verified log, and its version is reported.
        String ok = Vouch.verifyCredentialRequest(base + ",\"trustedRoots\":[\"" + EXAMPLE_DID + "\"],"
                + "\"grantLogs\":{\"" + EXAMPLE_DID + "\":" + VouchCredentials.str(log) + "}}");
        assertTrue(ok.contains("\"valid\":true"), ok);
        assertTrue(ok.contains("\"grantVersionIds\":{\"" + EXAMPLE_DID + "\":\"1-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq\"}"), ok);
        // No log: no key.
        String none = Vouch.verifyCredentialRequest(base + ",\"trustedRoots\":[\"" + EXAMPLE_DID + "\"]}");
        assertTrue(none.contains("\"chainReason\":\"delegation_issuer_key_unresolved\""), none);
        // A grant key resolves the signature but never makes a trusted root.
        String untrusted = Vouch.verifyCredentialRequest(base + ",\"trustedRoots\":[],"
                + "\"grantKeys\":{\"" + EXAMPLE_DID + "\":\"" + PUBLIC_100 + "\"}}");
        assertTrue(untrusted.contains("\"chainReason\":\"untrusted_principal\""), untrusted);
        String trusted = Vouch.verifyCredentialRequest(base + ",\"trustedRoots\":[\"" + EXAMPLE_DID + "\"],"
                + "\"grantKeys\":{\"" + EXAMPLE_DID + "\":\"" + PUBLIC_100 + "\"}}");
        assertTrue(trusted.contains("\"valid\":true"), trusted);
        // A fixed log clock before the log's first entry refuses the log.
        String fixed = Vouch.verifyCredentialRequest(base + ",\"trustedRoots\":[\"" + EXAMPLE_DID + "\"],"
                + "\"grantLogs\":{\"" + EXAMPLE_DID + "\":" + VouchCredentials.str(log) + "},\"logNow\":\"2025-06-01T00:00:00Z\"}");
        assertTrue(fixed.contains("a versionTime is more than five minutes in the future"), fixed);
        assertThrows(RuntimeException.class, () -> Vouch.verifyCredentialRequest("{}"));
    }

    @Test
    void grantDigestMatchesTheSharedVector() throws Exception {
        String vec = Files.readString(Path.of("../../test-vectors/delegation-chain/flat.json"));
        int at = vec.indexOf("\"digests\"");
        int end = vec.indexOf("\"cases\"", at);
        Pattern digest = Pattern.compile("\"digest\"\\s*:\\s*\"([^\"]+)\"");
        int seen = 0;
        for (int g = vec.indexOf("\"grant\"", at); g >= 0 && g < end; ) {
            String grant = extractObject(vec, g);
            int after = vec.indexOf('{', g) + grant.length();
            Matcher m = digest.matcher(vec);
            assertTrue(m.find(after));
            assertEquals(m.group(1), Vouch.grantDigest(grant));
            seen++;
            g = vec.indexOf("\"grant\"", after);
        }
        assertTrue(seen >= 4);
        // Only a JSON object has a digest.
        for (String bad : new String[] {"[]", "\"grant\"", "null", "{\"a\":"}) {
            assertThrows(RuntimeException.class, () -> Vouch.grantDigest(bad));
        }
    }

    private static String extractObject(String json, int fromKey) {
        int b = json.indexOf('{', fromKey);
        int depth = 0;
        boolean inStr = false, esc = false;
        for (int i = b; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
            } else if (c == '"') inStr = true;
            else if (c == '{') depth++;
            else if (c == '}') { depth--; if (depth == 0) return json.substring(b, i + 1); }
        }
        throw new RuntimeException("unterminated object");
    }
}
