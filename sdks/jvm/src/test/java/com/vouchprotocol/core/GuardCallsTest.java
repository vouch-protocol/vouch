package com.vouchprotocol.core;

import static com.vouchprotocol.core.GuardTest.list;
import static com.vouchprotocol.core.GuardTest.vectors;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** What a call must name as its resource, and the caller's workload read from its client certificate. */
class GuardCallsTest {

    private static final String AGENT = "spiffe://example.org/ns/prod/sa/agent";
    private static final Instant VECTOR_NOW = Instant.parse("2026-12-01T12:00:00Z");

    private static List<byte[]> der(Object pems) {
        List<byte[]> out = new ArrayList<>();
        for (String pem : GuardNative.texts(pems)) {
            StringBuilder body = new StringBuilder();
            for (String line : pem.split("\n")) {
                if (!line.startsWith("-----")) body.append(line);
            }
            out.add(Base64.getDecoder().decode(body.toString()));
        }
        return out;
    }

    private static List<byte[]> chain(String name) throws IOException {
        for (Map<String, Object> one : list(vectors("spiffe/peer-certificates.json").get("cases"))) {
            if (name.equals(one.get("name"))) return der(one.get("chain"));
        }
        throw new AssertionError("no case " + name);
    }

    private static Map<String, String> bundles() throws IOException {
        return bundles("spiffe/peer-certificates.json");
    }

    private static Map<String, String> bundles(String file) throws IOException {
        Map<String, String> out = new LinkedHashMap<>();
        GuardNative.object(vectors(file).get("bundles"))
                .forEach((domain, pems) -> out.put(domain, String.join("", GuardNative.texts(pems))));
        return out;
    }

    private static String read(PeerCertificate reader, List<byte[]> chain, Instant at) {
        try {
            return reader.read(chain, at);
        } catch (PeerCertificateException e) {
            return e.reason();
        }
    }

    // A client can name a new signature type on every call: the log says the
    // reason once, with the first detail.
    @Test
    void eachReasonIsToldOnceWhateverItsDetail() throws IOException {
        String file = "spiffe/svid-certificates.json";
        PeerCertificate reader = new PeerCertificate(bundles(file));
        byte[] leaf = null;
        for (Map<String, Object> one : list(vectors(file).get("cases"))) {
            if ("a SHA-1 signature".equals(one.get("name"))) leaf = der(one.get("chain")).get(0);
        }
        // sha1WithRSAEncryption, 1.2.840.113549.1.1.5, in the certificate and in its signature.
        byte[] oid = {0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x05};
        List<Integer> at = new ArrayList<>();
        for (int i = 0; i + oid.length <= leaf.length; i++) {
            if (Arrays.equals(Arrays.copyOfRange(leaf, i, i + oid.length), oid)) at.add(i);
        }
        assertEquals(2, at.size());
        List<String> told = Collections.synchronizedList(new ArrayList<>());
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getMessage().contains("1.2.840.113549.1.1.")) told.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("vouch.guard");
        logger.addHandler(handler);
        java.util.Set<String> details = new java.util.HashSet<>();
        try {
            // 100 certificates, each with a signature type of its own.
            for (int last = 0x10; last < 0x74; last++) {
                byte[] patched = leaf.clone();
                for (int i : at) patched[i + oid.length - 1] = (byte) last;
                List<byte[]> chain = Collections.singletonList(patched);
                PeerCertificateException refused =
                        assertThrows(PeerCertificateException.class, () -> reader.read(chain, VECTOR_NOW));
                assertEquals("svid_untrusted", refused.reason());
                assertTrue(refused.detail().contains("1.2.840.113549.1.1." + last), refused.detail());
                details.add(refused.detail());
                assertNull(reader.readOrNull(chain, VECTOR_NOW));
            }
        } finally {
            logger.removeHandler(handler);
        }
        assertEquals(100, details.size());
        assertEquals(1, told.size(), told.toString());
        assertTrue(told.get(0).contains("1.2.840.113549.1.1.16"), told.get(0));
    }

    @Test
    void callResourceAsTheVectorSays() throws IOException {
        for (Map<String, Object> one : list(vectors("call-resource/vector.json").get("cases"))) {
            String arguments = (String) one.get("arguments");
            String template = (String) one.get("template");
            if (one.get("resource") == null) {
                assertThrows(Vouch.VouchException.class, () -> Guard.callResource(arguments, template),
                        (String) one.get("name"));
            } else {
                assertEquals(one.get("resource"), Guard.callResource(arguments, template), (String) one.get("name"));
            }
        }
    }

    // Real signatures: ECDSA, RSA and RSA-PSS are checked with Java's own cryptography.
    @Test
    void certificatesAsTheVectorSays() throws IOException {
        List<String> wrong = new ArrayList<>();
        for (String file : new String[] {"spiffe/peer-certificates.json", "spiffe/svid-certificates.json"}) {
            for (Map<String, Object> one : list(vectors(file).get("cases"))) {
                // A reader of its own: it remembers the intermediates it has seen.
                String got;
                String said = null;
                try {
                    got = new PeerCertificate(bundles(file)).read(der(one.get("chain")), VECTOR_NOW);
                } catch (PeerCertificateException e) {
                    got = e.reason();
                    said = e.detail();
                }
                if (!java.util.Objects.equals(said, one.get("detail"))) wrong.add(one.get("name") + ": said " + said);
                Object expected = one.get("spiffeId") != null ? one.get("spiffeId") : one.get("reason");
                if (!got.equals(expected)) wrong.add(one.get("name") + ": " + got + ", not " + expected);
            }
        }
        assertEquals("", String.join("\n", wrong));
    }

    @Test
    void theSharedChainsAsPythonJudgesThem() throws IOException {
        Map<String, Object> vector = vectors("spiffe/svid-chains.json");
        String domain = (String) vector.get("trustDomain");
        Instant now = Instant.parse((String) vector.get("now"));
        List<String> wrong = new ArrayList<>();
        for (Map<String, Object> one : list(vector.get("cases"))) {
            PeerCertificate reader = new PeerCertificate(
                    Collections.singletonMap(domain, String.join("", GuardNative.texts(one.get("bundle")))));
            String got = read(reader, der(one.get("chain")), now);
            Object expected = one.get("spiffeId") != null ? one.get("spiffeId") : one.get("reason");
            if (!got.equals(expected)) wrong.add(one.get("name") + ": " + got + ", not " + expected);
        }
        assertEquals("", String.join("\n", wrong));
    }

    @Test
    void aSetupMistakeNoCertificateAndAHostThatSaysNo() throws IOException {
        assertThrows(Vouch.VouchException.class,
                () -> new PeerCertificate(Collections.singletonMap("example.org", "junk")));
        PeerCertificate reader = new PeerCertificate(bundles());
        assertEquals("svid_unavailable", read(reader, Collections.emptyList(), Instant.now()));
        assertNull(reader.readOrNull(Collections.singletonList(new byte[] {1, 2, 3}), Instant.now()));
        PeerCertificate no = new PeerCertificate(bundles(), check -> false);
        assertEquals("svid_untrusted", read(no, chain("a long-lived ECDSA workload"), Instant.now()));
    }

    private static final class Gate {
        AgentIdentity agent;
        Guard guard;
    }

    private static Gate gate(boolean reads) throws IOException {
        Map<String, Object> keys = JsonReader.objectStrict(Vouch.generateEd25519());
        String seed = (String) keys.get("seed_b64");
        String did = (String) keys.get("did_key");
        Gate out = new Gate();
        out.agent = AgentIdentity.load(did, seed, (String) keys.get("public_b64"));
        Instant now = Instant.ofEpochSecond(Instant.now().getEpochSecond());
        String binding = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"],"
                + "\"type\":[\"VerifiableCredential\",\"VouchSpiffeBinding\"],"
                + "\"id\":\"urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42\",\"issuer\":\"" + did + "\","
                + "\"validFrom\":\"" + now.minusSeconds(60) + "\",\"validUntil\":\"" + now.plusSeconds(3600) + "\","
                + "\"credentialSubject\":{\"id\":\"" + did + "\",\"spiffeId\":\"" + AGENT
                + "\",\"trustDomain\":\"example.org\"}}";
        String signed = Vouch.attachProof(binding, seed, did + "#" + did.substring("did:key:".length()), now.toString());
        Guard.Options options = new Guard.Options().audit(Audit.off()).replayStore(new MemoryReplayStore())
                .spiffe(SpiffeBindings.of(Collections.singletonList(signed)));
        if (reads) options.peerCertificate(new PeerCertificate(bundles()));
        // The workload here holds an Ed25519 key alone, so this guard accepts that.
        out.guard = new Guard(new Rules().target("crm").trustedRoot(did).allow("read_customer", "customers/**")
                .section("credential", Collections.singletonMap("requirePostQuantum", false)), options);
        return out;
    }

    private static String credential(AgentIdentity agent, String action, String resource) {
        // Both proofs when the agent has an ML-DSA key, else Ed25519 alone.
        return agent.sign(action, "crm", resource,
                new AgentIdentity.SignOptions().postQuantum(agent.mldsaPublicKeyB64() != null));
    }

    private static boolean ask(Gate gate, String passed, String workload) throws IOException {
        Call call = new Call("read_customer", "customers/7");
        if (passed != null) call.peerSpiffeId(passed);
        if (workload != null) call.peerCertificate(chain(workload));
        return gate.guard.check(credential(gate.agent, "read_customer", "customers/7"), call).allowed();
    }

    @Test
    void theWorkloadComesFromTheCertificateAlone() throws IOException {
        Gate gate = gate(true);
        assertTrue(ask(gate, null, "a long-lived workload"));
        assertTrue(ask(gate, null, "a long-lived ECDSA workload"));
        assertTrue(ask(gate, "spiffe://example.org/other", "a long-lived workload"));
        assertFalse(ask(gate, AGENT, "another long-lived workload"));
        assertFalse(ask(gate, AGENT, null));
        for (String refused : Arrays.asList("two SPIFFE IDs", "a web address only",
                "a partner's authority signs our ID", "a trust domain nobody accepts", "expired")) {
            assertFalse(ask(gate, AGENT, refused), refused);
        }
    }

    // The SDK's own last check, as TaskGrantGuard and InputLevels ask the guard.
    @Test
    void aHookedCheckReadsTheCertificateAsCheckDoes() throws IOException {
        Gate gate = gate(true);
        for (String workload : Arrays.asList("another long-lived workload", null)) {
            Call plain = new Call("read_customer", "customers/7").peerSpiffeId(AGENT);
            Call hooked = new Call("read_customer", "customers/7").peerSpiffeId(AGENT);
            if (workload != null) {
                plain.peerCertificate(chain(workload));
                hooked.peerCertificate(chain(workload));
            }
            Decision expected = gate.guard.check(credential(gate.agent, "read_customer", "customers/7"), plain);
            Decision refused = gate.guard.checkHooked(credential(gate.agent, "read_customer", "customers/7"), hooked,
                    null, first -> null);
            assertFalse(refused.allowed(), String.valueOf(workload));
            assertEquals(expected.reason(), refused.reason(), String.valueOf(workload));
            assertEquals(expected.detail(), refused.detail(), String.valueOf(workload));
        }
        Call right = new Call("read_customer", "customers/7").peerCertificate(chain("a long-lived workload"));
        Decision allowed = gate.guard.checkHooked(credential(gate.agent, "read_customer", "customers/7"), right,
                null, first -> null);
        assertTrue(allowed.allowed(), allowed.detail());
    }

    @Test
    void theSDKsOwnLastCheckReadsTheCertificateToo() throws IOException {
        Gate gate = gate(true);
        Decision allowed = gate.guard.checkHooked(credential(gate.agent, "read_customer", "customers/7"),
                new Call("read_customer", "customers/7").peerCertificate(chain("a long-lived workload")), null,
                first -> null);
        assertTrue(allowed.allowed(), allowed.detail());
        Decision refused = gate.guard.checkHooked(credential(gate.agent, "read_customer", "customers/7"),
                new Call("read_customer", "customers/7").peerSpiffeId(AGENT)
                        .peerCertificate(chain("another long-lived workload")), null, first -> null);
        assertFalse(refused.allowed());
    }

    @Test
    void aSignedJobCallReadsTheCertificateAndNeverThePassedId() throws IOException {
        // The guard pins both of the lead's keys, so the call and the binding below carry both proofs.
        AgentIdentity lead = AgentIdentity.create(null);
        String did = lead.did();
        String seed = lead.seedB64();
        AgentIdentity owner = AgentIdentity.create(null);
        Instant now = Instant.ofEpochSecond(Instant.now().getEpochSecond());
        String binding = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"],"
                + "\"type\":[\"VerifiableCredential\",\"VouchSpiffeBinding\"],"
                + "\"id\":\"urn:uuid:7a1c2e3f-4b5d-4e6f-8a7b-9c0d1e2f3a4b\",\"issuer\":\"" + did + "\","
                + "\"validFrom\":\"" + now.minusSeconds(60) + "\",\"validUntil\":\"" + now.plusSeconds(3600) + "\","
                + "\"credentialSubject\":{\"id\":\"" + did + "\",\"spiffeId\":\"" + AGENT
                + "\",\"trustDomain\":\"example.org\"}}";
        String method = did + "#" + did.substring("did:key:".length());
        String signed = Vouch.signDual(binding, seed, lead.mldsaSecretKeyB64(), lead.mldsaPublicKeyB64(), method,
                did + "#key-2", now.toString());
        MemoryJobStore store = new MemoryJobStore();
        String card = JobGuardTest.issueCard(owner, did, "{\"title\":\"Look up customers\",\"endsIn\":3600,"
                + "\"lines\":[{\"action\":\"crm_lookup\"}]}", store.storeId());
        Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                + owner.did() + "\"],\"keys\":" + PinnedKeys.text(owner, lead) + "},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        Guard guard = new Guard(policy, new Guard.Options().audit(Audit.off()).replayStore(new MemoryReplayStore())
                .jobStore(store).spiffe(SpiffeBindings.of(Collections.singletonList(signed)))
                .peerCertificate(new PeerCertificate(bundles())));
        AgentIdentity.SignCallOptions under = new AgentIdentity.SignCallOptions().parentCredential(card).postQuantum(true);
        // Another workload's certificate, with our own ID passed in beside it: refused.
        Decision refused = guard.checkCall(lead.signCall("crm_lookup", "{\"customer_id\":\"C1\"}", under),
                new Guard.CheckCallOptions().peerSpiffeId(AGENT).peerCertificate(chain("another long-lived workload")));
        assertFalse(refused.allowed());
        Decision allowed = guard.checkCall(lead.signCall("crm_lookup", "{\"customer_id\":\"C2\"}", under),
                new Guard.CheckCallOptions().peerCertificate(chain("a long-lived workload")));
        assertTrue(allowed.allowed(), allowed.detail());
    }

    @Test
    void withNoReaderACertificateStillSilencesThePassedId() throws IOException {
        Gate gate = gate(false);
        assertTrue(ask(gate, AGENT, null));
        Decision refused = gate.guard.check(credential(gate.agent, "read_customer", "customers/7"),
                new Call("read_customer", "customers/7").peerSpiffeId(AGENT)
                        .peerCertificate(chain("a long-lived workload")));
        assertFalse(refused.allowed());
        assertEquals("no SPIFFE ID from the mTLS peer", refused.detail());
    }

    @Test
    void aReaderWithoutSpiffeBindingsStopsTheStart() throws IOException {
        Guard.Options options = new Guard.Options().audit(Audit.off()).peerCertificate(new PeerCertificate(bundles()));
        PolicyException error = assertThrows(PolicyException.class, () -> new Guard(
                new Rules().target("crm").trustedRoot("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
                        .allow("read_customer", "customers/**"), options));
        assertTrue(error.getMessage().startsWith("peerCertificate says which workspace a call comes from, "
                + "and the guard does not check it."), error.getMessage());
    }

    private static String params(String tool, Object id, String credential) {
        Map<String, Object> arguments = new LinkedHashMap<>();
        arguments.put("id", id);
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("name", tool);
        params.put("arguments", arguments);
        params.put("_meta", Collections.singletonMap("com.vouch-protocol/credential", credential));
        return Json.write(params);
    }

    @Test
    void aToolCallReadsTheCertificateToo() throws IOException {
        Gate gate = gate(true);
        String params = params("read_customer", 7, credential(gate.agent, "read_customer", "customers/7"));
        Decision decision = gate.guard.checkToolCall(params,
                new Guard.Tool().resource("customers/{id}").peerCertificate(chain("a long-lived workload")));
        assertTrue(decision.allowed(), decision.detail());
    }

    @Test
    void aToolThatExistsButIsNotAllowedAndAResourceOutsideTheTemplate() {
        AgentIdentity agent = AgentIdentity.create(null, 300);
        Guard open = new Guard(PinnedKeys.pin(
                new Rules().target("crm").trustedRoot(agent.did()).allow("read_customer", "customers/**"), agent),
                new Guard.Options().audit(Audit.off()).replayStore(new MemoryReplayStore()));
        assertTrue(open.checkToolCall(params("read_customer", 7, credential(agent, "read_customer", "customers/7")),
                "customers/{id}").allowed());
        assertEquals(GuardReason.NO_MATCHING_RULE, open.checkToolCall(
                params("delete_customer", 7, credential(agent, "delete_customer", "customers/7")), "customers/{id}").reason());
        assertEquals(GuardReason.MISMATCH, open.checkToolCall(
                params("read_customer", 8, credential(agent, "read_customer", "customers/7")), "customers/{id}").reason());
        assertFalse(open.checkToolCall(params("read_customer", "../admin",
                credential(agent, "read_customer", "customers/7")), "customers/{id}").allowed());
    }
}
