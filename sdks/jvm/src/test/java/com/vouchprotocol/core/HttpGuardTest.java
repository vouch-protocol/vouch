package com.vouchprotocol.core;

import static com.vouchprotocol.core.GuardTest.list;
import static com.vouchprotocol.core.GuardTest.vectors;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The shared cases in test-vectors/http-call, played through HttpGuard. */
class HttpGuardTest {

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

    /**
     * The options of a guard that checks the caller's workload: the signer binds itself to peer.spiffeId, and
     * the guard reads certificates with peer.bundles.
     */
    private static Guard.Options checkingTheWorkload(String did, String seed, Map<String, Object> peer) {
        Instant now = Instant.ofEpochSecond(Instant.now().getEpochSecond());
        String binding = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"],"
                + "\"type\":[\"VerifiableCredential\",\"VouchSpiffeBinding\"],"
                + "\"id\":\"urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42\",\"issuer\":\"" + did + "\","
                + "\"validFrom\":\"" + now.minusSeconds(60) + "\",\"validUntil\":\"" + now.plusSeconds(3600) + "\","
                + "\"credentialSubject\":{\"id\":\"" + did + "\",\"spiffeId\":\"" + peer.get("spiffeId")
                + "\",\"trustDomain\":\"example.org\"}}";
        String signed = Vouch.attachProof(binding, seed, did + "#" + did.substring("did:key:".length()), now.toString());
        Map<String, String> bundles = new LinkedHashMap<>();
        object(peer.get("bundles")).forEach((domain, pems) -> bundles.put(domain, String.join("", GuardNative.texts(pems))));
        return new Guard.Options().replayStore(new MemoryReplayStore()).log((line, decision) -> { })
                .spiffe(SpiffeBindings.of(Collections.singletonList(signed)))
                .peerCertificate(new PeerCertificate(bundles));
    }

    /** A guard that pins both of the agent's keys and asks for both proofs. */
    private static HttpGuard gate(AgentIdentity agent, List<?> allow, Object target, Object maxBytes) {
        return gate(agent, allow, target, maxBytes,
                new Guard.Options().replayStore(new MemoryReplayStore()).log((line, decision) -> { }), false);
    }

    /**
     * A guard for one agent. With {@code workload}, it checks the caller's workload; the binding there carries
     * the Ed25519 proof alone, so the guard takes that alone, as in GuardCallsTest. Otherwise it pins both of
     * the agent's keys and asks for both proofs.
     */
    private static HttpGuard gate(AgentIdentity agent, List<?> allow, Object target, Object maxBytes,
            Guard.Options options, boolean workload) {
        String did = agent.did();
        List<Object> allowed = new ArrayList<>();
        for (Object resource : allow) {
            allowed.add(map("action", "*", "resource", resource));
        }
        Map<String, Object> trust = workload ? map("issuers", Collections.singletonList(did))
                : map("issuers", Collections.singletonList(did), "keys", PinnedKeys.of(agent));
        Map<String, Object> credential = workload ? map("maxBytes", maxBytes, "requirePostQuantum", false)
                : map("maxBytes", maxBytes);
        Map<String, Object> policy = map("version", 1, "target", target,
                "trust", trust,
                "rules", Collections.singletonList(map("did", did, "allow", allowed)),
                "checks", map("revocation", false),
                "credential", credential);
        return new HttpGuard(new Guard(Policy.fromJson(GuardNative.write(policy)), options));
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    private static Map<String, Object> object(Object value) {
        return GuardNative.object(value);
    }

    @Test
    void theSharedCasesGiveTheSameAnswers() throws Exception {
        Map<String, Object> vector = vectors("http-call/vector.json");
        String action = (String) vector.get("action");
        String target = (String) vector.get("target");
        List<Map<String, Object>> cases = new ArrayList<>(list(vector.get("cases")));
        cases.addAll(list(vector.get("overPath")));
        assertTrue(cases.size() >= 320);
        int workloadCases = 0;
        for (Map<String, Object> c : cases) {
            String name = (String) c.get("name");
            boolean workload = c.get("peer") != null;
            AgentIdentity agent;
            String seed = null;
            String credential;
            if (!workload) {
                // Both keys, both pinned, both proofs.
                agent = AgentIdentity.create(null);
                AgentIdentity.SignOptions stated = new AgentIdentity.SignOptions();
                if (c.get("amount") != null) stated.amount(((Number) c.get("amount")).doubleValue());
                credential = agent.sign(action, target, (String) c.get("sign"), stated);
            } else {
                // The workload binding is signed with the Ed25519 seed alone.
                Map<String, Object> keys = JsonReader.objectStrict(Vouch.generateEd25519());
                seed = (String) keys.get("seed_b64");
                agent = AgentIdentity.load((String) keys.get("did_key"), seed, (String) keys.get("public_b64"));
                credential = agent.sign(action, target, (String) c.get("sign"),
                        new AgentIdentity.SignOptions().postQuantum(false));
            }
            Map<String, Object> request = object(c.get("request"));
            Map<String, Object> routeOf = object(c.get("route"));
            Map<String, Object> want = object(c.get("expect"));

            HttpCall call = new HttpCall((String) request.get("method"), (String) request.get("scheme"),
                    (String) request.get("target"));
            for (Object line : (List<?>) request.get("headers")) {
                List<?> pair = (List<?>) line;
                call.header((String) pair.get(0), (String) pair.get(1));
            }
            int copies = "header".equals(c.get("credential")) ? 1 : "twice".equals(c.get("credential")) ? 2 : 0;
            for (int i = 0; i < copies; i++) {
                call.header("Vouch-Credential", credential);
            }
            if ("long".equals(c.get("credential"))) {
                char[] text = new char[((Number) vector.get("maxBytes")).intValue() + 1];
                Arrays.fill(text, 'x');
                call.header("Vouch-Credential", new String(text));
            }
            if (request.get("routePath") != null) call.routePath((String) request.get("routePath"));
            Map<String, Object> server = object(request.get("server"));
            call.server((String) server.get("host"), ((Number) server.get("port")).intValue());
            String text = (String) request.get("body");
            String bytes = (String) request.get("bodyB64");
            byte[] body = bytes != null
                ? Base64.getDecoder().decode(bytes)
                : (text == null ? "" : text.replace("@credential@", credential)).getBytes(StandardCharsets.UTF_8);
            boolean fails = Boolean.TRUE.equals(request.get("bodyFails"));
            call.body(max -> {
                if (fails) throw new IOException("the client went away");
                return Arrays.copyOf(body, Math.min(body.length, max + 1));
            });

            HttpRoute route = new HttpRoute(action).resource((String) routeOf.get("resource"))
                    .bindBody((Boolean) routeOf.get("bindBody")).amount((String) routeOf.get("amount"))
                    .bodyHasNoAmount(Boolean.TRUE.equals(routeOf.get("bodyHasNoAmount")))
                    .bodyCredential(Boolean.TRUE.equals(routeOf.get("bodyCredential")));
            object(routeOf.get("params")).forEach((k, v) -> route.param(k, (String) v));

            Guard.Options options = new Guard.Options().replayStore(new MemoryReplayStore()).log((line, decision) -> { });
            if (workload) {
                workloadCases++;
                options = checkingTheWorkload(agent.did(), seed, object(vector.get("peer")));
                Object chain = object(c.get("peer")).get("chain");
                if (chain != null) call.peerCertificate(der(chain));
            }
            HttpGuard http = gate(agent, (List<?>) c.get("allow"), target, vector.get("maxBytes"), options, workload);
            int times = c.get("sent") == null ? 1 : ((Number) c.get("sent")).intValue();
            for (int i = 1; i < times; i++) {
                assertTrue(http.check(call, route).allowed(), name);
            }
            HttpDecision got = http.check(call, route);
            String told = name + ": " + got.decision().reason() + " " + got.decision().detail();
            assertEquals(want.get("allowed"), got.allowed(), told);
            if (got.allowed() && want.get("lookedInBody") != null) {
                assertEquals(want.get("lookedInBody"), got.lookedInBody(), name);
            }
            if (c.get("reads") != null && !got.allowed()) {
                assertTrue(http.check(call, route.pathOnly(true)).allowed(), name);
            }
            if (!got.allowed() && want.get("reason") != null) {
                assertEquals(want.get("reason"), got.decision().reason(), name);
                assertEquals(want.get("detail"), got.decision().detail(), name);
                assertEquals(((Number) want.get("status")).intValue(), got.status(), name);
                assertTrue(got.body().startsWith("{\"error\":\"refused\",\"reason\":"), name);
            }
        }
        assertTrue(workloadCases >= 6, "the cases with a client certificate");
    }

    @Test
    void anAmountIsReadFromTheBody() {
        AgentIdentity agent = AgentIdentity.create(null);
        byte[] body = "{\"total\":5}".getBytes(StandardCharsets.UTF_8);
        HttpCall call = new HttpCall("POST", "https", "/charge").header("Host", "api.example").body(max -> body);
        HttpDecision d = gate(agent, Collections.singletonList("**"), "api", 4096)
                .check(call, new HttpRoute("charge").amount("body:total"));
        assertEquals(401, d.status());
        assertArrayEquals(body, d.requestBody());
    }

    @Test
    void aPostWithNoBodyReaderIsRefused() {
        AgentIdentity agent = AgentIdentity.create(null);
        HttpCall call = new HttpCall("POST", "https", "/items").header("Host", "api.example");
        HttpDecision d = gate(agent, Collections.singletonList("**"), "api", 4096)
                .check(call, new HttpRoute("call"));
        assertEquals(false, d.allowed());
        assertEquals("the request's body did not reach the guard", d.decision().detail());
    }

    @Test
    void aBodyThatCannotBeReadIsRefused() {
        AgentIdentity agent = AgentIdentity.create(null);
        List<HttpCall.Body> readers = Arrays.asList(max -> null, max -> {
            throw new IOException("the client went away");
        });
        for (HttpCall.Body reader : readers) {
            HttpCall call = new HttpCall("GET", "https", "/items").header("Host", "api.example")
                    .header("Vouch-Credential", agent.sign("call", "api", "GET https://api.example/items")).body(reader);
            assertEquals(false, gate(agent, Collections.singletonList("**"), "api", 4096)
                    .check(call, new HttpRoute("call")).allowed());
        }
    }

    @Test
    void aRouteTakesAResourceThatCanWork() throws Exception {
        List<Map<String, Object>> templates = list(vectors("http-call/vector.json").get("templates"));
        assertTrue(templates.size() > 0);
        for (Map<String, Object> c : templates) {
            String resource = (String) c.get("resource");
            if (Boolean.TRUE.equals(c.get("works"))) {
                new HttpRoute("call").resource(resource);
            } else {
                assertThrows(IllegalArgumentException.class, () -> new HttpRoute("call").resource(resource), resource);
            }
        }
        assertThrows(IllegalArgumentException.class, () -> new HttpRoute("call").amount("query:"));
        assertThrows(IllegalArgumentException.class, () -> new HttpRoute("call").amount("body:"));
        assertThrows(IllegalArgumentException.class, () -> new HttpRoute("call").amount("path:"));
    }
}
