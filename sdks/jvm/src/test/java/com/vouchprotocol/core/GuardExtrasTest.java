package com.vouchprotocol.core;

import static com.vouchprotocol.core.GuardTest.host;
import static com.vouchprotocol.core.GuardTest.list;
import static com.vouchprotocol.core.GuardTest.plain;
import static com.vouchprotocol.core.GuardTest.same;
import static com.vouchprotocol.core.GuardTest.vectors;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The guard's extras: the shared vectors, and the ways to get round each check. */
class GuardExtrasTest {

    static boolean leftOut(Map<String, Object> c) {
        return c.containsKey("languages") && !GuardNative.texts(c.get("languages")).contains("java")
                || c.containsKey("notYet") && GuardNative.texts(c.get("notYet")).contains("java");
    }

    /** A case with everything {@link GuardTest#host} reads. */
    static Map<String, Object> filled(Map<String, Object> c) {
        Map<String, Object> out = new LinkedHashMap<>(c);
        out.putIfAbsent("answers", Collections.emptyMap());
        out.putIfAbsent("can", Collections.emptyList());
        out.putIfAbsent("store", "first");
        return out;
    }

    /** One case of a file of decisions, through the public guard. */
    static void decisionCase(Map<String, Object> c, Path dir) throws Exception {
        String name = (String) c.get("name");
        Path folder = Files.createDirectory(dir);
        Path file = folder.resolve("vouch-policy.json");
        Files.write(file, ((String) c.get("policy")).getBytes(StandardCharsets.UTF_8));
        Map<String, List<String>> asked = new LinkedHashMap<>();
        List<Object> replay = new ArrayList<>();
        Map<String, Object> full = filled(c);
        Guard.Options options = host(full, asked, replay);
        Map<String, Object> answers = GuardNative.object(full.get("answers"));
        if (options.sources.remove("registry") != null) {
            options.revocationRegistry(did -> {
                asked.computeIfAbsent("registry", k -> new ArrayList<>()).add(did);
                Object said = answers.get("registry") == null ? null : GuardNative.object(answers.get("registry")).get(did);
                return (Boolean) said;
            });
        }
        Supplier<Double> amount = null;
        if (options.sources.remove("amount") != null) {
            amount = () -> {
                asked.computeIfAbsent("amount", k -> new ArrayList<>()).add("call");
                Object said = GuardNative.object(answers.get("amount")).get("call");
                return said instanceof Number ? ((Number) said).doubleValue() : null;
            };
        }
        if (c.get("workspace") != null) {
            Map<String, Object> w = GuardNative.object(c.get("workspace"));
            List<String> bindings = new ArrayList<>();
            for (Object one : (List<?>) w.get("bindings")) bindings.add(GuardNative.write(one));
            SpiffeBindings spiffe = SpiffeBindings.of(bindings)
                    .clockSkewSeconds(((Number) w.get("clockSkewSeconds")).longValue());
            if (w.get("trustDomains") != null) {
                spiffe = spiffe.trustDomains(GuardNative.texts(w.get("trustDomains")).toArray(new String[0]));
            }
            if (Boolean.TRUE.equals(w.get("acceptPresented"))) spiffe = spiffe.acceptPresented();
            options.spiffe(spiffe);
        }
        Guard gate = new Guard(Policy.load(file), options);
        if (c.get("revokedList") != null) {
            Files.write(folder.resolve("vouch-revoked.json"), ((String) c.get("revokedList")).getBytes(StandardCharsets.UTF_8));
        }
        Decision d = c.containsKey("card")
                ? gate.checkAgentCard((String) c.get("card"), Boolean.TRUE.equals(c.get("singleUse")))
                : gate.checkJson((String) c.get("credential"), GuardNative.object(c.get("call")), amount);
        same(GuardNative.object(c.get("expect")), d, Boolean.TRUE.equals(c.get("freeNote")), name);
        if (c.get("seen") != null) GuardTest.keptVersions(c, options);
        assertEquals(plain(c.get("replay")), replay.isEmpty() ? null : plain(replay.get(0)), name);
        prefixOfRegistry(c, asked);
        assertEquals(plain(c.get("asked") == null ? Collections.emptyMap() : c.get("asked")), plain(asked), name);
    }

    /** The registry is asked about all at once: what the vector asked comes first. */
    static void prefixOfRegistry(Map<String, Object> c, Map<String, List<String>> asked) {
        Object wanted = c.get("asked") == null ? null : GuardNative.object(c.get("asked")).get("registry");
        List<String> got = asked.get("registry");
        if (wanted != null && got != null && got.size() > ((List<?>) wanted).size()) {
            asked.put("registry", got.subList(0, ((List<?>) wanted).size()));
        }
    }

    static int decisions(String file, Path dir) throws Exception {
        int ran = 0, leftOut = 0;
        List<String> wrong = new ArrayList<>();
        for (Map<String, Object> c : list(vectors(file).get("cases"))) {
            if (leftOut(c)) {
                leftOut++;
                continue;
            }
            try {
                decisionCase(c, dir.resolve("case-" + ran));
            } catch (AssertionError e) {
                String said = e.getMessage();
                wrong.add(said.length() > 160 ? said.substring(0, 160) : said);
            }
            ran++;
        }
        System.out.println(file + ": " + ran + " ran, " + leftOut + " left out");
        assertEquals("", String.join("\n", wrong), wrong.size() + " of " + ran + " differ");
        return ran;
    }

    @Test
    void everyLateCheckOfTheSharedVectors(@TempDir Path dir) throws Exception {
        assertTrue(decisions("guard-late/vector.json", dir) > 85);
    }

    @Test
    void everyAgentCardOfTheSharedVectors(@TempDir Path dir) throws Exception {
        assertTrue(decisions("agent-card/vector.json", dir) > 195);
        assertEquals(vectors("agent-card/vector.json").get("extension"), Guard.A2A_EXTENSION_URI);
    }

    @Test
    void aCardThatCannotBeReadIsRefused() throws Exception {
        for (Map<String, Object> c : list(vectors("agent-card/vector.json").get("unreadable"))) {
            Guard gate = new Guard(Policy.fromJson((String) c.get("policy")),
                    host(filled(c), new LinkedHashMap<>(), new ArrayList<>()));
            assertFalse(gate.checkAgentCard((String) c.get("card")).allowed(), (String) c.get("name"));
        }
    }

    /** What holds a signed card's credential: the params of the extension it declares, else the card. */
    private static Map<String, Object> placeOf(Map<String, Object> card) {
        if (card.containsKey("vouchCredential")) return card;
        for (Map<String, Object> entry : list(JsonReader.member(card.get("capabilities"), "extensions"))) {
            if (Guard.A2A_EXTENSION_URI.equals(entry.get("uri"))) return GuardNative.object(entry.get("params"));
        }
        throw new AssertionError("the card has no credential");
    }

    @Test
    void aCardIsSignedAsTheVectorSays() throws Exception {
        for (Map<String, Object> c : list(vectors("agent-card/vector.json").get("signing"))) {
            String name = (String) c.get("name");
            String card = (String) c.get("card");
            AgentIdentity agent = AgentIdentity.load((String) c.get("issuer"), (String) c.get("seed"),
                    (String) c.get("publicKey"));
            Object parent = c.get("parentCredential");
            AgentIdentity.AgentCardOptions options = new AgentIdentity.AgentCardOptions().postQuantum(false)
                    .parentCredential(parent == null ? null : GuardNative.write(parent));
            if (c.get("error") != null) {
                assertEquals(c.get("error"), assertThrows(AgentIdentity.AgentIdentityException.class,
                        () -> agent.signAgentCard(card, options), name).getMessage(), name);
                continue;
            }
            Map<String, Object> signed = JsonReader.objectStrict(agent.signAgentCard(card, options));
            Map<String, Object> place = placeOf(signed);
            Object subject = JsonReader.member(place.get("vouchCredential"), "credentialSubject");
            assertEquals(plain(c.get("intent")), plain(JsonReader.member(subject, "intent")), name);
            // The card is the one that is wanted, but for the credential.
            Map<String, Object> wanted = JsonReader.objectStrict((String) c.get("signed"));
            String credential = GuardNative.write(place.get("vouchCredential"));
            String standIn = GuardNative.write(placeOf(wanted).get("vouchCredential"));
            assertEquals(plain(wanted),
                    plain(JsonReader.objectStrict(GuardNative.write(signed).replace(credential, standIn))), name);
        }
    }

    /** A guard for signed cards, with these trust.keys and what follows them. */
    private static Guard cardGuard(String keys) {
        return new Guard(Policy.fromJson("{\"version\":1,\"target\":\"files\",\"trust\":{\"keys\":" + keys
                + "},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"operate\",\"target\":\"*\","
                + "\"resource\":\"a2a:agent-card\"}]}]}"), quiet());
    }

    @Test
    void theGuardTakesASignedCardAndRefusesAChangedOne() {
        AgentIdentity agent = AgentIdentity.create(null);
        AgentIdentity company = AgentIdentity.create(null);
        Guard peer = cardGuard(PinnedKeys.text(agent));
        Guard rooted = cardGuard(PinnedKeys.text(company) + ",\"roots\":[\"" + company.did() + "\"]");
        String url = "https://agents.acme.example/a2a";
        AgentIdentity.AgentCardOptions under = new AgentIdentity.AgentCardOptions()
                // The grant names the agent's second key, so the guard knows the company alone.
                .parentCredential(company.delegate(agent.agentLine(), "operate", url, "a2a:agent-card"));
        String anotherKey = agent.did() + company.agentLine().substring(company.did().length());
        AgentIdentity.AgentCardOptions another = new AgentIdentity.AgentCardOptions()
                .parentCredential(company.delegate(anotherKey, "operate", url, "a2a:agent-card"));
        assertTrue(assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> agent.signAgentCard("{\"url\":\"" + url + "\"}", another)).getMessage().contains("key"));
        for (String card : Arrays.asList("{\"url\":\"" + url + "\"}", "{\"url\":\"" + url
                + "\",\"capabilities\":{\"extensions\":[{\"uri\":\"" + Guard.A2A_EXTENSION_URI + "\"}]}}")) {
            for (Guard gate : Arrays.asList(peer, rooted)) {
                String signed = gate == peer ? agent.signAgentCard(card) : agent.signAgentCard(card, under);
                assertTrue(gate.checkAgentCard(signed).allowed());
                Map<String, Object> changed = new LinkedHashMap<>(JsonReader.objectStrict(signed));
                changed.put("name", "Other");
                assertFalse(gate.checkAgentCard(GuardNative.write(changed)).allowed());
            }
        }
    }

    /** A guard for a case of the other calls, that keeps each decision. */
    private static Guard otherGate(Map<String, Object> c, List<Object> replay, List<Decision> decided) {
        Guard.Options options = host(filled(c), new LinkedHashMap<>(), replay).log((line, d) -> decided.add(d));
        return new Guard(Policy.fromJson((String) c.get("policy")), options);
    }

    @Test
    void openaiCallsOfTheSharedVectors() throws Exception {
        Map<String, Object> vectors = vectors("other-calls/vector.json");
        int ran = 0, leftOut = 0;
        for (Map<String, Object> c : list(vectors.get("openai"))) {
            if (leftOut(c)) {
                leftOut++;
                continue;
            }
            String name = (String) c.get("name");
            List<Object> replay = new ArrayList<>();
            Decision d = otherGate(c, replay, new ArrayList<>()).checkOpenAIToolCall(GuardNative.write(c.get("toolCall")),
                    (String) c.get("credential"), (String) c.get("resource"), (String) c.get("amount"));
            same(GuardNative.object(c.get("expect")), d, Boolean.TRUE.equals(c.get("freeNote")), name);
            assertEquals(plain(c.get("replay")), replay.isEmpty() ? null : plain(replay.get(0)), name);
            assertEquals(d.allowed() ? plain(c.get("arguments")) : null, plain(d.arguments()), name);
            ran++;
        }
        for (Map<String, Object> c : list(vectors.get("noFunction"))) {
            Decision d = otherGate(c, new ArrayList<>(), new ArrayList<>())
                    .checkOpenAIToolCall(GuardNative.write(c.get("toolCall")), (String) c.get("credential"));
            assertFalse(d.allowed(), (String) c.get("name"));
            ran++;
        }
        System.out.println("other-calls openai: " + ran + " ran, " + leftOut + " left out");
        assertTrue(ran > 50);
    }

    @Test
    void hasuraRequestsOfTheSharedVectors() throws Exception {
        int ran = 0;
        for (Map<String, Object> c : list(vectors("other-calls/vector.json").get("hasura"))) {
            if (leftOut(c)) continue;
            String name = (String) c.get("name");
            List<Object> replay = new ArrayList<>();
            List<Decision> decided = new ArrayList<>();
            HasuraWebhook hook = new HasuraWebhook(otherGate(c, replay, decided), (String) c.get("resource"),
                    c.get("roles") == null ? null : GuardNative.write(c.get("roles")));
            if (c.get("header") != null) hook = hook.header((String) c.get("header"));
            List<String[]> lines = new ArrayList<>();
            for (Object line : (List<?>) c.get("headers")) {
                lines.add(GuardNative.texts(line).toArray(new String[0]));
            }
            HasuraWebhook.Response got = hook.authenticate(lines);
            assertEquals(plain(c.get("status")), plain(got.status()), name);
            Object body = c.get("body") instanceof String ? JsonReader.parseStrict((String) c.get("body")) : c.get("body");
            assertEquals(plain(body), plain(JsonReader.parseStrict(got.body())), name);
            assertEquals(got.status() == 200, got.allowed(), name);
            same(GuardNative.object(c.get("expect")), decided.get(0), Boolean.TRUE.equals(c.get("freeNote")), name);
            assertEquals(plain(c.get("replay")), replay.isEmpty() ? null : plain(replay.get(0)), name);
            ran++;
        }
        System.out.println("other-calls hasura: " + ran + " ran");
        assertTrue(ran > 20);
    }

    private static Clock at(Object now) {
        return Clock.fixed(Instant.parse((String) now), ZoneOffset.UTC);
    }

    @Test
    void theRegistryListsOfTheSharedVectors() throws Exception {
        Map<String, Object> vectors = vectors("did-registry/vector.json");
        int ran = 0, leftOut = 0;
        for (Map<String, Object> c : list(vectors.get("addresses"))) {
            if (leftOut(c)) {
                leftOut++;
                continue;
            }
            List<String> fetched = new ArrayList<>();
            RevocationRegistry registry = new RevocationRegistry(url -> {
                fetched.add(url);
                return new RevocationRegistry.ListResponse(404, new byte[0]);
            });
            String did = (String) c.get("did");
            String name = (String) c.get("name");
            if ("refuse".equals(c.get("answer"))) {
                assertThrows(Exception.class, () -> registry.isRevoked(did), name);
            } else {
                assertFalse(registry.isRevoked(did), name);
            }
            assertEquals("ask".equals(c.get("answer")) ? Collections.singletonList(c.get("url")) : Collections.emptyList(),
                    fetched, name);
            ran++;
        }
        for (Map<String, Object> c : list(vectors.get("lists"))) {
            if (leftOut(c)) {
                leftOut++;
                continue;
            }
            String name = (String) c.get("name");
            RevocationRegistry registry = new RevocationRegistry(url -> {
                if ("failed".equals(c.get("fetched"))) throw new IOException("no answer");
                if ("notFound".equals(c.get("fetched"))) return new RevocationRegistry.ListResponse(404, new byte[0]);
                Map<String, Object> listed = GuardNative.object(c.get("list"));
                byte[] body = listed.get("b64") != null ? Base64.getDecoder().decode((String) listed.get("b64"))
                        : ((String) listed.get("text")).getBytes(StandardCharsets.UTF_8);
                if (listed.get("padTo") != null) {
                    int length = body.length;
                    body = Arrays.copyOf(body, ((Number) listed.get("padTo")).intValue());
                    Arrays.fill(body, length, body.length, (byte) ' ');
                }
                return new RevocationRegistry.ListResponse(200, body);
            }, at(c.get("now")));
            Object got;
            try {
                got = registry.isRevoked((String) c.get("did"));
            } catch (Exception e) {
                got = null;
            }
            assertEquals(c.get("revoked"), got, name);
            ran++;
        }
        System.out.println("did-registry: " + ran + " ran, " + leftOut + " left out");
        assertTrue(ran > 80);
    }

    @Test
    void yourOwnStoreAndTheDomainTogether() throws Exception {
        String did = "did:web:agent.example";
        for (Map<String, Object> c : list(vectors("did-registry/vector.json").get("together"))) {
            List<String> asked = new ArrayList<>();
            RevocationStore own = new RevocationStore() {
                @Override
                public boolean isRevoked(String who) throws Exception {
                    asked.add("own");
                    if (c.get("own") instanceof Boolean) return (Boolean) c.get("own");
                    throw new IOException("no answer");
                }

                @Override
                public void revoke(String who, Instant from) { }

                @Override
                public void reinstate(String who) { }
            };
            RevocationRegistry registry = new RevocationRegistry(url -> {
                asked.add("domain");
                if (Boolean.FALSE.equals(c.get("domain"))) return new RevocationRegistry.ListResponse(404, new byte[0]);
                if (!Boolean.TRUE.equals(c.get("domain"))) throw new IOException("no answer");
                String body = "{\"revocations\":[{\"did\":\"" + did
                        + "\",\"revoked_at\":1796119200,\"reason\":\"lost\"}],\"updated_at\":1796119200}";
                return new RevocationRegistry.ListResponse(200, body.getBytes(StandardCharsets.UTF_8));
            }, own);
            Object got;
            try {
                got = registry.isRevoked(did);
            } catch (Exception e) {
                got = null;
            }
            assertEquals(c.get("revoked"), got, (String) c.get("name"));
            assertEquals(c.get("asked"), asked, (String) c.get("name"));
        }
    }

    private static LivePass.Check checkLivePass(Map<String, Object> c) {
        LivePass.Options options = new LivePass.Options();
        options.at = Instant.parse((String) c.get("now"));
        // The shared live pass has the Ed25519 signature alone.
        options.requirePostQuantum = false;
        return LivePass.verify(GuardNative.write(c.get("livePass")), (String) c.get("vitalsKey"), options);
    }

    @Test
    void spansOfSigningAndCheckingAsTheVectorSays() throws Exception {
        List<Map<String, Object>> spans = new ArrayList<>();
        Telemetry.enable(spans::add);
        try {
            int ran = 0;
            for (Map<String, Object> c : list(vectors("telemetry-span/vector.json").get("spans"))) {
                String kind = (String) c.get("kind");
                spans.clear();
                if ("sign".equals(kind) || "delegate".equals(kind)) {
                    Telemetry.signed((String) c.get("did"), GuardNative.object(c.get("intent")),
                            c.get("credential") == null ? null : GuardNative.write(c.get("credential")));
                } else if ("verify".equals(kind)) {
                    Map<String, Object> request = new LinkedHashMap<>();
                    request.put("credential", c.get("credential"));
                    request.put("now", c.get("now"));
                    if (c.get("trustedRoot") != null) request.put("trustedRoot", c.get("trustedRoot"));
                    if (c.get("requirePostQuantum") != null) request.put("requirePostQuantum", c.get("requirePostQuantum"));
                    Object said = JsonReader.parse(Vouch.verifyDecision(GuardNative.write(request)));
                    Telemetry.verified(Boolean.TRUE.equals(JsonReader.member(said, "valid")), JsonReader.string(said, "reason"),
                            JsonReader.member(said, "passport"), (String) c.get("credential"));
                } else if ("live_pass.verify".equals(kind)) {
                    checkLivePass(c);
                } else {
                    continue; // guard spans are checked through the guard
                }
                ran++;
                assertEquals(1, spans.size(), (String) c.get("name"));
                assertEquals(plain(c.get("span")), plain(spans.get(0)), (String) c.get("name"));
            }
            assertTrue(ran > 14);
            spans.clear();
            AgentIdentity agent = AgentIdentity.create("agent.example");
            assertTrue(agent.verify(agent.sign("read", "files", "reports")));
            assertEquals(Arrays.asList("vouch.sign", "vouch.verify"),
                    Arrays.asList(spans.get(0).get("name"), spans.get(1).get("name")));

            // A real grant and a real check give one span each.
            AgentIdentity helper = AgentIdentity.create("helper.example");
            spans.clear();
            agent.delegate(helper.did(), "read", "files", "reports");
            assertEquals(1, spans.size());
            assertEquals("vouch.delegate", spans.get(0).get("name"));
            Map<String, Object> session = list(vectors("telemetry-span/vector.json").get("spans")).stream()
                    .filter(c -> "a session".equals(c.get("name"))).findFirst().get();
            spans.clear();
            assertTrue(checkLivePass(session).ok);
            assertEquals(1, spans.size());
            assertEquals("vouch.live_pass.verify", spans.get(0).get("name"));
        } finally {
            Telemetry.disable();
        }
    }

    // -- ways round, on the real core -----------------------------------------

    private static Guard.Options quiet() {
        return new Guard.Options().replayStore(new MemoryReplayStore()).log((line, d) -> { });
    }

    private static Rules rules(AgentIdentity agent) {
        return PinnedKeys.pin(new Rules().target("crm"), agent).issuers(agent.did()).allow("read", "a/**");
    }

    @Test
    void aRevokedDidIsRefusedAndNotKnowingIsNotANo() {
        AgentIdentity agent = AgentIdentity.create(null);
        RevocationRegistry registry = new RevocationRegistry();
        Guard gate = new Guard(rules(agent), quiet().revocationRegistry(registry));
        Call call = new Call("read", "a/1");
        Supplier<String> signed = () -> agent.sign("read", "crm", "a/1");
        assertTrue(gate.check(signed.get(), call).allowed());
        registry.revoke(agent.did());
        assertEquals(GuardReason.REVOKED, gate.check(signed.get(), call).reason());
        registry.reinstate(agent.did());
        assertTrue(gate.check(signed.get(), call).allowed());
        registry.revoke(agent.did(), Instant.now().plusSeconds(3600));
        assertTrue(gate.check(signed.get(), call).allowed());
        Guard broken = new Guard(rules(agent), quiet().revocationRegistry(did -> {
            throw new IOException("down");
        }));
        assertEquals(GuardReason.STATUS_UNAVAILABLE, broken.check(signed.get(), call).reason());
        Guard silent = new Guard(rules(agent), quiet().revocationRegistry(did -> null));
        assertEquals(GuardReason.STATUS_UNAVAILABLE, silent.check(signed.get(), call).reason());
    }

    @Test
    void anAmountIsAskedForOnlyWhenAllElsePassed() {
        AgentIdentity agent = AgentIdentity.create(null);
        Guard gate = new Guard(rules(agent), quiet());
        AtomicInteger asked = new AtomicInteger();
        Supplier<Double> five = () -> {
            asked.incrementAndGet();
            return 5.0;
        };
        String signed = agent.sign("read", "crm", "a/1");
        assertFalse(gate.checkWithAmount(signed, new Call("read", "a/2"), five).allowed());
        assertFalse(gate.checkWithAmount("not json", new Call("read", "a/1"), five).allowed());
        assertEquals(0, asked.get());
        // Signed with no amount, and the tool says 5.
        assertEquals(GuardReason.MISMATCH, gate.checkWithAmount(signed, new Call("read", "a/1"), five).reason());
        assertEquals(1, asked.get());
        for (Supplier<Double> bad : Arrays.<Supplier<Double>>asList(() -> null, () -> Double.NaN, () -> {
            throw new IllegalStateException("boom");
        })) {
            Decision d = gate.checkWithAmount(signed, new Call("read", "a/1").amount(5), bad);
            assertEquals(GuardReason.MISMATCH, d.reason());
        }
        // A refused call did not use the credential up.
        assertTrue(gate.check(signed, new Call("read", "a/1")).allowed());
    }

    @Test
    void anAgentCardThatWasChangedIsRefused() throws Exception {
        Map<String, Object> good = null;
        for (Map<String, Object> c : list(vectors("agent-card/vector.json").get("cases"))) {
            if (!leftOut(c) && Boolean.TRUE.equals(JsonReader.member(c.get("expect"), "allowed"))) {
                good = c;
                break;
            }
        }
        assertNotNull(good);
        String card = (String) good.get("card");
        Guard gate = new Guard(Policy.fromJson((String) good.get("policy")),
                host(filled(good), new LinkedHashMap<>(), new ArrayList<>()));
        assertTrue(gate.checkAgentCard(card).allowed());
        Map<String, Object> changed = new LinkedHashMap<>(JsonReader.objectStrict(card));
        changed.put("url", "https://evil.example/a2a");
        assertFalse(gate.checkAgentCard(GuardNative.write(changed)).allowed());
        changed = new LinkedHashMap<>(JsonReader.objectStrict(card));
        changed.remove("vouchCredential");
        assertEquals(GuardReason.NO_CREDENTIAL, gate.checkAgentCard(GuardNative.write(changed)).reason());
        assertFalse(gate.checkAgentCard(null).allowed());
        // Used once when asked so.
        boolean first = gate.checkAgentCard(card, true).allowed();
        assertFalse(first && gate.checkAgentCard(card, true).allowed());
    }

    @Test
    void anOpenAiCallThatWasChangedOrShownTwiceIsRefused() {
        AgentIdentity agent = AgentIdentity.create(null);
        AgentIdentity other = AgentIdentity.create(null);
        Guard gate = new Guard(PinnedKeys.pin(new Rules().target("crm"), agent).issuers(agent.did()).allow("read", "**"), quiet());
        String toolCall = "{\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"id\\\":7}\"}}";
        String signed = agent.sign("read", "crm", "a/7");
        Decision changed = gate.checkOpenAIToolCall(toolCall.replace("7", "8"), signed, "a/{id}", null);
        assertFalse(changed.allowed());
        assertNull(changed.arguments());
        assertFalse(gate.checkOpenAIToolCall(toolCall, other.sign("read", "crm", "a/7"), "a/{id}", null).allowed());
        Decision first = gate.checkOpenAIToolCall(toolCall, signed, "a/{id}", null);
        assertTrue(first.allowed(), first.toString());
        assertEquals(Collections.singletonMap("id", 7L), first.arguments());
        assertEquals(GuardReason.ALREADY_USED, gate.checkOpenAIToolCall(toolCall, signed, "a/{id}", null).reason());
        for (String bad : new String[] {null, "", "nope", "[]", "{}"}) {
            assertFalse(gate.checkOpenAIToolCall(bad, agent.sign("read", "crm", "a/7")).allowed(), bad);
        }
    }

    @Test
    void theWebhookTakesOneGoodCredentialOnce() {
        AgentIdentity agent = AgentIdentity.create(null);
        Guard gate = new Guard(PinnedKeys.pin(new Rules().target("hasura"), agent).issuers(agent.did()).allow("hasura.request", "gql"), quiet());
        HasuraWebhook hook = new HasuraWebhook(gate, "gql", null);
        String signed = agent.sign("hasura.request", "hasura", "gql");
        Map<String, List<String>> two = Map.of("Vouch-Credential", List.of(signed, signed));
        assertEquals(401, hook.authenticate(two).status());
        assertEquals(401, hook.authenticate(Map.of()).status());
        assertEquals(401, hook.header("X-Other").authenticate(Map.of("Vouch-Credential", List.of(signed))).status());
        HasuraWebhook.Response ok = hook.authenticate(Map.of("vouch-credential", List.of(signed)));
        assertTrue(ok.allowed(), ok.body());
        assertEquals("agent_minimal", JsonReader.member(JsonReader.parseStrict(ok.body()), "X-Hasura-Role"));
        assertEquals(401, hook.authenticate(Map.of("vouch-credential", List.of(signed))).status());
        assertThrows(IllegalArgumentException.class, () -> new HasuraWebhook(gate, "", null));
        assertThrows(RuntimeException.class, () -> new HasuraWebhook(gate, "gql", "{\"didRoles\":1}"));
        assertThrows(RuntimeException.class, () -> new HasuraWebhook(gate, "gql", "not json"));
    }

    private static Map<String, String> key() {
        Map<String, Object> pair = JsonReader.objectStrict(Vouch.generateEd25519());
        return Map.of("seed", (String) pair.get("seed_b64"), "did", (String) pair.get("did_key"));
    }

    private static String state(Map<String, String> authority, String subject, int epoch) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("issuerDid", authority.get("did"));
        request.put("subjectDid", subject);
        request.put("credentialId", "urn:uuid:00000000-0000-4000-8000-000000000001");
        request.put("authorityEpoch", epoch);
        request.put("status", "active");
        Instant now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        request.put("validFrom", now.minusSeconds(60).toString());
        request.put("validUntil", now.plusSeconds(600).toString());
        request.put("seed", authority.get("seed"));
        request.put("verificationMethod", authority.get("did") + "#" + authority.get("did").substring("did:key:".length()));
        request.put("created", now.toString());
        request.put("postQuantum", false);
        return Vouch.signAuthorityState(GuardNative.write(request));
    }

    @Test
    void anEpochNeedsATrustedAuthorityAndNeverGoesDown() {
        Map<String, String> authority = key(), stranger = key(), second = key();
        assertThrows(IllegalArgumentException.class, () -> new AuthorityEpochs(Collections.<String>emptyList()));
        assertThrows(IllegalArgumentException.class, () -> new AuthorityEpochs(Collections.<String, String>emptyMap()));
        assertThrows(IllegalArgumentException.class, () -> new AuthorityEpochs("did:web:no.key.example"));
        // These states have the Ed25519 signature alone: the test is about epochs.
        Map<String, String> both = new LinkedHashMap<>();
        both.put(authority.get("did"), null);
        both.put(second.get("did"), null);
        AuthorityEpochs epochs = new AuthorityEpochs(both, null, false);
        String subject = "did:web:agent.example";
        assertEquals(OptionalLong.empty(), epochs.epoch(subject));
        String five = state(authority, subject, 5);
        assertThrows(IllegalArgumentException.class, () -> epochs.publish(state(stranger, subject, 9)));
        assertThrows(IllegalArgumentException.class,
                () -> epochs.publish(five.replace("\"authorityEpoch\":5", "\"authorityEpoch\":9")));
        for (String bad : new String[] {null, "", "{}", "not json", "[1]"}) {
            assertThrows(IllegalArgumentException.class, () -> epochs.publish(bad), bad);
        }
        assertEquals(OptionalLong.empty(), epochs.epoch(subject));
        assertEquals(5, epochs.publish(five));
        assertEquals(5, epochs.publish(state(authority, subject, 2)));
        assertEquals(5, epochs.publish(state(second, subject, 3)));
        assertEquals(OptionalLong.of(5), epochs.epoch(subject));
        assertEquals(Map.of(authority.get("did"), 5L, second.get("did"), 3L), epochs.said(subject));
    }

    @Test
    void aWorkloadIsRefusedWithoutItsBinding(@TempDir Path dir) throws Exception {
        AgentIdentity agent = AgentIdentity.create(null);
        Call named = new Call("read", "a/1").peerSpiffeId("spiffe://example.org/agent");
        Guard none = new Guard(rules(agent), quiet());
        assertEquals(GuardReason.UNTRUSTED_ISSUER, none.check(agent.sign("read", "crm", "a/1"), named).reason());
        Path file = dir.resolve("bindings.json");
        Guard gate = new Guard(rules(agent), quiet().spiffe(SpiffeBindings.fromFile(file)));
        for (String content : new String[] {null, "not json", "[1]", "{\"a\":1,\"a\":2}", "[{}]"}) {
            if (content != null) Files.writeString(file, content);
            assertFalse(gate.check(agent.sign("read", "crm", "a/1"), named).allowed(), content);
        }

        // The file of a good case counts as soon as it is written, and no longer once it is broken.
        for (Map<String, Object> c : list(vectors("guard-late/vector.json").get("cases"))) {
            Object w = c.get("workspace");
            if (w == null || leftOut(c) || !Boolean.TRUE.equals(JsonReader.member(c.get("expect"), "allowed"))
                    || ((List<?>) JsonReader.member(w, "bindings")).isEmpty()) {
                continue;
            }
            Map<String, Object> call = GuardNative.object(c.get("call"));
            Guard.Options options = host(filled(c), new LinkedHashMap<>(), new ArrayList<>())
                    .spiffe(SpiffeBindings.fromFile(file));
            Files.writeString(file, "\ufeff" + GuardNative.write(JsonReader.member(w, "bindings")));
            Guard fromFile = new Guard(Policy.fromJson((String) c.get("policy")), options);
            assertTrue(fromFile.checkJson((String) c.get("credential"), call).allowed(), (String) c.get("name"));
            Files.writeString(file, "[");
            assertFalse(fromFile.checkJson((String) c.get("credential"), call).allowed(), (String) c.get("name"));
            return;
        }
        throw new AssertionError("the vectors have no allowed case with a binding");
    }

    @Test
    void aBindingThatEndedWhileTheStoreWasAskedGivesNoYes() {
        String ended = FakeCore.no("untrusted issuer", "the SPIFFE binding did not verify");
        String mark = FakeCore.mark("k", GuardTest.LATER);
        String body = mark.substring(0, mark.length() - 1);
        long now = GuardTest.NOW.getEpochSecond();
        Guard late = GuardTest.guard(body + ",\"bindingUntil\":" + (now - 1) + ",\"ifBindingEnded\":" + ended + "}");
        assertEquals(GuardReason.UNTRUSTED_ISSUER, late.check("{}", GuardTest.READ).reason());
        Guard inTime = GuardTest.guard(body + ",\"bindingUntil\":" + (now + 1) + ",\"ifBindingEnded\":" + ended + "}");
        assertTrue(inTime.check("{}", GuardTest.READ).allowed());
        Guard lost = GuardTest.guard(body + ",\"bindingUntil\":" + (now - 1) + "}");
        assertFalse(lost.check("{}", GuardTest.READ).allowed());
    }

    @Test
    void aSpanSaysTheDecisionAndNeverChangesIt() {
        AgentIdentity agent = AgentIdentity.create(null);
        List<Map<String, Object>> spans = new ArrayList<>();
        Guard gate = new Guard(rules(agent), quiet().onSpan(spans::add));
        assertFalse(gate.check(null, new Call("read", "a/secret-name")).allowed());
        assertTrue(gate.check(agent.sign("read", "crm", "a/1"), new Call("read", "a/1")).allowed());
        assertEquals(2, spans.size());
        assertEquals("vouch.guard", spans.get(0).get("name"));
        assertFalse(spans.toString().contains("secret-name"));
        Guard failing = new Guard(rules(agent), quiet().onSpan(span -> {
            throw new AssertionError("tracer down");
        }));
        assertTrue(failing.check(agent.sign("read", "crm", "a/1"), new Call("read", "a/1")).allowed());
        Guard badPartner = new Guard(rules(agent), quiet().onSpan(spans::add, "not a did"));
        assertTrue(badPartner.check(agent.sign("read", "crm", "a/1"), new Call("read", "a/1")).allowed());
    }
}
