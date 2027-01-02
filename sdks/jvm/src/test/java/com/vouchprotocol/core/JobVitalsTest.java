package com.vouchprotocol.core;

import static com.vouchprotocol.core.JobVectorsTest.json;
import static com.vouchprotocol.core.JobVectorsTest.list;
import static com.vouchprotocol.core.JobVectorsTest.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Java guards on two servers count one job card at one vitals service (a
 * Python {@code vouch vitals --counter}), the way Python, TypeScript and Go
 * guards do: one limit across guards, one use of each signed call, one stop,
 * every call refused while the counter is down, and only the vitals service's
 * own signed answer believed. A Python guard shares the card. It runs
 * packages/sdk-ts/tests/helpers/vitals_counter.py with VOUCH_PYTHON (default
 * python3); without the Python package it skips, and on CI it fails.
 */
class JobVitalsTest {

    private static final String BODY = "{\"title\":\"Look up 2 customers\",\"endsIn\":3600,\"lines\":["
            + "{\"action\":\"crm_lookup\",\"different\":\"customer_id\",\"max\":2},"
            + "{\"action\":\"run_tests\"},"
            + "{\"action\":\"deploy\",\"ask\":true},"
            + "{\"action\":\"send_email\",\"max\":1,\"where\":{\"to\":{\"value\":\"asha@acme.com\"}}}]}";

    private static final Path REPO = Paths.get("..", "..").toAbsolutePath().normalize();

    private PythonVitals vitals;

    @AfterEach
    void stopTheService() throws Exception {
        if (vitals != null) vitals.close();
    }

    private static String python() {
        String p = System.getenv("VOUCH_PYTHON");
        return p != null && !p.isEmpty() ? p : "python3";
    }

    /** Whether the Python vitals service can run here. On CI it must. */
    private static void needPython() {
        boolean ok;
        try {
            ProcessBuilder probe = new ProcessBuilder(python(), "-c",
                    "import uvicorn, vouch.servers.vitals.count, vouch.job.vitals").redirectErrorStream(true);
            probe.environment().put("PYTHONPATH", REPO.toString());
            Process p = probe.start();
            p.getInputStream().readAllBytes();
            ok = p.waitFor() == 0;
        } catch (IOException e) {
            ok = false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            ok = false;
        }
        if (!ok && "true".equals(System.getenv("CI"))) {
            fail(python() + " cannot run a vitals counter: install the Python package with pip install -e \".[vitals]\"");
        }
        assumeTrue(ok, "no Python vitals counter here");
    }

    /** The Python vitals service: one JSON command per line in, one answer out. */
    private static final class PythonVitals implements AutoCloseable {
        private final Process process;
        private final Writer to;
        private final BufferedReader from;
        private final Path home;
        final String url;
        final String did;
        final String storeId;

        final String mldsa;

        /** {@code owner}: its DID, or its agent line with {@code --both-signatures} in {@code more}. */
        PythonVitals(String owner, String... more) throws IOException {
            home = Files.createTempDirectory("vouch-vitals-jvm-");
            ProcessBuilder start = new ProcessBuilder(python(),
                    REPO.resolve("packages/sdk-ts/tests/helpers/vitals_counter.py").toString(), owner)
                    .redirectError(ProcessBuilder.Redirect.INHERIT);
            start.command().addAll(java.util.List.of(more));
            Map<String, String> env = start.environment();
            env.put("PYTHONPATH", REPO.toString());
            env.put("HOME", home.toString());
            env.put("VOUCH_DIR", home.resolve(".vouch").toString());
            for (String name : new String[] {"VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY"}) env.remove(name);
            process = start.start();
            to = new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8);
            from = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            Map<String, Object> started = line();
            url = (String) started.get("url");
            did = (String) started.get("vitals");
            storeId = (String) started.get("storeId");
            mldsa = (String) started.get("mldsa");
        }

        private Map<String, Object> line() throws IOException {
            String text = from.readLine();
            if (text == null) throw new IOException("the Python vitals service said nothing");
            return JsonReader.objectStrict(text);
        }

        Map<String, Object> send(Map<String, Object> command) throws IOException {
            to.write(json(command) + "\n");
            to.flush();
            return line();
        }

        @Override
        public void close() throws Exception {
            try {
                to.close();
                if (!process.waitFor(15, TimeUnit.SECONDS)) process.destroyForcibly().waitFor();
            } finally {
                try (Stream<Path> all = Files.walk(home)) {
                    all.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                }
            }
        }
    }

    private static Map<String, Object> command(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) out.put((String) pairs[i], pairs[i + 1]);
        return out;
    }

    // The Python vitals service beside these tests runs with the Ed25519
    // opt-out, so the owner and the agent here sign with that key alone.
    private static AgentIdentity ed25519Alone() {
        return AgentIdentity.create(null, 300, null);
    }

    private final class Family {
        final AgentIdentity owner = ed25519Alone();
        final AgentIdentity agent = ed25519Alone();
        final String card;
        final String cardId;

        Family() throws IOException {
            vitals = new PythonVitals(owner.did());
            card = JobGuardTest.issueCard(owner, agent.did(), BODY, vitals.storeId);
            String resource = (String) map(map(JsonReader.objectStrict(card).get("credentialSubject")).get("intent"))
                    .get("resource");
            cardId = resource.substring("job:".length());
        }

        VitalsJobStore store() {
            return store(vitals.did, vitals.storeId);
        }

        VitalsJobStore store(String did, String storeId) {
            // This service signs with the Ed25519 key alone.
            return new VitalsJobStore(vitals.url, did, storeId, new RecordChecking().requirePostQuantum(false));
        }

        Guard server(JobStore store) {
            return server(store, owner.did());
        }

        Guard server(JobStore store, String root) {
            Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                    + root + "\"]},\"credential\":{\"requirePostQuantum\":false},\"checks\":{\"revocation\":false},"
                    + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
            return new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                    .log((line, d) -> { }).jobStore(store));
        }

        String sign(String action, String argumentsJson) {
            return agent.sign(action, "acme-dev", Job.callResource(cardId, argumentsJson),
                    new AgentIdentity.SignOptions().postQuantum(false).parentCredential(card));
        }

        String at(Guard guard, String credential, String action, String argumentsJson) {
            Map<String, Object> arguments = new LinkedHashMap<>(JsonReader.objectStrict(argumentsJson));
            arguments.put("credential", credential);
            Decision d = guard.checkToolCall(json(command("name", action, "arguments", arguments)));
            return d.allowed() ? "allowed" : d.code();
        }

        String run(Guard guard, String action, String argumentsJson) {
            return at(guard, sign(action, argumentsJson), action, argumentsJson);
        }

        String python(String credential, String action, String argumentsJson) throws IOException {
            Map<String, Object> said = vitals.send(command("op", "check", "credential", JsonReader.objectStrict(credential),
                    "action", action, "arguments", JsonReader.objectStrict(argumentsJson)));
            return Boolean.TRUE.equals(said.get("allowed")) ? "allowed" : (String) said.get("code");
        }

        void stop() throws IOException {
            Map<String, Object> said = vitals.send(command("op", "stop", "stop",
                    JsonReader.objectStrict(owner.signJobStop(card)), "card", JsonReader.objectStrict(card)));
            assertTrue(Boolean.TRUE.equals(said.get("ok")), json(said));
        }

        int counted() throws IOException {
            return list(vitals.send(command("op", "counts")).get("lines")).size();
        }

        void op(String what) throws IOException {
            vitals.send(command("op", what));
        }
    }

    @Test
    void keepsOneLimitOneUseAndOneStopAcrossJavaAndPythonGuards() throws Exception {
        needPython();
        Family f = new Family();
        Guard a = f.server(f.store());
        Guard b = f.server(f.store());
        String c1 = "{\"customer_id\":\"C1\"}";
        String c2 = "{\"customer_id\":\"C2\"}";
        assertEquals("allowed", f.run(a, "crm_lookup", c1));
        assertEquals("allowed", f.python(f.sign("crm_lookup", c2), "crm_lookup", c2));
        assertEquals("allowed", f.run(b, "crm_lookup", c1));
        assertEquals("job_full", f.run(b, "crm_lookup", "{\"customer_id\":\"C3\"}"));
        assertEquals("job_full", f.run(a, "crm_lookup", "{\"customer_id\":\"C4\"}"));
        String credential = f.sign("crm_lookup", c1);
        assertEquals("allowed", f.at(a, credential, "crm_lookup", c1));
        assertEquals("job_already_used", f.at(b, credential, "crm_lookup", c1));
        assertEquals("job_already_used", f.python(credential, "crm_lookup", c1));
        assertEquals("job_ask", f.run(a, "deploy", "{\"env\":\"prod\"}"));
        assertEquals("allowed", f.run(b, "run_tests", "{}"));
        f.stop();
        assertEquals("job_stopped", f.run(a, "run_tests", "{}"));
        assertEquals("job_stopped", f.run(b, "crm_lookup", c1));
        assertEquals("job_stopped", f.python(f.sign("run_tests", "{}"), "run_tests", "{}"));
        assertFalse(f.store().stillAllowed(f.sign("run_tests", "{}")));
    }

    /**
     * After the owner's stop, a call with no job pass says the job was
     * stopped, the refusal every guard gives: the guard asks the counter's
     * signed look first. Before the stop it is the missing pass.
     */
    @Test
    void afterAStopACallWithNoJobPassSaysTheJobWasStopped() throws Exception {
        needPython();
        Family f = new Family();
        Map<String, Object> made = vitals.send(command("op", "vitalsCard", "agent", f.agent.did()));
        String card = json(made.get("card"));
        String did = (String) made.get("vitals");
        Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                + made.get("owner") + "\"]},\"credential\":{\"requirePostQuantum\":false},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        Guard guard = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                .log((line, d) -> { }).jobStore(new VitalsJobStore((String) made.get("url"), did, did,
                        new RecordChecking().requirePostQuantum(false))));
        String resource = (String) map(map(map(made.get("card")).get("credentialSubject")).get("intent")).get("resource");
        String cardId = resource.substring("job:".length());
        java.util.function.Supplier<String> runTests = () -> {
            String credential = f.agent.sign("run_tests", "acme-dev", Job.callResource(cardId, "{}"),
                    new AgentIdentity.SignOptions().postQuantum(false).parentCredential(card));
            Map<String, Object> arguments = new LinkedHashMap<>();
            arguments.put("credential", credential);
            Decision d = guard.checkToolCall(json(command("name", "run_tests", "arguments", arguments)));
            return d.allowed() ? "allowed" : d.code();
        };
        assertEquals("job_pass_missing", runTests.get());
        assertTrue(Boolean.TRUE.equals(vitals.send(command("op", "stopVitalsCard")).get("ok")));
        assertEquals("job_stopped", runTests.get());
    }

    /**
     * A call under a card that a vitals service counts carries the job pass and
     * session proof of the agent's heartbeats: an MCP call, and a signed tool
     * with a guard. Without them the guard refuses it.
     */
    @Test
    void aCallUnderAVitalsCardCarriesItsJobPassAndSessionProof() throws Exception {
        needPython();
        Family f = new Family();
        Map<String, Object> made = vitals.send(command("op", "vitalsCard", "agent", f.agent.did()));
        String url = (String) made.get("url");
        String did = (String) made.get("vitals");
        Guard guard = f.server(new VitalsJobStore(url, did, did, new RecordChecking().requirePostQuantum(false)),
                (String) made.get("owner"));
        // The family's agent holds the Ed25519 key alone, so its helper and its calls sign with that key alone.
        AgentIdentity helper = f.agent.helper(java.util.List.of("run_tests"),
                new AgentIdentity.HelperOptions().parentCredential(json(made.get("card"))).postQuantum(false));
        String[] code = new String[1];
        McpSession session = new McpSession(
                cursor -> "{\"tools\":[{\"name\":\"run_tests\",\"inputSchema\":{\"type\":\"object\"},"
                        + "\"_meta\":{\"com.vouch-protocol/intent\":{\"arguments\":\"all\"}}}]}",
                request -> {
                    Decision d = guard.checkToolCall("{\"name\":\"run_tests\",\"arguments\":" + request.arguments
                            + ",\"_meta\":" + request.meta + "}", new Guard.Tool().inputSchema("{\"type\":\"object\"}"));
                    code[0] = d.allowed() ? "allowed" : d.code();
                    return "{}";
                });
        java.util.function.Supplier<String> call = () -> {
            helper.call(session, "run_tests", "{}", null, null, false);
            return code[0];
        };
        assertEquals("job_pass_missing", call.get());
        assertEquals(null, helper.jobPass());
        java.util.List<String> problems = new java.util.ArrayList<>();
        AgentIdentity.HeartbeatsAtOptions at =
                new AgentIdentity.HeartbeatsAtOptions().every(3600).onProblem(problems::add);
        helper.startHeartbeatsAt(url, at);
        try {
            assertEquals("allowed", call.get());
            String pass = helper.jobPass();
            assertTrue(pass != null);
            assertEquals(pass, helper.jobPass());
            assertEquals("done", VouchTools.signTools(helper, Map.of("run_tests", (arguments, credential) -> "done"),
                    new VouchTools.SignToolsOptions().guard(guard).postQuantum(false)).get("run_tests").apply("{}"));
            // The next session goes on at once: it shows it follows the last one.
            helper.stopHeartbeats();
            helper.startHeartbeatsAt(url, at);
            assertEquals("allowed", call.get());
        } finally {
            helper.stopHeartbeats();
        }
        assertEquals(java.util.List.of(), problems);
        assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> f.owner.startHeartbeatsAt(url, new AgentIdentity.HeartbeatsAtOptions().card(f.card)));
    }

    /**
     * A guard the card names in watchedBy reports each try outside the card to
     * the vitals service, in the background: its answer comes at once, and the
     * vitals service, checking each try again itself, pauses the agent after
     * three. A guard with a key but no vitals store does not start.
     */
    @Test
    void aWatchingGuardReportsTriesInTheBackground() throws Exception {
        needPython();
        new Family(); // starts the Python vitals helper
        AgentIdentity watcher = AgentIdentity.create(null);
        Map<String, Object> made = vitals.send(command("op", "watchedTries", "guard", watcher.did(), "n", 3));
        java.util.List<?> tries = list(made.get("tries"));
        assertEquals(3, tries.size());
        String did = (String) made.get("vitals");
        Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                + made.get("owner") + "\"]},\"credential\":{\"requirePostQuantum\":false},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        assertThrows(PolicyException.class, () -> new Guard(policy, new Guard.Options()
                .replayStore(new MemoryReplayStore()).audit(Audit.off()).identity(watcher)));
        // The guard's clock stands still, 2 seconds back: each report it sends carries that time.
        java.time.Instant fixed = java.time.Instant.now().minusSeconds(2).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        Guard guard = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                .log((line, d) -> { }).identity(watcher)
                .clock(java.time.Clock.fixed(fixed, java.time.ZoneOffset.UTC))
                .jobStore(new VitalsJobStore((String) made.get("url"), did, did,
                        new RecordChecking().requirePostQuantum(false))));
        for (Object raw : tries) {
            Map<String, Object> t = map(raw);
            Map<String, Object> credential = map(t.get("credential"));
            String resource = (String) map(map(credential.get("credentialSubject")).get("intent")).get("resource");
            Decision d = guard.check(json(credential), new Call("read_file", resource)
                    .arguments(json(t.get("arguments"))).livePass(json(t.get("livePass")))
                    .sessionProof(json(t.get("sessionProof"))));
            assertEquals("job_outside", d.code());
        }
        String agent = (String) made.get("agent");
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (true) {
            java.util.List<?> paused = list(vitals.send(command("op", "watchedPaused")).get("paused"));
            if (paused.size() == 1 && agent.equals(paused.get(0))) break;
            if (System.nanoTime() > deadline) {
                fail("the agent was not paused after three reported tries: " + paused + " (reports sent: "
                        + guard.reportsSent() + ")");
            }
            Thread.sleep(50);
        }
        assertTrue(guard.reportsSent() >= 1, "the guard says it sent a report the vitals service read");
        java.util.List<?> times = list(vitals.send(command("op", "watchedReportTimes")).get("times"));
        assertFalse(times.isEmpty(), "the vitals service was sent no report");
        for (Object at : times) assertEquals(fixed.toString(), at, "a report carries the guard's own time");
    }

    @Test
    void refusesEveryCallWhileTheCounterIsDownAndCountsNothing() throws Exception {
        needPython();
        Family f = new Family();
        Guard a = f.server(f.store());
        assertEquals("allowed", f.run(a, "run_tests", "{}"));
        f.op("down");
        assertEquals("job_store_unavailable", f.run(a, "run_tests", "{}"));
        assertEquals("job_store_unavailable", f.run(a, "crm_lookup", "{\"customer_id\":\"C1\"}"));
        f.op("up");
        assertEquals(0, f.counted());
        assertEquals("allowed", f.run(a, "crm_lookup", "{\"customer_id\":\"C1\"}"));
    }

    @Test
    void believesOnlyTheVitalsServiceItWasGiven() throws Exception {
        needPython();
        Family f = new Family();
        String other = AgentIdentity.create(null).did();
        assertEquals("job_store_unavailable", f.run(f.server(f.store(other, vitals.storeId)), "run_tests", "{}"));
        assertNotEquals("allowed", f.run(f.server(f.store(vitals.did, "st_other")), "run_tests", "{}"));
        assertEquals(0, f.counted());
    }

    /** A counter elsewhere that counts every call and then says {@code look} at the last look. */
    private static final class TwoAnswers implements JobStore, SignedCallCounter {
        private final String look;
        private final String id = new MemoryJobStore().storeId();
        int counted;
        int looks;

        TwoAnswers(String look) {
            this.look = look;
        }

        @Override
        public String storeId() {
            return id;
        }

        @Override
        public String count(String credentialJson, String argumentsJson, String livePassJson, String sessionProofJson,
                String now) {
            counted++;
            return "{\"answer\":\"allowed\"}";
        }

        @Override
        public String lastLook(String credentialJson, String now) {
            looks++;
            return look;
        }

        @Override
        public String take(String checkJson, String argumentsJson, String now) {
            return "{}";
        }

        @Override
        public String free(String checkJson) {
            return "{}";
        }

        @Override
        public void stop(String stopJson, String cardJson, String now) {
        }

        @Override
        public String read() {
            return "{}";
        }

        @Override
        public void approve(long n, String approvalJson, String cardJson, String now) {
        }
    }

    @Test
    void theLastLookDecides() {
        String[][] cases = {{"allowed", "allowed"}, {"stopped", "job_stopped"}, {"unavailable", "job_store_unavailable"},
            {"something else", "job_store_unavailable"}};
        for (String[] c : cases) {
            TwoAnswers store = new TwoAnswers(c[0]);
            AgentIdentity owner = ed25519Alone();
            AgentIdentity agent = ed25519Alone();
            String card = JobGuardTest.issueCard(owner, agent.did(), BODY, store.storeId());
            String resource = (String) map(map(JsonReader.objectStrict(card).get("credentialSubject")).get("intent"))
                    .get("resource");
            String cardId = resource.substring("job:".length());
            Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                    + owner.did() + "\"]},\"credential\":{\"requirePostQuantum\":false},\"checks\":{\"revocation\":false},"
                    + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
            Guard guard = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                    .log((line, d) -> { }).jobStore(store));
            String args = "{\"customer_id\":\"C1\"}";
            String credential = agent.sign("crm_lookup", "acme-dev", Job.callResource(cardId, args),
                    new AgentIdentity.SignOptions().postQuantum(false).parentCredential(card));
            Map<String, Object> arguments = new LinkedHashMap<>(JsonReader.objectStrict(args));
            arguments.put("credential", credential);
            Decision d = guard.checkToolCall(json(command("name", "crm_lookup", "arguments", arguments)));
            assertEquals(c[1], d.allowed() ? "allowed" : d.code(), c[0]);
            assertEquals(1, store.counted, c[0]);
            assertEquals(1, store.looks, c[0]);
        }
    }

    /**
     * The same counter with both signatures: the call, the count, the answers
     * and the stop. The guard takes the service's ML-DSA key from the policy or
     * from the store, and refuses an answer it has no key or another key for.
     */
    @Test
    void countsWithBothSignatures() throws Exception {
        needPython();
        AgentIdentity owner = AgentIdentity.create(null);
        AgentIdentity agent = AgentIdentity.create(null);
        vitals = new PythonVitals(owner.agentLine(), "--both-signatures");
        String card = JobGuardTest.issueCard(owner, agent.agentLine(), BODY, vitals.storeId);
        String resource = (String) map(map(JsonReader.objectStrict(card).get("credentialSubject")).get("intent"))
                .get("resource");
        String cardId = resource.substring("job:".length());
        java.util.function.BiFunction<Map<String, Object>, RecordChecking, String> run = (pins, checking) -> {
            Map<String, Object> trust = command("roots", java.util.List.of(owner.did()), "keys", pins);
            Policy policy = Policy.fromJson(json(command("version", 1, "target", "acme-dev", "trust", trust,
                    "checks", command("revocation", false), "rules", java.util.List.of(command("did", "*",
                            "allow", java.util.List.of(command("action", "*", "resource", "**")))))));
            Guard guard = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                    .log((line, d) -> { })
                    .jobStore(new VitalsJobStore(vitals.url, vitals.did, vitals.storeId, checking)));
            String credential = agent.sign("run_tests", "acme-dev", Job.callResource(cardId, "{}"),
                    new AgentIdentity.SignOptions().parentCredential(card));
            Map<String, Object> arguments = command("credential", credential);
            Decision d = guard.checkToolCall(json(command("name", "run_tests", "arguments", arguments)));
            return d.allowed() ? "allowed" : d.code();
        };
        Map<String, Object> pins = PinnedKeys.of(owner);
        assertEquals("job_store_unavailable", run.apply(pins, null));
        assertEquals("allowed", run.apply(pins, new RecordChecking().mldsaPublicKey(vitals.mldsa)));
        String other = JsonReader.string(JsonReader.objectStrict(Vouch.generateMldsa()), "multikey");
        assertEquals("job_store_unavailable", run.apply(pins, new RecordChecking().mldsaPublicKey(other)));
        Map<String, Object> pinned = new LinkedHashMap<>(pins);
        pinned.put(vitals.did, command("ed25519", vitals.did.substring("did:key:".length()), "mldsa", vitals.mldsa));
        assertEquals("allowed", run.apply(pinned, null));
    }

    @Test
    void takesOnlyAnAddressACountMayGoTo() {
        String did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        for (String bad : new String[] {"http://vitals.example.com", "ftp://127.0.0.1", "http://user:pw@127.0.0.1:1", "x"}) {
            assertThrows(IllegalArgumentException.class, () -> new VitalsJobStore(bad, did, "st_1"), bad);
        }
        assertThrows(IllegalArgumentException.class,
                () -> new VitalsJobStore("https://vitals.example.com", "did:web:x", "st_1"));
        VitalsJobStore store = new VitalsJobStore("http://127.0.0.1:1", did, "st_1");
        assertEquals("unavailable", JsonReader.objectStrict(store.take("{}", "{}")).get("answer"));
        assertEquals("unavailable", JsonReader.objectStrict(store.count("{}", "{}", null, null, null)).get("answer"));
        assertThrows(Vouch.VouchException.class, store::stop);
    }
}
