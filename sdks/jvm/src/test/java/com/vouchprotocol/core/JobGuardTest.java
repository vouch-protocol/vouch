package com.vouchprotocol.core;

import static com.vouchprotocol.core.JobVectorsTest.json;
import static com.vouchprotocol.core.JobVectorsTest.list;
import static com.vouchprotocol.core.JobVectorsTest.map;
import static com.vouchprotocol.core.JobVectorsTest.rule;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The guard counts calls under a job card through the core's guard loop: the
 * core says each step (mark, take, done), and a refused call takes no slot.
 */
class JobGuardTest {

    private static final String BODY = "{\"title\":\"Look up 2 customers\",\"endsIn\":3600,\"lines\":["
            + "{\"action\":\"crm_lookup\",\"different\":\"customer_id\",\"max\":2},"
            + "{\"action\":\"run_tests\"},"
            + "{\"action\":\"deploy\",\"ask\":true},"
            + "{\"action\":\"send_email\",\"max\":1,\"where\":{\"to\":{\"value\":\"asha@acme.com\"}}}]}";

    /** Every action BODY has a line for. */
    private static final String EVERY_TOOL = "[{\"name\":\"crm_lookup\",\"arguments\":[\"customer_id\"]},"
            + "{\"name\":\"run_tests\"},{\"name\":\"deploy\"},{\"name\":\"send_email\",\"arguments\":[\"to\"]}]";

    @TempDir
    Path temp;

    private Function<Void, Map<String, String>> before;

    @BeforeEach
    void ownVouchDir() {
        // Every folder store in these tests is under a temp VOUCH_DIR, never ~/.vouch.
        before = AgentIdentity.environmentSource;
        Map<String, String> env = new HashMap<>();
        env.put("VOUCH_DIR", temp.toString());
        AgentIdentity.environmentSource = none -> env;
    }

    @AfterEach
    void backToTheRealOne() {
        AgentIdentity.environmentSource = before;
    }

    /** An owner, an agent, a card counted at {@code storeId}, and a guard with or without a job store. */
    private static final class Family {
        final AgentIdentity owner = AgentIdentity.create(null);
        final AgentIdentity agent = AgentIdentity.create(null);
        final String card;
        final String cardId;
        final Guard guard;

        Family(String storeId, JobStore store) {
            this(storeId, store, Audit.off());
        }

        Family(String storeId, JobStore store, Audit audit) {
            this(storeId, store, audit, (owner, agentDid) -> issueCard(owner, agentDid, BODY, storeId));
        }

        Family(String storeId, JobStore store, Audit audit,
                java.util.function.BiFunction<AgentIdentity, String, String> signCard) {
            card = signCard.apply(owner, agent.did());
            String resource = (String) map(map(JsonReader.objectStrict(card).get("credentialSubject")).get("intent"))
                    .get("resource");
            cardId = resource.substring("job:".length());
            Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                    + owner.did() + "\"],\"keys\":" + PinnedKeys.text(owner, agent) + "},\"checks\":{\"revocation\":false},"
                    + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
            Guard.Options options = new Guard.Options().replayStore(new MemoryReplayStore()).audit(audit)
                    .log((line, d) -> { });
            if (store != null) options.jobStore(store);
            guard = new Guard(policy, options);
        }

        String sign(String action, String argumentsJson) {
            return agent.sign(action, "acme-dev", Job.callResource(cardId, argumentsJson),
                    new AgentIdentity.SignOptions().parentCredential(card));
        }

        /** An MCP tools/call with the credential in its arguments. */
        Decision tool(String action, String argumentsJson, String credential) {
            Map<String, Object> arguments = new LinkedHashMap<>(JsonReader.objectStrict(argumentsJson));
            arguments.put("credential", credential);
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("name", action);
            params.put("arguments", arguments);
            return guard.checkToolCall(json(params));
        }

        String code(String action, String argumentsJson) {
            return code(tool(action, argumentsJson, sign(action, argumentsJson)));
        }

        static String code(Decision d) {
            return d.allowed() ? "allowed" : d.code();
        }
    }

    /** The card for a body, signed by the owner as a root grant, as {@code jobCard} signs it. */
    static String issueCard(AgentIdentity owner, String agentDid, String body, String storeId) {
        String now = Job.time(Instant.now());
        List<Object> asked = new ArrayList<>(Arrays.asList("body", JsonReader.objectStrict(body), "cardId",
                Job.newIds().get("cardId"), "storeId", storeId, "nowIso", now, "ownerDid", owner.did(), "agentDid",
                agentDid, "target", "acme-dev"));
        // An owner with an ML-DSA key names it on the card and signs with both.
        boolean both = owner.mldsaPublicKeyB64() != null;
        if (both) {
            asked.add("mldsaPublicKey");
            asked.add(Multikey.encodeMldsaPublic(Base64.getDecoder().decode(owner.mldsaPublicKeyB64())));
        }
        Map<String, Object> issued = rule("job.issue", asked.toArray());
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("issuer", owner.did());
        request.put("intent", issued.get("intent"));
        request.put("now", now);
        request.put("validFrom", issued.get("validFrom"));
        request.put("validSeconds", issued.get("validSeconds"));
        request.put("ed25519Seed", owner.seedB64());
        request.put("postQuantum", both);
        if (both) {
            request.put("mldsaSecretKey", owner.mldsaSecretKeyB64());
            request.put("mldsaPublicKey", owner.mldsaPublicKeyB64());
        }
        return Vouch.issueCredential(json(request));
    }

    private static Map<String, Object> read(JobStore store) {
        return JsonReader.objectStrict(store.read());
    }

    private static List<Object> column(JobStore store, String part, String name) {
        List<Object> out = new ArrayList<>();
        for (Object one : list(read(store).get(part))) out.add(map(one).get(name));
        return out;
    }

    @Test
    void twoCustomersAndTheSameOneAgainThenTheThirdIsFull() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        for (String id : new String[] {"C1", "C2", "C1"}) {
            assertEquals("allowed", f.code("crm_lookup", "{\"customer_id\":\"" + id + "\"}"), id);
        }
        assertEquals("job_full", f.code("crm_lookup", "{\"customer_id\":\"C3\"}"));
        assertEquals(List.of(2L), column(store, "lines", "values"));
        assertEquals(List.of("full"), column(store, "requests", "kind"));
    }

    @Test
    void anAllowedCallGivesItsArgumentsToTheTool() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String args = "{\"customer_id\":\"C1\"}";
        Decision d = f.tool("crm_lookup", args, f.sign("crm_lookup", args));
        assertTrue(d.allowed(), String.valueOf(d));
        assertEquals("C1", d.arguments().get("customer_id"));
        assertFalse(d.arguments().containsKey("credential"));
    }

    @Test
    void aCallThatIsNotOnTheCardIsOutside() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        assertEquals("job_outside", f.code("send_email", "{\"to\":\"eve@evil.example\"}"));
        // The agent's own signer will not sign an action that is not on the card.
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> f.sign("delete_everything", "{}"));
        assertEquals(List.of(), list(read(store).get("lines")));
    }

    @Test
    void anOverLimitCallIsFullAndTheCountStaysAtTheLimit() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String asha = "{\"to\":\"asha@acme.com\"}";
        assertEquals("allowed", f.code("send_email", asha));
        assertEquals("job_full", f.code("send_email", asha));
        assertEquals("job_full", f.code("send_email", asha));
        assertEquals(List.of(1L), column(store, "lines", "n"));
    }

    @Test
    void aYesLetsOneCallThroughAndCannotBeUsedAgain() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String prod = "{\"env\":\"prod\"}";
        assertEquals("job_ask", f.code("deploy", prod));
        assertEquals(List.of(1L), column(store, "requests", "n"));
        Map<String, Object> request = JobVectorsTest.stripState(list(read(store).get("requests")).get(0));
        Object approval = rule("approval.build", "card", JsonReader.objectStrict(f.card), "request", request, "now",
                Job.time(Instant.now()), "seconds", 300L, "seed", JobVectorsTest.hexSeed(f.owner),
                "mldsaSecretKey", f.owner.mldsaSecretKeyB64()).get("approval");
        store.approve(1, json(approval), f.card, null);
        String once = f.sign("deploy", prod);
        assertEquals("allowed", Family.code(f.tool("deploy", prod, once)));
        assertEquals(List.of(true), column(store, "requests", "used"));
        // A fresh credential for the same call is asked about again.
        assertEquals("job_ask", f.code("deploy", prod));
        // The credential that went through cannot go through again.
        Decision again = f.tool("deploy", prod, once);
        assertFalse(again.allowed());
        assertEquals("credential already used", again.reason());
    }

    @Test
    void aTamperedCardIsRefusedAndNothingIsCounted() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String args = "{\"customer_id\":\"C1\"}";
        Map<String, Object> signed = map(JobVectorsTest.mutable(JsonReader.objectStrict(f.sign("crm_lookup", args))));
        // One number of the card's policy changed after the owner signed it.
        Object chain = map(signed.get("credentialSubject")).get("delegationChain");
        Map<String, Object> card = map(map(list(chain).get(0)).get("parentCredential"));
        Map<String, Object> job = map(map(map(map(card.get("credentialSubject")).get("intent")).get("policy")).get("job"));
        boolean changed = false;
        for (Object line : list(job.get("lines"))) {
            if (Long.valueOf(2L).equals(map(line).get("max"))) {
                map(line).put("max", 20L);
                changed = true;
            }
        }
        assertTrue(changed);
        Map<String, Object> params = new LinkedHashMap<>();
        Map<String, Object> arguments = new LinkedHashMap<>(JsonReader.objectStrict(args));
        arguments.put("credential", json(signed));
        params.put("name", "crm_lookup");
        params.put("arguments", arguments);
        Decision d = f.guard.checkToolCall(json(params));
        assertFalse(d.allowed());
        assertEquals(List.of(), list(read(store).get("lines")));
        assertFalse(f.owner.verify(json(card)));
    }

    @Test
    void aReplayTakesNoSlot() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String args = "{\"customer_id\":\"C1\"}";
        String credential = f.sign("crm_lookup", args);
        assertEquals("allowed", Family.code(f.tool("crm_lookup", args, credential)));
        Decision again = f.tool("crm_lookup", args, credential);
        assertEquals("credential already used", again.reason());
        assertEquals(List.of(1L), column(store, "lines", "n"));
    }

    @Test
    void argumentsTheCredentialDidNotSignAreRefused() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        Decision d = f.tool("crm_lookup", "{\"customer_id\":\"C2\"}", f.sign("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertFalse(d.allowed());
        assertEquals("credential does not match request", d.reason());
        assertEquals(List.of(), list(read(store).get("lines")));
    }

    @Test
    void theCheckApiCountsACallWithItsArguments() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        for (String id : new String[] {"C1", "C2", "C3"}) {
            String args = "{\"customer_id\":\"" + id + "\"}";
            Call call = new Call("crm_lookup", Job.callResource(f.cardId, args)).arguments(args);
            Decision d = f.guard.check(f.sign("crm_lookup", args), call);
            assertEquals(id.equals("C3") ? "job_full" : "allowed", Family.code(d), id);
        }
        assertEquals(List.of(2L), column(store, "lines", "values"));
    }

    @Test
    void withNoStoreAndNoFolderEveryCallIsRefused() {
        Family f = new Family((String) Job.newIds().get("storeId"), null);
        assertEquals("job_store_unavailable", f.code("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertEquals("job_store_unavailable", f.code("run_tests", "{}"));
    }

    @Test
    void aStoppedStoreStopsEveryCall() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        assertEquals("allowed", f.code("run_tests", "{}"));
        store.stop();
        assertEquals("job_stopped", f.code("run_tests", "{}"));
        assertEquals("job_stopped", f.code("crm_lookup", "{\"customer_id\":\"C1\"}"));
    }

    @Test
    void withNoJobStoreTheGuardCountsInTheFolderTheCardNames() {
        String storeId = (String) Job.newIds().get("storeId");
        FileJobStore folder = new FileJobStore(storeId, null, true);
        assertTrue(folder.folder().startsWith(temp.toString()), folder.folder());
        Family f = new Family(storeId, null);
        assertEquals("allowed", f.code("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertEquals("allowed", f.code("crm_lookup", "{\"customer_id\":\"C2\"}"));
        assertEquals("job_full", f.code("crm_lookup", "{\"customer_id\":\"C3\"}"));
        assertEquals(List.of(2L), column(folder, "lines", "values"));
        assertEquals("allowed", f.code("run_tests", "{}"));
    }

    /** A call through the SDK's own last check, the way TaskGrantGuard and InputLevels ask the guard. */
    private static Decision hooked(Family f, String action, String argumentsJson, String credential,
            Guard.LastCheck last) {
        return f.guard.checkHooked(credential, new Call(action, "-"),
                new LinkedHashMap<>(JsonReader.objectStrict(argumentsJson)), last);
    }

    @Test
    void aCallTheLastCheckRefusesUsesNoSlotAndFilesNoRequest() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String args = "{\"customer_id\":\"C1\"}";
        List<Decision> seen = new ArrayList<>();
        Guard.LastCheck no = first -> {
            seen.add(first);
            return Decision.refused("the task does not allow this call", null, null, "crm_lookup", first);
        };
        String credential = f.sign("crm_lookup", args);
        Decision refused = hooked(f, "crm_lookup", args, credential, no);
        assertFalse(refused.allowed());
        assertEquals("the task does not allow this call", refused.reason());
        assertEquals(1, seen.size());
        assertTrue(seen.get(0).allowed());
        assertEquals(f.agent.did(), seen.get(0).issuer());
        assertEquals("C1", seen.get(0).arguments().get("customer_id"));
        assertEquals(List.of(), list(read(store).get("lines")));
        assertEquals(List.of(), list(read(store).get("requests")));
        // The refused call used nothing: the same credential then goes through and gets the slot.
        int[] asked = {0};
        Decision yes = hooked(f, "crm_lookup", args, credential, first -> {
            asked[0]++;
            return null;
        });
        assertTrue(yes.allowed(), String.valueOf(yes));
        assertEquals(1, asked[0]);
        assertEquals(List.of(1L), column(store, "lines", "n"));
        // An ask line the last check refuses files no request.
        String deployed = f.sign("deploy", "{\"env\":\"prod\"}");
        Decision deploy = hooked(f, "deploy", "{\"env\":\"prod\"}", deployed, no);
        assertFalse(deploy.allowed());
        assertEquals(List.of(), list(read(store).get("requests")));
        assertEquals("job_ask", Family.code(hooked(f, "deploy", "{\"env\":\"prod\"}", deployed, first -> null)));
        assertEquals(List.of(1L), column(store, "requests", "n"));
    }

    @Test
    void callsAtTheSameTimeNeverTakeMoreThanTheLimit() throws Exception {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        int calls = 12;
        List<String> args = new ArrayList<>();
        List<String> credentials = new ArrayList<>();
        for (int i = 0; i < calls; i++) {
            args.add("{\"customer_id\":\"C" + i + "\"}");
            credentials.add(f.sign("crm_lookup", args.get(i)));
        }
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(calls);
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        List<java.util.concurrent.Future<Boolean>> done = new ArrayList<>();
        for (int i = 0; i < calls; i++) {
            int one = i;
            done.add(pool.submit(() -> {
                go.await();
                return f.tool("crm_lookup", args.get(one), credentials.get(one)).allowed();
            }));
        }
        go.countDown();
        int allowed = 0;
        for (java.util.concurrent.Future<Boolean> d : done) allowed += d.get() ? 1 : 0;
        pool.shutdown();
        assertEquals(2, allowed);
        assertEquals(List.of(2L), column(store, "lines", "values"));
    }

    @Test
    void aPlainCredentialStillPassesWithAJobStore() {
        AgentIdentity agent = AgentIdentity.create(null);
        Guard guard = new Guard(PinnedKeys.pin(
                new Rules().target("crm").issuers(agent.did()).allow("read", "customers/**"), agent),
                new Guard.Options().jobStore(new MemoryJobStore()).replayStore(new MemoryReplayStore())
                        .audit(Audit.off()).log((line, d) -> { }));
        Decision d = guard.check(agent.sign("read", "crm", "customers/7"), new Call("read", "customers/7"));
        assertTrue(d.allowed(), String.valueOf(d));
    }

    @Test
    void theOwnerSignsAYesAndAStopWithTheirOwnIdentity() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String prod = "{\"env\":\"prod\"}";
        assertEquals("job_ask", f.code("deploy", prod));
        String request = json(list(read(store).get("requests")).get(0));
        // Adversarial: the agent cannot sign the owner's yes or stop.
        assertThrows(RuntimeException.class, () -> store.approve(1, f.agent.signJobApproval(f.card, request), f.card, null));
        store.approve(1, f.owner.signJobApproval(f.card, request), f.card, null);
        assertEquals("allowed", f.code("deploy", prod));
        assertThrows(RuntimeException.class, () -> store.stop(f.agent.signJobStop(f.card), f.card, null));
        store.stop(f.owner.signJobStop(f.card), f.card, null);
        assertEquals("job_stopped", f.code("run_tests", "{}"));
    }

    @Test
    void anOwnerWithAnMldsaKeySignsTheCardTheYesAndTheStopWithTwoProofs() throws Exception {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store, Audit.off(), (owner, agentDid) -> owner.jobCard(
                "Look up 2 customers", new AgentIdentity.JobCardOptions().to(agentDid).tools(EVERY_TOOL)
                        .target("acme-dev").store(store).suggest(asked -> BODY).approve((screen, body) -> true)));
        Map<String, Object> card = JsonReader.objectStrict(f.card);
        List<Object> proofs = list(card.get("proof"));
        assertEquals(List.of("eddsa-jcs-2022", "mldsa44-jcs-2024"),
                proofs.stream().map(p -> (String) map(p).get("cryptosuite")).toList());
        Map<String, Object> intent = map(map(card.get("credentialSubject")).get("intent"));
        String key = (String) map(map(intent.get("policy")).get("job")).get("mldsaPublicKey");
        assertEquals("ML-DSA-44", Multikey.algorithmOf(key));

        assertEquals("allowed", f.code("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertEquals(List.of(1L), column(store, "lines", "n").subList(0, 1));

        String prod = "{\"env\":\"prod\"}";
        assertEquals("job_ask", f.code("deploy", prod));
        String yes = f.owner.signJobApproval(f.card, json(list(read(store).get("requests")).get(0)));
        assertEquals(2, list(JsonReader.objectStrict(yes).get("proof")).size());
        store.approve(1, yes, f.card, null);
        assertEquals("allowed", f.code("deploy", prod));
        assertEquals("job_ask", f.code("deploy", prod));

        // The same card with the Ed25519 proof alone is refused. An honest signer will
        // not sign under it, so the call is put together and signed by hand.
        Map<String, Object> stripped = new LinkedHashMap<>(card);
        stripped.put("proof", proofs.get(0));
        String second = "{\"customer_id\":\"C2\"}";
        assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> f.agent.sign("crm_lookup", "acme-dev", Job.callResource(f.cardId, second),
                        new AgentIdentity.SignOptions().parentCredential(json(stripped))));
        Map<String, Object> forged =
                map(JobVectorsTest.mutable(JsonReader.objectStrict(f.sign("crm_lookup", second))));
        forged.remove("proof");
        map(list(map(forged.get("credentialSubject")).get("delegationChain")).get(0)).put("parentCredential", stripped);
        // Signed again with both of the agent's keys, so only the card is wrong.
        Decision no = f.tool("crm_lookup", second,
                f.agent.signBuilt(forged, Job.time(Instant.now()), true, ""));
        assertFalse(no.allowed());
        assertEquals(1L, column(store, "lines", "n").get(0));

        String stop = f.owner.signJobStop(f.card);
        assertEquals(2, list(JsonReader.objectStrict(stop).get("proof")).size());
        store.stop(stop, f.card, null);
        assertEquals("job_stopped", f.code("run_tests", "{}"));
    }

    @Test
    void aCallWhoseRequiredAuditEntryCannotBeWrittenTakesNoSlot() throws Exception {
        if (System.getProperty("os.name").toLowerCase().contains("win") || "root".equals(System.getProperty("user.name"))) return;
        Path folder = temp.resolve("audit");
        java.nio.file.Files.createDirectories(folder);
        Path trail = folder.resolve("audit.jsonl");
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store, Audit.file(trail.toString()).required());
        String args = "{\"to\":\"asha@acme.com\"}";
        String credential = f.sign("send_email", args);
        java.nio.file.Files.deleteIfExists(trail);
        java.nio.file.Files.setPosixFilePermissions(folder, java.nio.file.attribute.PosixFilePermissions.fromString("r-x------"));
        Decision first;
        try {
            first = f.tool("send_email", args, credential);
        } finally {
            java.nio.file.Files.setPosixFilePermissions(folder, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
        }
        assertEquals(GuardReason.AUDIT_NOT_WRITTEN, first.reason());
        assertTrue(list(read(store).get("lines")).isEmpty());
        // The same credential goes through once the trail can be written.
        assertEquals("allowed", Family.code(f.tool("send_email", args, credential)));
        assertEquals(1, list(read(store).get("lines")).size());
    }

    @Test
    void aToolCallSignedOnTheArgumentsAsSentIsCountedOnThem() {
        MemoryJobStore store = new MemoryJobStore();
        Family f = new Family(store.storeId(), store);
        String sent = "{\"to\":\"asha@acme.com\"}";
        String credential = f.sign("send_email", sent);
        Map<String, Object> arguments = new LinkedHashMap<>(JsonReader.objectStrict(sent));
        arguments.put("credential", credential);
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("name", "send_email");
        params.put("arguments", arguments);
        Guard.Tool tool = new Guard.Tool().inputSchema(
                "{\"type\":\"object\",\"properties\":{\"to\":{\"type\":\"string\"},\"body\":{\"type\":\"string\",\"default\":\"hi\"}}}");
        assertEquals("allowed", Family.code(f.guard.checkToolCall(json(params), tool)));
        assertEquals(1, list(read(store).get("lines")).size());
    }
}
