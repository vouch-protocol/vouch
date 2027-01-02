package com.vouchprotocol.core;

import static com.vouchprotocol.core.JobVectorsTest.list;
import static com.vouchprotocol.core.JobVectorsTest.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Wrapped tools and MCP calls under a job card: VouchTools.signTools,
 * AgentIdentity.call, and what a guard with its default settings says to them.
 * Mirrors tests/test_job_card_wrappers.py.
 */
class JobToolsTest {

    private static final String BODY = "{\"title\":\"Look up 2 customers\",\"endsIn\":3600,\"lines\":["
            + "{\"action\":\"crm_lookup\",\"different\":\"customer_id\",\"max\":2},"
            + "{\"action\":\"send_email\",\"max\":1,\"where\":{\"to\":{\"value\":\"asha@acme.com\"}}}]}";
    private static final String MAIL = "{\"to\":\"asha@acme.com\"}";

    @TempDir
    Path temp;

    private Function<Void, Map<String, String>> before;
    private final Map<String, String> env = new HashMap<>();
    private AgentIdentity owner;
    private AgentIdentity lead;
    private String card;
    private Guard guard;
    private Policy policy;
    private MemoryJobStore store;

    @BeforeEach
    void aJobWhoseGuardHasTheDefaultSettings() {
        before = AgentIdentity.environmentSource;
        env.put("VOUCH_DIR", temp.toString());
        AgentIdentity.environmentSource = none -> env;
        owner = AgentIdentity.create(null);
        lead = AgentIdentity.create(null);
        store = new MemoryJobStore();
        card = JobGuardTest.issueCard(owner, lead.agentLine(), BODY, store.storeId());
        policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + owner.did()
                + "\"],\"keys\":" + PinnedKeys.text(owner) + "},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        guard = defaultGuard(store);
    }

    // One more guard for the same card, counting in a store.
    private Guard defaultGuard(MemoryJobStore counter) {
        return guardWith(counter, new MemoryReplayStore());
    }

    private Guard guardWith(MemoryJobStore counter, MemoryReplayStore used) {
        return new Guard(policy, new Guard.Options().replayStore(used).audit(Audit.off())
                .log((line, d) -> { }).jobStore(counter));
    }

    @AfterEach
    void backToTheRealEnvironment() {
        AgentIdentity.environmentSource = before;
    }

    private AgentIdentity helper(String... actions) {
        return lead.helper(List.of(actions), new AgentIdentity.HelperOptions().parentCredential(card));
    }

    private static VouchTools.SignToolsOptions options() {
        return new VouchTools.SignToolsOptions();
    }

    private static String customer(String id) {
        return "{\"customer_id\":\"" + id + "\"}";
    }

    private static int proofs(String credential) {
        Object proof = JsonReader.objectStrict(credential).get("proof");
        return proof instanceof List ? list(proof).size() : 1;
    }

    private static Map<String, Object> intent(String credential) {
        return map(map(JsonReader.objectStrict(credential).get("credentialSubject")).get("intent"));
    }

    // Run one wrapped tool: the credential it was given.
    private static String run(AgentIdentity agent, String name, String arguments, VouchTools.SignToolsOptions options) {
        return VouchTools.signTools(agent, Map.of(name, (given, credential) -> credential), options).get(name)
                .apply(arguments);
    }

    private static void refused(String why, AgentIdentity agent, String name, String arguments,
            VouchTools.SignToolsOptions options) {
        String said = assertThrows(SigningRefusedException.class, () -> run(agent, name, arguments, options)).getMessage();
        assertTrue(said.contains(why), said);
    }

    private Decision check(String name, String arguments, String credential) {
        return guard.checkCall("{\"action\":\"" + name + "\",\"arguments\":" + arguments + ",\"credential\":" + credential + "}");
    }

    private static String code(Decision decision) {
        if (decision.allowed()) return "allowed";
        return decision.code() != null ? decision.code() : decision.log();
    }

    @Test
    void aLeadAndItsHelpersShareOneLimit() {
        String call = run(lead, "crm_lookup", customer("C1"), options().parentCredential(card));
        String cardId = ((String) intent(card).get("resource")).substring("job:".length());
        assertEquals("acme-dev", intent(call).get("target"));
        assertEquals(Job.callResource(cardId, customer("C1")), intent(call).get("resource"));
        assertEquals(2, proofs(call));
        assertEquals("allowed", code(check("crm_lookup", customer("C1"), call)));
        // A template says nothing under a card: the call signs its own arguments.
        call = run(helper("crm_lookup"), "crm_lookup", customer("C2"), options().resource("customers/{customer_id}"));
        assertEquals("allowed", code(check("crm_lookup", customer("C2"), call)));
        call = run(helper("crm_lookup"), "crm_lookup", customer("C3"), options());
        assertEquals("job_full", code(check("crm_lookup", customer("C3"), call)));
    }

    @Test
    void aCallOutsideTheCardOrTheGrantDoesNotRun() {
        AgentIdentity helper = helper("crm_lookup");
        refused("outside the job card", lead, "deploy", "{}", options().parentCredential(card));
        refused("outside the job card", lead, "send_email", "{\"to\":\"eve@evil.com\"}", options().parentCredential(card));
        refused("it cannot be signed under the grant", helper, "send_email", MAIL, options());
        // Adversarial: the lead's own, wider grant is for the lead alone.
        refused("it cannot be signed under the grant", helper, "send_email", MAIL, options().parentCredential(card));
        refused("it cannot be signed under the grant", helper, "crm_lookup", customer("C1"), options().target("prod"));
    }

    @Test
    void aChangedArgumentIsRefused() {
        String call = run(helper("crm_lookup"), "crm_lookup", customer("C1"), options());
        Decision decision = check("crm_lookup", customer("C9"), call);
        assertFalse(decision.allowed());
        assertEquals("intent.resource does not match these arguments", decision.detail());
    }

    @Test
    void bothSignaturesUnlessToldOneAndWithNoCard() {
        assertEquals(2, proofs(run(helper("crm_lookup"), "crm_lookup", customer("C1"), options())));
        assertEquals(1, proofs(run(helper("crm_lookup"), "crm_lookup", customer("C1"), options().postQuantum(false))));
        String ordinary = run(owner, "crm_lookup", "{\"id\":\"r/1\"}", options());
        assertEquals(2, proofs(ordinary));
        assertEquals("agent:tool-call", intent(ordinary).get("target"));
        assertEquals("r/1", intent(ordinary).get("resource"));
    }

    @Test
    void theGrantHeldComesBeforeTheOneVouchGrantNames() throws Exception {
        AgentIdentity helper = helper("crm_lookup");
        String other = owner.delegate(helper.did(), "crm_lookup", "elsewhere", "db");
        File file = temp.resolve("grant.json").toFile();
        Files.writeString(file.toPath(), other);
        assertTrue(file.setReadable(false, false) && file.setReadable(true, true));
        env.put("VOUCH_GRANT", file.getPath());
        String held = run(helper, "crm_lookup", customer("C1"), options());
        assertEquals("allowed", code(check("crm_lookup", customer("C1"), held)));
        String given = run(helper, "crm_lookup", customer("C1"),
                options().parentCredential(other).resource("db/{customer_id}"));
        assertEquals("db/C1", intent(given).get("resource"));
        assertEquals(2, proofs(given));
    }

    // A card is signed under the grant given or none: never under the chain an
    // identity holds, nor the one VOUCH_GRANT names, which are for calls.
    @Test
    void anAgentCardIsSignedUnderNoGrantItHolds() throws Exception {
        AgentIdentity helper = helper("crm_lookup");
        File file = temp.resolve("card-grant.json").toFile();
        Files.writeString(file.toPath(), owner.delegate(helper.did(), "operate", "elsewhere", "a2a:agent-card"));
        assertTrue(file.setReadable(false, false) && file.setReadable(true, true));
        env.put("VOUCH_GRANT", file.getPath());
        String signed = helper.signAgentCard("{\"name\":\"Billing\",\"url\":\"https://agents.acme.example/a2a\"}");
        String credential = GuardNative.write(map(JsonReader.parseStrict(signed)).get("vouchCredential"));
        assertFalse(credential.contains("parentGrantDigest"), credential);
        assertFalse(credential.contains("delegationChain"), credential);
    }

    @Test
    void theGuardGivenCountsEachCallHere() {
        AgentIdentity first = helper("crm_lookup");
        run(first, "crm_lookup", customer("C1"), options().guard(guard));
        run(helper("crm_lookup"), "crm_lookup", customer("C2"), options().guard(guard));
        refused("the guard refused it: job limit reached", first, "crm_lookup", customer("C3"), options().guard(guard));
        refused("this call is under none", owner, "crm_lookup", customer("C4"), options().guard(guard));
    }

    @Test
    void aHelpersMcpCallIsSignedUnderItsCard() {
        String schema = "{\"type\":\"object\",\"properties\":{\"customer_id\":{\"type\":\"string\"},"
                + "\"fields\":{\"type\":\"string\",\"default\":\"all\"}}}";
        List<String> codes = new ArrayList<>();
        List<Integer> signatures = new ArrayList<>();
        Function<String, McpSession> session = name -> new McpSession(
                cursor -> "{\"tools\":[{\"name\":\"" + name + "\",\"inputSchema\":" + schema
                        + ",\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers/{customer_id}\"}}}]}",
                request -> {
                    Object credential = JsonReader.objectStrict(request.meta).get("com.vouch-protocol/credential");
                    signatures.add(proofs(GuardNative.write(credential)));
                    codes.add(code(guard.checkToolCall("{\"name\":\"" + request.name + "\",\"arguments\":"
                            + request.arguments + ",\"_meta\":" + request.meta + "}",
                            new Guard.Tool().resource("customers/{customer_id}").inputSchema(schema))));
                    return "{}";
                });
        AgentIdentity helper = helper("crm_lookup");
        // The target comes from the card, so nobody has to say it.
        for (String id : List.of("C1", "C2", "C3")) helper.call(session.apply("crm_lookup"), "crm_lookup", customer(id));
        assertEquals(List.of("allowed", "allowed", "job_full"), codes);
        helper.call(session.apply("crm_lookup"), "crm_lookup", customer("C1"), null, null, false);
        assertEquals(List.of(2, 2, 2, 1), signatures);
        assertThrows(CallNotSentException.class,
                () -> helper.call(session.apply("send_email"), "send_email", customer("C1")));
        assertEquals(4, codes.size());
    }

    @Test
    void anOpenAICallUnderACardIsCounted() {
        AgentIdentity helper = helper("crm_lookup");
        List<String> codes = new ArrayList<>();
        for (String id : List.of("C1", "C2", "C3")) {
            String asked = GuardNative.write(Map.of("function", Map.of("name", "crm_lookup", "arguments", customer(id))));
            codes.add(code(guard.checkOpenAIToolCall(asked, run(helper, "crm_lookup", customer(id), options()))));
        }
        assertEquals(List.of("allowed", "allowed", "job_full"), codes);
    }

    @Test
    void aToolWrappedTwiceKeepsEachSignerAndGrant() {
        Map<String, java.util.function.BiFunction<String, String, String>> tools =
                Map.of("crm_lookup", (given, credential) -> credential);
        VouchTools.SignToolsOptions options = options().parentCredential(card);
        Map<String, Function<String, String>> first = VouchTools.signTools(lead, tools, options);
        // The same options, set again for another agent.
        Map<String, Function<String, String>> second = VouchTools.signTools(owner, tools, options.parentCredential(null));
        String other = second.get("crm_lookup").apply(customer("C1"));
        String call = first.get("crm_lookup").apply(customer("C1"));
        assertEquals(owner.did(), JsonReader.objectStrict(other).get("issuer"));
        assertEquals(lead.did(), JsonReader.objectStrict(call).get("issuer"));
        assertEquals("allowed", code(check("crm_lookup", customer("C1"), call)));
    }

    @Test
    void theToolRunsWithEveryArgumentThatWasSigned() {
        String given = "{\"_private\":\"p\",\"customer_id\":\"C1\",\"self\":\"s\",\"target\":\"t\"}";
        AgentIdentity helper = helper("crm_lookup");
        String[] got = new String[2];
        VouchTools.signTools(helper, Map.of("crm_lookup", (arguments, credential) -> {
            got[0] = arguments;
            got[1] = credential;
            return "";
        }), options()).get("crm_lookup").apply(given);
        assertEquals(JsonReader.objectStrict(given), JsonReader.objectStrict(got[0]));
        String cardId = ((String) intent(card).get("resource")).substring("job:".length());
        assertEquals(Job.callResource(cardId, got[0]), intent(got[1]).get("resource"));
        // An argument that cannot be signed: the call does not run.
        for (String bad : List.of("\"credential\":\"x\"", "\"n\":1e300", "\"Customer_ID\":\"C2\"")) {
            refused("was not run", helper, "crm_lookup", "{\"customer_id\":\"C1\"," + bad + "}", options());
        }
    }

    @Test
    void aLeadSignsUnderTheCardItKeeps() {
        helper("crm_lookup");
        // What is not on the card does not run, and is not signed.
        refused("outside the job card", lead, "deploy", "{\"id\":\"r/1\"}", options());
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> lead.sign("read", "db", "r/1"));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> lead.delegate(owner.did(), "read", "db", "r"));
        String call = run(lead, "crm_lookup", customer("C1"), options());
        assertEquals(2, proofs(call));
        assertEquals("allowed", code(check("crm_lookup", customer("C1"), call)));
        // Its next helper and signed call need no card.
        lead.helper(List.of("crm_lookup"));
        assertEquals("allowed", code(guard.checkCall(lead.signCall("crm_lookup", customer("C1")))));
        // The same agent, loaded again, holds no card: it signs an ordinary call.
        env.put("VOUCH_KEY_PASSPHRASE", "pass");
        lead.save("pass");
        String own = run(AgentIdentity.load(lead.did()), "deploy", "{\"id\":\"r/1\"}", options());
        assertEquals(lead.did(), JsonReader.objectStrict(own).get("issuer"));
        assertEquals("r/1", intent(own).get("resource"));
        assertEquals(2, proofs(own));
    }

    @Test
    void aReplicasToolsSignUnderItsGrant() {
        AgentIdentity replica = owner.issueReplica("read", "crm", "customers").getKey();
        String call = run(replica, "read", "{\"id\":\"customers/7\"}", options());
        assertEquals("crm", intent(call).get("target"));
        assertEquals("customers/7", intent(call).get("resource"));
        assertTrue(map(JsonReader.objectStrict(call).get("credentialSubject")).containsKey("delegationChain"));
        assertEquals(2, proofs(call));
        refused("was not run", replica, "read", "{\"id\":\"orders/1\"}", options());
        refused("was not run", replica, "delete", "{\"id\":\"customers/7\"}", options());
    }

    private static String schema(String... names) {
        Map<String, Object> properties = new HashMap<>();
        for (String name : names) properties.put(name, Map.of("type", "string"));
        return GuardNative.write(Map.of("type", "object", "properties", properties));
    }

    @Test
    void aCallUnderACardFitsTheToolTheServerLists() {
        String extra = "{\"customer_id\":\"C1\",\"note\":\"n\"}";
        String notTaken = "the call has an argument this tool does not take";
        String notListed = "this tool takes any argument, and the call has one that the tool does not list";
        AgentIdentity helper = helper("crm_lookup");
        Function<String, McpSession> server = schema -> new McpSession(
                cursor -> "{\"tools\":[{\"name\":\"crm_lookup\",\"inputSchema\":" + schema
                        + ",\"_meta\":{\"com.vouch-protocol/intent\":{\"arguments\":\"all\"}}}]}",
                request -> "{}");
        String said = assertThrows(CallNotSentException.class,
                () -> helper.call(server.apply(schema("customer_id")), "crm_lookup", extra)).getMessage();
        assertTrue(said.contains(notTaken), said);
        said = assertThrows(CallNotSentException.class,
                () -> helper.call(server.apply(schema("client", "note")), "crm_lookup", "{\"client\":\"C1\"}")).getMessage();
        assertTrue(said.contains("the call has no 'customer_id', which the job card rules on"), said);
        helper.call(server.apply(schema("customer_id", "note")), "crm_lookup", extra);

        // The guard holds a call signed elsewhere to the same.
        Function<String, Decision> checked = schema -> {
            Object credential = JsonReader.objectStrict(helper.signCall("crm_lookup", extra)).get("credential");
            Guard.Tool tool = new Guard.Tool();
            return guard.checkToolCall("{\"name\":\"crm_lookup\",\"arguments\":" + extra
                    + ",\"_meta\":{\"com.vouch-protocol/credential\":" + GuardNative.write(credential) + "}}",
                    schema == null ? tool : tool.inputSchema(schema));
        };
        for (String closed : List.of(schema("customer_id"), schema("client", "note"), schema(), "{\"type\":\"object\"}")) {
            Decision decision = checked.apply(closed);
            assertEquals("job_outside", code(decision));
            assertEquals(notTaken, decision.detail(), closed);
        }
        // A tool that takes any argument gets only what it lists.
        String rest = "," + schema("customer_id").substring(1);
        for (String open : Arrays.asList("{\"additionalProperties\":true" + rest, "{\"additionalProperties\":{}" + rest, null)) {
            Decision decision = checked.apply(open);
            assertEquals("job_outside", code(decision));
            assertEquals(notListed, decision.detail(), open);
        }
        // A function given a guard here does not say what it takes either.
        refused(notListed, helper, "crm_lookup", extra, options().guard(guard));
        assertEquals("allowed", code(checked.apply(schema("customer_id", "note"))));
    }

    // A helper, and the lead that keeps its card, hand on a part of it: the whole
    // chain comes back, and the worker signs with it.
    @Test
    void aPartOfACardIsHandedOnAsAChain() {
        AgentIdentity helper = helper("crm_lookup");
        String onCard = (String) intent(card).get("resource");
        for (AgentIdentity who : List.of(helper, lead)) {
            AgentIdentity worker = AgentIdentity.create(null);
            String chain = who.delegate(worker.agentLine(), "crm_lookup", "acme-dev", onCard);
            assertEquals(2, lastProofs(chain));
            String call = worker.signCall("crm_lookup", customer("C1"),
                    new AgentIdentity.SignCallOptions().parentCredential(chain));
            assertEquals("allowed", code(guard.checkCall(call)));
        }
        assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> helper.delegate(owner.did(), "send_email", "acme-dev", onCard));
    }

    private static int lastProofs(String chain) {
        List<?> grants = (List<?>) JsonReader.parseStrict(chain);
        return proofs(GuardNative.write(grants.get(grants.size() - 1)));
    }

    @Test
    void aCountedCallThatFailsSaysThatItStillCounts() {
        AgentIdentity helper = helper("crm_lookup");
        Function<VouchTools.SignToolsOptions, Throwable[]> fails = options -> {
            Function<String, String> tool = VouchTools.signTools(helper, Map.of("crm_lookup", (given, credential) -> {
                throw new UnsupportedOperationException("the tool broke");
            }), options).get("crm_lookup");
            return assertThrows(UnsupportedOperationException.class, () -> tool.apply(customer("C1"))).getSuppressed();
        };
        assertEquals("crm_lookup was let through under its job card before it failed, so the call still counts.", fails.apply(options().guard(guard))[0].getMessage());
        assertEquals(0, fails.apply(options()).length);
    }

    // A wrapper with no guard around a tool that has one: the tool's guard still
    // checks and counts each call.
    @Test
    void aWrapperAroundAGuardedToolLeavesItsGuardInPlace() {
        AgentIdentity helper = helper("crm_lookup");
        int[] runs = {0};
        Function<String, String> inner = VouchTools.signTools(helper, Map.of("crm_lookup", (given, credential) -> {
            runs[0]++;
            return "";
        }), options().guard(guard)).get("crm_lookup");
        Function<String, String> outer = VouchTools.signTools(helper,
                Map.of("crm_lookup", (given, credential) -> inner.apply(given)), options()).get("crm_lookup");
        outer.apply(customer("C1"));
        outer.apply(customer("C2"));
        String said = assertThrows(SigningRefusedException.class, () -> outer.apply(customer("C3"))).getMessage();
        assertTrue(said.contains("job limit reached"), said);
        assertEquals(2, runs[0]);
    }

    // A tool signed with one guard, inside one signed with another. It calls the
    // inner one a number of times, and runs[0] says how often the tool ran.
    private static Function<String, String> nested(AgentIdentity agent, String name, Guard outer, Guard inner,
            int times, int[] runs) {
        Function<String, String> tool = VouchTools.signTools(agent, Map.of(name, (given, credential) -> {
            runs[0]++;
            return "";
        }), options().guard(inner)).get(name);
        return VouchTools.signTools(agent, Map.of(name, (given, credential) -> {
            for (int i = 0; i < times; i++) tool.apply(given);
            return "";
        }), options().guard(outer)).get(name);
    }

    @Test
    void theSameGuardTwiceChecksAndCountsOnce() {
        int[] runs = {0};
        Function<String, String> send = nested(helper("send_email"), "send_email", guard, guard, 1, runs);
        send.apply(MAIL);
        assertEquals(1, runs[0]);
        assertThrows(SigningRefusedException.class, () -> send.apply(MAIL));
        assertEquals(1, runs[0]);
    }

    // Adversarial: a second call inside the first one counts.
    @Test
    void theSameGuardCountsASecondCallInsideTheFirst() {
        int[] runs = {0};
        Function<String, String> send = nested(helper("send_email"), "send_email", guard, guard, 2, runs);
        String said = assertThrows(SigningRefusedException.class, () -> send.apply(MAIL)).getMessage();
        assertTrue(said.contains("job limit reached"), said);
        assertEquals(1, runs[0]);
    }

    private static final String STILL_COUNTS = ". Another guard let it through first, so the call still counts";

    @Test
    void twoGuardsBothCheck() {
        AgentIdentity helper = helper("crm_lookup");
        Guard refuses = defaultGuard(new MemoryJobStore());
        int[] runs = {0};
        for (Guard[] each : new Guard[][] {{refuses, guard}, {guard, refuses}}) {
            Function<String, String> look = nested(helper, "crm_lookup", each[0], each[1], 1, runs);
            String said = assertThrows(SigningRefusedException.class, () -> look.apply(customer("C1"))).getMessage();
            assertTrue(said.contains("the guard refused it"), said);
            assertEquals(each[1] == refuses, said.contains(STILL_COUNTS), said);
            assertEquals(0, runs[0]);
        }
    }

    private void countsOnce(MemoryReplayStore others, int times) {
        MemoryReplayStore used = new MemoryReplayStore();
        int[] runs = {0};
        Function<String, String> send = nested(helper("send_email"), "send_email", guardWith(store, used),
                guardWith(store, others == null ? used : others), times, runs);
        if (times == 1) send.apply(MAIL);
        String said = assertThrows(SigningRefusedException.class, () -> send.apply(MAIL)).getMessage();
        assertTrue(said.contains("job limit reached"), said);
        assertEquals(1, runs[0]);
    }

    @Test
    void twoGuardsWithOneStoreCountTheCallOnce() {
        countsOnce(null, 1);
    }

    @Test
    void twoGuardsWithOneJobStoreAndTwoReplayStoresCountTheCallOnce() {
        countsOnce(new MemoryReplayStore(), 1);
    }

    // Adversarial: a second call inside the first one counts.
    @Test
    void twoGuardsCountASecondCallInsideTheFirst() {
        countsOnce(null, 2);
    }

    @Test
    void twoGuardsWithAStoreEachCountInEach() {
        AgentIdentity helper = helper("send_email");
        Guard other = defaultGuard(new MemoryJobStore(store.storeId()));
        int[] runs = {0};
        nested(helper, "send_email", guard, other, 1, runs).apply(MAIL);
        assertEquals(1, runs[0]);
        for (Guard each : List.of(guard, other)) {
            assertEquals("job limit reached", each.checkCall(helper.signCall("send_email", MAIL)).reason());
        }
    }

    // One tool, signed with a guard.
    private static Function<String, String> guarded(AgentIdentity agent, String name, Guard guard,
            java.util.function.BiFunction<String, String, String> run) {
        return VouchTools.signTools(agent, Map.of(name, run), options().guard(guard)).get(name);
    }

    // Adversarial: the credential was shown to a guard before the tool's second
    // guard sees it, so a store that only the second one has knows it.
    private void refusesOneSeenElsewhere(boolean sameReplay) {
        AgentIdentity helper = helper("send_email");
        MemoryReplayStore used = new MemoryReplayStore();
        MemoryJobStore alike = new MemoryJobStore(store.storeId());
        Guard shown = defaultGuard(alike);
        int[] runs = {0};
        Function<String, String> inner = guarded(helper, "send_email", sameReplay ? guardWith(alike, used) : shown,
                (given, credential) -> {
                    runs[0]++;
                    return "";
                });
        Function<String, String> outer = guarded(helper, "send_email", guardWith(store, used), (given, credential) -> {
            assertTrue(shown.checkCall("{\"action\":\"send_email\",\"arguments\":" + given + ",\"credential\":"
                    + credential + "}").allowed());
            return inner.apply(given);
        });
        String said = assertThrows(SigningRefusedException.class, () -> outer.apply(MAIL)).getMessage();
        assertTrue(said.contains("the guard refused it"), said);
        assertEquals(0, runs[0]);
    }

    @Test
    void aSecondGuardRefusesACredentialUsedElsewhere() {
        refusesOneSeenElsewhere(false);
    }

    @Test
    void aSecondGuardRefusesACredentialCountedElsewhere() {
        refusesOneSeenElsewhere(true);
    }

    @Test
    void aToolThatHidesARefusalGivesNoAnswer() {
        AgentIdentity helper = helper("crm_lookup");
        Function<String, String> inner = guarded(helper, "crm_lookup", defaultGuard(new MemoryJobStore()),
                (given, credential) -> {
                    throw new IllegalStateException("the tool ran");
                });
        Function<String, String> outer = guarded(helper, "crm_lookup", guard, (given, credential) -> {
            assertThrows(SigningRefusedException.class, () -> inner.apply(given));
            return "an answer";
        });
        String said = assertThrows(SigningRefusedException.class, () -> outer.apply(customer("C1"))).getMessage();
        assertTrue(said.contains(STILL_COUNTS), said);
    }

    @Test
    void aToolThatCallsItselfCountsEachTime() {
        int[] runs = {0};
        List<Function<String, String>> itself = new ArrayList<>();
        itself.add(guarded(helper("send_email"), "send_email", guard, (given, credential) -> {
            assertTrue(++runs[0] < 4);
            return itself.get(0).apply(given);
        }));
        String said = assertThrows(SigningRefusedException.class, () -> itself.get(0).apply(MAIL)).getMessage();
        assertTrue(said.contains("job limit reached"), said);
        assertEquals(1, runs[0]);
    }

    @Test
    void aNewCallMadeInsideAToolIsSignedAndCounted() {
        List<String> signed = new ArrayList<>();
        List<Function<String, String>> itself = new ArrayList<>();
        itself.add(guarded(helper("crm_lookup"), "crm_lookup", guard, (given, credential) -> {
            assertFalse(signed.contains(credential));
            signed.add(credential);
            assertTrue(signed.size() < 4);
            return itself.get(0).apply(customer("C" + (signed.size() + 1)));
        }));
        // Adversarial: the card allows two customers, and the third is refused.
        String said = assertThrows(SigningRefusedException.class, () -> itself.get(0).apply(customer("C1")))
                .getMessage();
        assertTrue(said.contains("job limit reached"), said);
        assertEquals(2, signed.size());
    }

    // At a guard that pins the card's owner and checks the caller's workload,
    // the binding is held to the rule the call was checked under: both proofs,
    // with the lead's ML-DSA key named by the card, pinned, or published in its
    // DID document. A lead whose ML-DSA key nothing names is refused.
    @Test
    void aCallUnderAPinnedCardIsCheckedAgainstItsWorkload() {
        assertEquals("signature, issuer binding, or validity window failed", atWorkload("no", true, true, "lead"));
        assertEquals("the mTLS peer SPIFFE ID does not match the binding", atWorkload("named", true, true, "other"));
        for (String known : List.of("named", "pinned", "published")) {
            assertEquals("allowed", atWorkload(known, true, true, "lead"), known);
            assertEquals("the SPIFFE binding did not verify", atWorkload(known, false, true, "lead"), known);
            assertEquals("signature, issuer binding, or validity window failed",
                    atWorkload(known, true, false, "lead"), known);
        }
    }

    // What the guard says. known is how it knows the lead's ML-DSA key. The
    // binding and the call each carry both proofs, or the Ed25519 one alone.
    private String atWorkload(String known, boolean bothOnBinding, boolean bothOnCall, String workload) {
        AgentIdentity agent = AgentIdentity.create(known.equals("published") ? "lead.example.com" : null);
        String under = JobGuardTest.issueCard(owner, known.equals("named") ? agent.agentLine() : agent.did(), BODY, store.storeId());
        String call = run(agent, "crm_lookup", customer("C1"), options().parentCredential(under));
        assertEquals(2, proofs(call));
        List<String> methods = new ArrayList<>();
        for (Object proof : list(JsonReader.objectStrict(call).get("proof"))) {
            methods.add((String) map(proof).get("verificationMethod"));
        }

        String now = Job.time(Instant.now());
        Map<String, Object> bare = new HashMap<>();
        bare.put("@context", List.of("https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"));
        bare.put("type", List.of("VerifiableCredential", "VouchSpiffeBinding"));
        bare.put("id", "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42");
        bare.put("issuer", agent.did());
        bare.put("validFrom", now);
        bare.put("validUntil", Job.time(Instant.now().plusSeconds(3600)));
        bare.put("credentialSubject", Map.of("id", agent.did(), "spiffeId", "spiffe://example.org/lead",
                "trustDomain", "example.org"));
        String binding = Vouch.signDual(GuardNative.write(bare), agent.seedB64(), agent.mldsaSecretKeyB64(),
                agent.mldsaPublicKeyB64(), methods.get(0), methods.get(1), now);

        String pins = known.equals("pinned") ? PinnedKeys.text(owner, agent) : PinnedKeys.text(owner);
        Policy rules = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + owner.did()
                + "\"],\"keys\":" + pins + "},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        Guard.Options with = new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                .log((line, d) -> { }).jobStore(store)
                .spiffe(SpiffeBindings.of(List.of(bothOnBinding ? binding : firstProofAlone(binding))));
        if (known.equals("published")) {
            Base64.Decoder raw = Base64.getDecoder();
            List<String> keys = List.of(Multikey.encodeEd25519Public(raw.decode(agent.publicKeyB64())),
                    Multikey.encodeMldsaPublic(raw.decode(agent.mldsaPublicKeyB64())));
            List<Object> listed = new ArrayList<>();
            for (int i = 0; i < 2; i++) {
                listed.add(Map.of("id", methods.get(i), "type", "Multikey", "controller", agent.did(),
                        "publicKeyMultibase", keys.get(i)));
            }
            String document = GuardNative.write(Map.of("id", agent.did(), "verificationMethod", listed,
                    "assertionMethod", methods));
            with.fetchDocument(did -> document);
        }
        Decision decision = new Guard(rules, with).checkCall("{\"action\":\"crm_lookup\",\"arguments\":" + customer("C1")
                + ",\"credential\":" + (bothOnCall ? call : firstProofAlone(call)) + "}",
                new Guard.CheckCallOptions().peerSpiffeId("spiffe://example.org/" + workload));
        return decision.allowed() ? "allowed" : decision.detail();
    }

    private static String firstProofAlone(String signed) {
        Map<String, Object> one = new HashMap<>(JsonReader.objectStrict(signed));
        one.put("proof", list(one.get("proof")).get(0));
        return GuardNative.write(one);
    }
}
