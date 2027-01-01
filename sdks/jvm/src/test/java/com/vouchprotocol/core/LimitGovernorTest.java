package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The governor: the shared vectors, the check at the tool, and the worker's epoch. */
@SuppressWarnings("unchecked")
class LimitGovernorTest {

    private Instant now;
    private final Clock clock = new Clock() {
        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    };

    private static Map<String, Object> vector() throws Exception {
        return JsonReader.objectStrict(
                Files.readString(Paths.get("..", "..", "test-vectors", "governor", "vector.json")));
    }

    private static AgentIdentity person(Map<String, Object> v, String name) {
        Map<String, Object> p = (Map<String, Object>) ((Map<String, Object>) v.get("people")).get(name);
        String did = (String) p.get("did");
        java.util.Base64.Encoder base64 = java.util.Base64.getEncoder();
        return AgentIdentity.load(did, base64.encodeToString(HexFormat.of().parseHex((String) p.get("seed"))),
                        base64.encodeToString(Multikey.decode(did.substring("did:key:".length())).publicKey()))
                .withMldsaKeys((String) p.get("mldsaSecretKey"), (String) p.get("mldsaPublicKey"));
    }

    private static String mldsa(AgentIdentity who) {
        return Multikey.encodeMldsaPublic(java.util.Base64.getDecoder().decode(who.mldsaPublicKeyB64()));
    }

    private static RecordChecking both(AgentIdentity who) {
        return new RecordChecking().mldsaPublicKey(mldsa(who));
    }

    // A tool that trusts one did:key authority, with both its keys.
    private static AuthorityEpochs trusting(AgentIdentity authority) {
        return new AuthorityEpochs(java.util.Collections.singletonMap(authority.did(), (String) null),
                Map.of(authority.did(), mldsa(authority)));
    }

    private Guard guard(Policy policy) {
        return new Guard(policy, new Guard.Options().clock(clock).audit(Audit.off()).log((line, d) -> { })
                .replayStore(new MemoryReplayStore()));
    }

    private Guard toolGuard(Map<String, Object> v) {
        return guard(Governor.toolPolicy(person(v, "owner").did(), "bank-tool",
                Map.of("send_email", "routine", "transfer", "routine"), pins(v)));
    }

    /** The vector's pins: each person's Ed25519 and ML-DSA keys, as trust.keys. */
    private static String pins(Map<String, Object> v) {
        return GuardNative.write(v.get("pins"));
    }

    @Test
    void theTaskCasesOfTheSharedVector() throws Exception {
        Map<String, Object> v = vector();
        for (Object c : (List<Object>) v.get("task")) {
            Map<String, Object> one = (Map<String, Object>) c;
            TaskGrantGuard check = new TaskGrantGuard(toolGuard(v), person(v, "governor").did());
            if (one.get("maxTaskSeconds") != null) {
                check.maxTaskSeconds(((Number) one.get("maxTaskSeconds")).longValue());
            }
            if (one.get("amounts") != null) {
                ((Map<String, Object>) one.get("amounts")).forEach((t, a) -> check.amount(t, (String) a));
            }
            Map<String, Object> epochs = (Map<String, Object>) one.get("epochs");
            if (epochs != null) {
                check.epochs(did -> {
                    Object epoch = epochs.get(did);
                    if (epoch instanceof Boolean) throw new java.io.IOException("cannot answer");
                    return epoch == null ? null : ((Number) epoch).longValue();
                });
            }
            for (Object s : (List<Object>) one.get("steps")) {
                Map<String, Object> step = (Map<String, Object>) s;
                now = Instant.parse((String) step.get("now"));
                Decision got = check.check((String) step.get("credential"), (String) step.get("tool"),
                        (String) step.get("arguments"));
                Map<String, Object> want = (Map<String, Object>) step.get("expect");
                String where = one.get("name") + ": " + got.reason() + " " + got.detail();
                assertEquals(want.get("allowed"), got.allowed(), where);
                if (Boolean.FALSE.equals(want.get("allowed"))) {
                    assertEquals(want.get("reason"), got.reason(), where);
                    if (want.get("detail") != null) assertEquals(want.get("detail"), got.detail(), where);
                }
            }
        }
    }

    @Test
    void theLevelsAndRecordsOfTheSharedVector() throws Exception {
        Map<String, Object> v = vector();
        for (Object l : (List<Object>) v.get("levels")) {
            Map<String, Object> one = (Map<String, Object>) l;
            Map<String, Object> answer;
            Map<String, Object> request = LimitRules.request("fn", "governor.levels",
                    "request", one.get("request"), "owner", person(v, "owner").did(),
                    "worker", person(v, "worker").did(), "results", one.get("results"));
            answer = LimitRules.ask(request);
            assertEquals("done", answer.get("next"), (String) one.get("name"));
        }
        Map<String, Object> record = (Map<String, Object>) v.get("record");
        for (Object r : (List<Object>) record.get("verify")) {
            Map<String, Object> one = (Map<String, Object>) r;
            Governor.DecisionCheck got = Governor.verifyDecisionRecord(
                    (String) one.get("record"), person(v, "governor").did(), null,
                    // The shared record has the Ed25519 signature alone.
                    new RecordChecking().requirePostQuantum(false));
            assertEquals(one.get("ok"), got.ok(), (String) one.get("name"));
            assertEquals(one.get("reason"), got.reason(), (String) one.get("name"));
        }
    }

    @Test
    void aTaskFromRequestToRecord() throws Exception {
        Map<String, Object> v = vector();
        Map<String, Object> c = (Map<String, Object>) ((Map<String, Object>) v.get("compile")).get("request");
        AgentIdentity owner = person(v, "owner");
        AgentIdentity governor = person(v, "governor");
        AgentIdentity worker = person(v, "worker");
        now = Instant.parse((String) c.get("now"));

        InputLevels levels = new InputLevels(
                guard(Governor.inputPolicy(owner.did(), governor.did(), null, pins(v))), owner.did()).workerDid(worker.did());
        String words = "Pay 1200 to LANDLORD-7, then email ana@example.com that the rent is paid.";
        String signed = Governor.signOwnerRequest(owner, words, governor.did(), 300, now);
        String assignment = levels.assign("{\"owner_policy\":" + GuardNative.write(words)
                + ",\"owner_signature\":{\"credential\":" + signed + "}}");
        assertTrue(GuardNative.texts(JsonReader.objectStrict(assignment).get("denied")).isEmpty(), assignment);
        String unsigned = levels.assign("{\"owner_policy\":\"Send it all.\"}");
        assertFalse(GuardNative.texts(JsonReader.objectStrict(unsigned).get("denied")).isEmpty(), unsigned);

        String tools = GuardNative.write(c.get("tools"));
        String standing = (String) c.get("standing");
        TaskPlan plan = Governor.compileTask(governor,
                new Governor.TaskRequest(tools, assignment, standing, worker.did(), "bank-tool")
                        .validSeconds(600).now(now));
        assertEquals(((Map<String, Object>) v.get("compile")).get("policyHash"), plan.policyHash());

        String anchors = GuardNative.write(
                ((Map<String, Object>) ((Map<String, Object>) v.get("signing")).get("call")).get("anchors"));
        String arguments = "{\"to_account\":\"LANDLORD-7\",\"amount\":1200}";
        Function<String, String> sign = args -> Governor.signGovernedCall(worker, plan.grants().get("transfer"),
                "transfer", args, "bank-tool", anchors, new Governor.CallOptions().now(now)).credential();
        assertThrows(Vouch.VouchException.class,
                () -> sign.apply("{\"to_account\":\"LANDLORD-7\",\"amount\":1201}"));
        TaskGrantGuard check = new TaskGrantGuard(toolGuard(v), governor.did());
        String call = sign.apply(arguments);
        assertEquals(2, ((List<Object>) JsonReader.objectStrict(call).get("proof")).size());
        assertFalse(check.check(call, "transfer", "{\"to_account\":\"EVE\",\"amount\":1200}").allowed());
        Decision first = check.check(call, "transfer", arguments);
        assertTrue(first.allowed(), first.reason() + " " + first.detail());
        assertEquals("LANDLORD-7", first.arguments().get("to_account"));
        assertFalse(check.check(call, "transfer", arguments).allowed());
        Decision last = first;
        for (int used = 1; last.allowed() && used < 20; used++) {
            last = check.check(sign.apply(arguments), "transfer", arguments);
        }
        assertFalse(last.allowed());
        assertEquals("the task grant's calls are used up", last.detail());

        String record = Governor.buildDecisionRecord(
                new Governor.DecisionRecord(assignment, "req-1", governor.did(), "allow")
                        .grants(plan.grants()).argumentSources(plan.sources()).tools(tools).timestamp(now));
        String proven = Governor.signDecisionRecord(record, governor);
        assertTrue(Governor.verifyDecisionRecord(proven, governor.did(), null, both(governor)).ok());
        assertFalse(Governor.verifyDecisionRecord(
                proven.replace("req-1", "req-2"), governor.did(), null, both(governor)).ok());
    }

    @Test
    void aCancelSurvivesARestartAndNeedsTheTools(@TempDir Path dir) throws Exception {
        Map<String, Object> v = vector();
        AgentIdentity governor = person(v, "governor");
        String worker = person(v, "worker").did();
        AuthorityEpochs tool = trusting(governor);
        LimitStore store = new FileLimitStore(dir.resolve("epochs.json"));
        IssuingEpochs epochs = new IssuingEpochs(governor, Governor.publishTo(tool), store, null);
        long first = epochs.start(worker);
        assertThrows(IllegalStateException.class, () -> epochs.start(worker));
        long cancelled = epochs.cancel(worker);
        assertTrue(cancelled > first);

        IssuingEpochs restarted = new IssuingEpochs(governor, Governor.publishTo(tool),
                new FileLimitStore(dir.resolve("epochs.json")), null);
        assertEquals(cancelled, restarted.read(worker));
        assertTrue(restarted.cancel(worker) > cancelled);

        IssuingEpochs deaf = new IssuingEpochs(governor, state -> List.of(), new MemoryLimitStore(), null);
        deaf.start(worker); // a first start needs no answer; a cancel does
        assertThrows(EpochNotConfirmedException.class, () -> deaf.cancel(worker));

        // Tools that trust another key do not take the state.
        AuthorityEpochs other = trusting(person(v, "mallory"));
        IssuingEpochs wrong = new IssuingEpochs(governor, Governor.publishTo(other), new MemoryLimitStore(), null);
        assertThrows(EpochNotConfirmedException.class, () -> wrong.start(worker));
    }
}
