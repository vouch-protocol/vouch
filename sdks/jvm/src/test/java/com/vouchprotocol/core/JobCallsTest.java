package com.vouchprotocol.core;

import static com.vouchprotocol.core.JobVectorsTest.json;
import static com.vouchprotocol.core.JobVectorsTest.list;
import static com.vouchprotocol.core.JobVectorsTest.load;
import static com.vouchprotocol.core.JobVectorsTest.map;
import static com.vouchprotocol.core.JobVectorsTest.same;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Job cards in one line each: lead.helper, helper.signCall and
 * guard.checkCall, counted under one card, and what an attacker sends.
 */
class JobCallsTest {

    private static final String BODY = "{\"title\":\"Look up 2 customers\",\"endsIn\":3600,\"lines\":["
            + "{\"action\":\"crm_lookup\",\"different\":\"customer_id\",\"max\":2},"
            + "{\"action\":\"run_tests\"}]}";

    @TempDir
    Path temp;

    private Function<Void, Map<String, String>> before;

    @BeforeEach
    void ownVouchDir() {
        before = AgentIdentity.environmentSource;
        Map<String, String> env = new HashMap<>();
        env.put("VOUCH_DIR", temp.toString());
        AgentIdentity.environmentSource = none -> env;
    }

    @AfterEach
    void backToTheRealOne() {
        AgentIdentity.environmentSource = before;
    }

    // How many proofs a signed grant or credential carries.
    private static int proofs(Object document) {
        Object proof = map(document).get("proof");
        return proof instanceof List ? list(proof).size() : 1;
    }

    @Test
    void helperAndSignCallSignWithEd25519AloneUnlessToldOtherwise() {
        for (boolean postQuantum : new boolean[] {false, true}) {
            Family f = new Family();
            AgentIdentity.HelperOptions under = new AgentIdentity.HelperOptions().parentCredential(f.card);
            AgentIdentity.SignCallOptions call = new AgentIdentity.SignCallOptions();
            if (postQuantum) {
                under.postQuantum(true);
                call.postQuantum(true);
            }
            AgentIdentity helper = f.lead.helper(List.of("crm_lookup"), under);
            String request = helper.signCall("crm_lookup", "{\"customer_id\":\"C1\"}", call);
            Object credential = JsonReader.objectStrict(request).get("credential");
            int want = postQuantum ? 2 : 1;
            assertEquals(want, proofs(credential));
            List<?> links = list(map(map(credential).get("credentialSubject")).get("delegationChain"));
            assertEquals(want, proofs(map(links.get(links.size() - 1)).get("parentCredential")));
        }
    }

    // The default policy, with the owner alone pinned with both keys: a
    // helper's key is made while the job runs, so no policy can pin its ML-DSA
    // key, and its calls are let through with Ed25519 alone under the card of
    // a pinned owner. The lead is not pinned, and signs as a helper does.
    private static String pinned(AgentIdentity owner, String... roots) {
        StringBuilder trusted = new StringBuilder("\"" + owner.did() + "\"");
        for (String root : roots) {
            trusted.append(",\"").append(root).append("\"");
        }
        return "{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[" + trusted + "],\"keys\":";
    }

    private static final class Family {
        final AgentIdentity owner = AgentIdentity.create(null);
        final AgentIdentity lead = AgentIdentity.create(null);
        final MemoryJobStore store = new MemoryJobStore();
        final String card = JobGuardTest.issueCard(owner, lead.did(), BODY, store.storeId());
        final Guard guard;

        Family() {
            this("");
        }

        /** {@code more}: more members of the policy, each with a comma in front. */
        Family(String more) {
            Policy policy = Policy.fromJson(pinned(owner) + PinnedKeys.text(owner) + "},\"checks\":{\"revocation\":false},"
                    + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]" + more
                    + "}");
            guard = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                    .log((line, d) -> { }).jobStore(store));
        }

        AgentIdentity helper(String... actions) {
            return lead.helper(List.of(actions), new AgentIdentity.HelperOptions().parentCredential(card));
        }
    }

    /**
     * Under the default policy, with only the owner pinned with both keys, a
     * helper's call under the owner's card runs. An Ed25519-only call under no
     * card, from a trusted did:key root with no ML-DSA pin, is refused, and so
     * is the helper's call when the guard does not pin the owner.
     */
    @Test
    void helpersWorkUnderTheDefaultPolicyAndNothingElseIsEased() {
        Family f = new Family();
        // A root of its own, with both keys, that signs under no card.
        AgentIdentity root = AgentIdentity.create(null);
        Function<String, Guard> guardWith = keys -> new Guard(Policy.fromJson(pinned(f.owner, root.did()) + keys
                + "},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}"),
                new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                        .log((line, d) -> { }).jobStore(f.store));
        Guard guard = guardWith.apply(PinnedKeys.text(f.owner));
        AgentIdentity helper = f.helper("crm_lookup");
        Decision allowed = guard.checkCall(helper.signCall("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertTrue(allowed.allowed(), allowed.log());
        assertEquals("the call under the job card is signed with Ed25519 alone", allowed.note());
        // An Ed25519-only call under no card, from a trusted did:key root
        // with no ML-DSA pin: refused.
        String plain = root.sign("crm_lookup", "acme-dev", "db:customers",
                new AgentIdentity.SignOptions().postQuantum(false));
        assertFalse(guard.check(plain, new Call("crm_lookup", "db:customers")).allowed());
        // Signed with both keys and the root pinned, the same call runs: the
        // rule above is what refused it.
        Decision both = guardWith.apply(PinnedKeys.text(f.owner, root))
                .check(root.sign("crm_lookup", "acme-dev", "db:customers"), new Call("crm_lookup", "db:customers"));
        assertTrue(both.allowed(), both.log());
        // The same helper's call, when the guard does not pin the owner.
        assertFalse(guardWith.apply("{}").checkCall(helper.signCall("crm_lookup", "{\"customer_id\":\"C2\"}")).allowed());
    }

    @Test
    void aRefusalPrintsInFullAgainInEachNewWindow() {
        List<String> said = new java.util.ArrayList<>();
        long[] at = {1_000_000};
        RepeatedLines lines = new RepeatedLines(said::add, () -> at[0]);
        String a = "DENY   did:key:z6MkA  sha256:a  sha256:r  job limit reached";
        for (int i = 0; i < 5; i++) {
            lines.say(a);
        }
        // Nothing counted, and the window ends: the next five print in full.
        at[0] += RepeatedLines.WINDOW_MS;
        for (int i = 0; i < 6; i++) {
            lines.say(a);
        }
        assertEquals(10, said.size(), said.toString());
        // Another caller, or another resource, is another refusal.
        lines.say("DENY   did:key:z6MkB  sha256:a  sha256:r  job limit reached");
        lines.say("DENY   did:key:z6MkA  sha256:a  sha256:other  job limit reached");
        assertEquals(12, said.size(), said.toString());
        lines.flush();
        assertEquals("DENY x1  did:key:z6MkA  sha256:a  sha256:r  job limit reached"
                + "  (the same refusal again; the audit trail has each call)", said.get(12));
        // The count ended that window: the next prints in full again.
        lines.say(a);
        assertEquals(a, said.get(13));
    }

    @Test
    void oneHelperRepeatingARefusalIsCountedAndEveryOtherHelperStillShows() {
        Family f = new Family();
        Policy policy = Policy.fromJson(pinned(f.owner) + PinnedKeys.text(f.owner) + "},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        java.util.List<String> said = new java.util.ArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                synchronized (said) {
                    said.add(record.getMessage());
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        java.util.logging.Logger vouch = java.util.logging.Logger.getLogger("vouch");
        java.util.logging.Logger guardLog = java.util.logging.Logger.getLogger("vouch.guard");
        vouch.addHandler(handler);
        try {
            // The default log, the vouch.guard logger.
            Guard guard = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore())
                    .audit(Audit.off()).jobStore(f.store));
            List<AgentIdentity> helpers = new java.util.ArrayList<>();
            for (int i = 0; i < 20; i++) {
                helpers.add(f.helper("crm_lookup"));
            }
            // The card allows two customers; one helper then asks for a third
            // eight times: five lines in full, then counted.
            assertTrue(guard.checkCall(helpers.get(0).signCall("crm_lookup", "{\"customer_id\":\"C0\"}")).allowed());
            assertTrue(guard.checkCall(helpers.get(1).signCall("crm_lookup", "{\"customer_id\":\"C1\"}")).allowed());
            for (int i = 0; i < 8; i++) {
                assertFalse(guard.checkCall(helpers.get(2).signCall("crm_lookup", "{\"customer_id\":\"C2\"}")).allowed());
            }
            // Twenty helpers made in memory say nothing each.
            assertFalse(said.stream().anyMatch(line -> line.contains("minted identity")), said.toString());
            assertEquals(5, said.stream().filter(line -> line.startsWith("DENY   ")).count(), said.toString());
            String who = said.stream().filter(line -> line.startsWith("DENY   ")).findFirst().get().split("\\s+")[1];
            // Adversarial: every other helper's refusal is its own, said in full,
            // even after the first used up its five lines.
            said.clear();
            for (int i = 3; i < helpers.size(); i++) {
                String request = helpers.get(i).signCall("crm_lookup", "{\"customer_id\":\"C" + i + "\"}");
                assertFalse(guard.checkCall(request).allowed());
            }
            assertEquals(17, said.stream().filter(line -> line.startsWith("DENY   ")).count(), said.toString());
            // What the guard says on its own 10 seconds later, with who was refused.
            said.clear();
            guard.denyLines.flush();
            assertEquals(1, said.size(), said.toString());
            assertTrue(said.get(0).startsWith("DENY x3  " + who + "  "), said.get(0));
            // With the logger at FINE, every line.
            said.clear();
            java.util.logging.Level level = guardLog.getLevel();
            guardLog.setLevel(java.util.logging.Level.FINE);
            try {
                for (int i = 0; i < 3; i++) {
                    guard.checkCall(helpers.get(i).signCall("crm_lookup", "{\"customer_id\":\"E" + i + "\"}"));
                }
            } finally {
                guardLog.setLevel(level);
            }
            assertEquals(3, said.stream().filter(line -> line.startsWith("DENY   ")).count(), said.toString());
            // A log of your own gets every line.
            List<String> own = new java.util.ArrayList<>();
            Guard mine = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore())
                    .audit(Audit.off()).jobStore(f.store).log((line, d) -> own.add(line)));
            for (int i = 0; i < helpers.size(); i++) {
                mine.checkCall(helpers.get(i).signCall("crm_lookup", "{\"customer_id\":\"D" + i + "\"}"));
            }
            assertEquals(20, own.size());
        } finally {
            vouch.removeHandler(handler);
        }
    }

    @Test
    void aHelperSignsCallsUnderTheCardAndTheFamilyIsCounted() {
        Family f = new Family();
        AgentIdentity helper = f.helper("crm_lookup");
        String request = helper.signCall("crm_lookup", "{\"customer_id\":\"C1\"}");
        Map<String, Object> read = JsonReader.objectStrict(request);
        assertEquals("crm_lookup", read.get("action"));
        assertEquals("C1", map(read.get("arguments")).get("customer_id"));
        Decision first = f.guard.checkCall(request);
        assertTrue(first.allowed(), first.log());
        assertEquals("C1", first.arguments().get("customer_id"));
        // The same request again is a replay.
        assertFalse(f.guard.checkCall(request).allowed());
        // A helper of the helper needs no card: it remembers its chain.
        AgentIdentity grand = helper.helper(List.of("crm_lookup"));
        assertTrue(f.guard.checkCall(grand.signCall("crm_lookup", "{\"customer_id\":\"C2\"}")).allowed());
        // The card allows two different customers, counted for the whole family.
        Decision full = f.guard.checkCall(helper.signCall("crm_lookup", "{\"customer_id\":\"C3\"}"));
        assertFalse(full.allowed());
        assertEquals("job_full", full.code());
    }

    @Test
    void aTamperedArgumentIsRefused() {
        Family f = new Family();
        String request = f.helper("crm_lookup").signCall("crm_lookup", "{\"customer_id\":\"C1\"}");
        Decision d = f.guard.checkCall(request.replace("\"C1\"", "\"C2\""));
        assertFalse(d.allowed());
        assertEquals("intent.resource does not match these arguments", d.detail());
        assertNotNull(d.help());
        // Another action named outside the credential is refused too.
        assertFalse(f.guard.checkCall(request.replace("\"action\":\"crm_lookup\"", "\"action\":\"run_tests\""))
                .allowed());
    }

    @Test
    void garbageIsRefusedAndNothingIsThrown() {
        Family f = new Family();
        for (String sent : new String[] {null, "", "not json", "[]", "7", "{}", "{\"action\":\"crm_lookup\"}",
                "{\"action\":\"crm_lookup\",\"arguments\":{},\"credential\":\"x\"}",
                "{\"action\":\"crm_lookup\",\"arguments\":{},\"credential\":{},\"extra\":1}",
                "{\"a\":" + "[".repeat(600) + "]".repeat(600) + "}"}) {
            Decision d = f.guard.checkCall(sent);
            assertFalse(d.allowed(), String.valueOf(sent));
            assertNotNull(d.reason());
        }
        Decision d = f.guard.checkCall("not json");
        assertEquals("credential does not match request", d.reason());
        assertEquals("a signed call holds a tool name, its arguments and a credential, and nothing else", d.detail());
        assertNotNull(d.help());
    }

    @Test
    void aHelperCannotBeWiderThanItsGrant() {
        Family f = new Family();
        AgentIdentity helper = f.helper("crm_lookup");
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> helper.helper(List.of("run_tests")));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> helper.helper(List.of()));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> helper.helper(List.of("")));
        RuntimeException off = assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> helper.signCall("run_tests", "{}"));
        assertTrue(off.getMessage().startsWith("cannot sign 'run_tests': "), off.getMessage());
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> helper.signCall("send_email", "{}"));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> helper.signCall("crm_lookup",
                "{\"customer_id\":\"C1\"}", new AgentIdentity.SignCallOptions().target("prod")));
        RuntimeException none = assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> f.owner.signCall("crm_lookup", "{}"));
        assertTrue(none.getMessage().contains("holds no job card"), none.getMessage());
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> f.owner.helper(List.of("crm_lookup")));
    }

    @Test
    void aReplicaIsAnIdentityThatRemembersItsGrant() {
        Family f = new Family();
        AgentIdentity helper = f.helper("crm_lookup");
        Map.Entry<AgentIdentity, String> made = helper.issueReplica("crm_lookup", "acme-dev",
                (String) map(map(JsonReader.objectStrict(f.card).get("credentialSubject")).get("intent"))
                        .get("resource"), new ReplicaOptions().postQuantum(false));
        String cardResource = (String) map(map(JsonReader.objectStrict(f.card).get("credentialSubject"))
                .get("intent")).get("resource");
        AgentIdentity copy = made.getKey();
        Map<String, Object> grant = JsonReader.objectStrict(made.getValue());
        assertEquals(helper.did(), map(map(grant.get("credentialSubject")).get("intent")).get("replicaOf"));
        // Under the helper's card: the copy signs a call with nothing given.
        Decision d = f.guard.checkCall(copy.signCall("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertTrue(d.allowed(), d.log());
        // A copy may not make another copy under the card.
        assertThrows(RuntimeException.class, () -> copy.issueReplica("crm_lookup", "acme-dev", cardResource));
        // Without a card a replica still signs with no parent credential.
        AgentIdentity parent = AgentIdentity.create(null);
        AgentIdentity plain = parent.issueReplica("read", "crm", "customers").getKey();
        String signed = plain.sign("read", "crm", "customers/7");
        assertNotNull(map(JsonReader.objectStrict(signed).get("credentialSubject")).get("delegationChain"), signed);
    }

    @Test
    void theLeadKeepsTheCardItWasGivenOnce() {
        Family f = new Family();
        f.helper("crm_lookup");
        // No card given this time: the lead kept it.
        AgentIdentity second = f.lead.helper(List.of("crm_lookup"));
        Decision d = f.guard.checkCall(second.signCall("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertTrue(d.allowed(), d.log());
        assertTrue(f.guard.checkCall(f.lead.signCall("run_tests", "{}")).allowed());
        // signCall with a card given keeps it too.
        Family g = new Family();
        g.lead.signCall("run_tests", "{}", new AgentIdentity.SignCallOptions().parentCredential(g.card));
        assertTrue(g.guard.checkCall(g.lead.signCall("run_tests", "{}")).allowed());
        // A refused call keeps nothing.
        Family h = new Family();
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> h.lead.signCall("send_email", "{}",
                new AgentIdentity.SignCallOptions().parentCredential(h.card)));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> h.lead.signCall("run_tests", "{}"));
    }

    @Test
    void aHelperUnderAPlainGrantIsRefused() {
        AgentIdentity owner = AgentIdentity.create(null);
        AgentIdentity lead = AgentIdentity.create(null);
        String grant = owner.delegate(lead.did(), "crm_lookup", "acme-dev", "crm");
        RuntimeException e = assertThrows(AgentIdentity.AgentIdentityException.class, () -> lead.helper(
                List.of("crm_lookup"), new AgentIdentity.HelperOptions().parentCredential(grant)));
        assertEquals("this agent holds no job card: the first grant of its chain is not one. "
                + "A helper is made under a job card (vouch job, or owner.job_card(...))", e.getMessage());
        // Nothing was kept.
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> lead.signCall("crm_lookup", "{}"));
    }

    @Test
    void theLivePassThatCameWithTheCallIsChecked() {
        String vitals = AgentIdentity.create(null).did();
        Family f = new Family(",\"freshness\":{\"tiers\":{\"routine\":{\"requireSession\":true}}},"
                + "\"heartbeat\":{\"vitals\":[\"" + vitals + "\"]}");
        AgentIdentity helper = f.helper("crm_lookup");
        Decision none = f.guard.checkCall(helper.signCall("crm_lookup", "{\"customer_id\":\"C1\"}"));
        assertFalse(none.allowed());
        assertEquals("no live session", none.reason());
        assertEquals("no live pass came with the call", none.detail());
        // A pass that came reaches the check: this one does not verify.
        Decision bad = f.guard.checkCall(helper.signCall("crm_lookup", "{\"customer_id\":\"C1\"}"),
                new Guard.CheckCallOptions().livePass("{\"type\":\"LivePass\"}"));
        assertFalse(bad.allowed());
        assertEquals("no live session", bad.reason());
        assertEquals("the live pass did not verify", bad.detail());
        // Garbage with options is still a refusal, never a throw.
        assertFalse(f.guard.checkCall("not json", new Guard.CheckCallOptions().livePass("{")).allowed());
    }

    // -- the shared vectors (test-vectors/job/calls.json) ----------------------

    interface ChainLib extends Library {
        Pointer vouch_grant_chain_rules(String request, PointerByReference err);

        void vouch_string_free(Pointer text);
    }

    private static Object chainRule(Map<String, Object> request) {
        ChainLib lib = NativeText.load(ChainLib.class);
        PointerByReference err = new PointerByReference();
        Pointer out = lib.vouch_grant_chain_rules(json(request), err);
        assertNotNull(out, "the grant chain rules refused the request");
        String text = NativeText.read(out);
        lib.vouch_string_free(out);
        return JsonReader.objectStrict(text).get("ok");
    }

    @Test
    void theSharedCallVectorsGiveTheSameAnswers() throws Exception {
        Map<String, Object> vectors = load("calls.json");
        int played = 0;
        for (String part : new String[] {"callIntent", "readCall", "requests", "lookAlike"}) {
            for (Object one : list(vectors.get(part))) {
                Map<String, Object> c = map(one);
                Map<String, Object> request = new LinkedHashMap<>(map(c.get("request")));
                String fn = (String) request.remove("fn");
                if (Boolean.TRUE.equals(c.get("refused"))) {
                    assertThrows(RuntimeException.class, () -> Job.rule(fn, json(request)), part);
                } else {
                    same(c.get("answer"), Job.rule(fn, json(request)), part + " " + json(request).length());
                }
                played++;
            }
        }
        for (Object one : list(vectors.get("replicaRule"))) {
            Map<String, Object> c = map(one);
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "replicaRuleBroken");
            request.put("intents", c.get("intents"));
            Object got = chainRule(request);
            Object want = c.get("answer");
            assertEquals(want == null ? null : ((Number) want).longValue(),
                    got == null ? null : ((Number) got).longValue(), "replicaRule");
            played++;
        }
        assertEquals(26, played);
    }
}
