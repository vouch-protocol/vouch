package com.vouchprotocol.core;

import static com.vouchprotocol.core.JobVectorsTest.list;
import static com.vouchprotocol.core.JobVectorsTest.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.ZoneOffset;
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
 * Grants that name the post-quantum keys of the agent they are for, through the
 * identity, the guard and a replica. The shared vector is
 * test-vectors/delegatee-keys.
 */
class DelegateeKeysTest {

    private static final Call DOCS = new Call("read", "docs/q3");

    @TempDir
    java.nio.file.Path temp;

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

    // Options that share nothing with the other tests here.
    private static Guard.Options alone() {
        return new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off()).log((line, d) -> { });
    }

    private static String why(Decision d) {
        return d.reason() + " " + d.detail();
    }

    // Most of these are under a job card, where the core answers without the
    // names: a guard that forgets to send them allows a call it must refuse.
    @Test
    void theSharedGuardsGetTheSameAnswers() throws Exception {
        List<Object> guards = list(JsonReader.objectStrict(
                Files.readString(Paths.get("..", "..", "test-vectors", "delegatee-keys", "vector.json"))).get("guards"));
        assertFalse(guards.isEmpty());
        for (Object one : guards) {
            Map<String, Object> given = map(one);
            String name = (String) given.get("name");
            Guard.Options options = alone()
                    .jobStore(new MemoryJobStore((String) given.get("storeId")))
                    .clock(Clock.fixed(ProtocolTime.parseProtocolTime((String) given.get("now")), ZoneOffset.UTC));
            if (given.get("documents") != null) {
                Map<String, Object> documents = map(given.get("documents"));
                options.fetchDocument(did -> GuardNative.write(documents.get(did)));
            }
            if (given.get("bodies") != null) {
                Map<String, Object> bodies = map(given.get("bodies"));
                options.fetchDocument(did -> (String) bodies.get(did));
            }
            if (given.get("logs") != null) {
                Map<String, Object> logs = map(given.get("logs"));
                options.fetchDidLog(did -> (String) logs.get(did));
            }
            Guard guard = new Guard(Policy.fromJson(GuardNative.write(given.get("policy"))), options);
            Map<String, Object> request = new LinkedHashMap<>();
            for (String member : new String[] {"action", "arguments", "credential"}) {
                request.put(member, given.get(member));
            }
            List<String> named = new ArrayList<>();
            for (Object did : list(given.get("callersByName"))) named.add((String) did);
            Decision d = guard.checkCall(GuardNative.write(request), new Guard.CheckCallOptions().callersByName(named));
            Map<String, Object> expect = map(given.get("expect"));
            assertEquals(expect.get("allowed"), d.allowed(), name + ": " + why(d));
            if (d.allowed()) {
                assertEquals(expect.get("keyNamedBy"), d.passport().get("keyNamedBy"), name);
            } else {
                assertEquals(expect.get("reason"), d.reason(), name);
            }
        }
    }

    // The keys of the vitals service a card is counted at.
    @Test
    void theSharedVitalsKeysGetTheSameAnswers() throws Exception {
        List<Object> entries = list(JsonReader.objectStrict(
                Files.readString(Paths.get("..", "..", "test-vectors", "delegatee-keys", "vector.json"))).get("vitalsKeys"));
        assertFalse(entries.isEmpty());
        for (Object one : entries) {
            Map<String, Object> given = map(one);
            Map<String, Object> request = map(given.get("request"));
            Map<String, Object> expect = map(given.get("expect"));
            String card = GuardNative.write(request.get("card"));
            String owner = (String) request.get("ownerMldsaPublicKey");
            String keys = request.get("given") == null ? null : GuardNative.write(request.get("given"));
            if (expect.containsKey("error")) {
                org.junit.jupiter.api.Assertions.assertThrows(
                        RuntimeException.class, () -> Job.vitalsKeys(card, owner, keys), (String) given.get("name"));
            } else {
                assertEquals(expect, JsonReader.objectStrict(Job.vitalsKeys(card, owner, keys)), (String) given.get("name"));
            }
        }
    }

    // A DID with a role is one the server names itself: the webhook tells the core.
    @Test
    void theSharedWebhooksGetTheSameAnswers() throws Exception {
        List<Object> webhooks = list(JsonReader.objectStrict(
                Files.readString(Paths.get("..", "..", "test-vectors", "delegatee-keys", "vector.json"))).get("webhooks"));
        assertFalse(webhooks.isEmpty());
        for (Object one : webhooks) {
            Map<String, Object> given = map(one);
            String name = (String) given.get("name");
            Guard guard = new Guard(Policy.fromJson(GuardNative.write(given.get("policy"))), alone()
                    .clock(Clock.fixed(ProtocolTime.parseProtocolTime((String) given.get("now")), ZoneOffset.UTC)));
            HasuraWebhook hook = new HasuraWebhook(guard, (String) given.get("resource"), GuardNative.write(given.get("roles")));
            List<String[]> lines = new ArrayList<>();
            for (Object line : list(given.get("headers"))) {
                lines.add(new String[] {(String) list(line).get(0), (String) list(line).get(1)});
            }
            HasuraWebhook.Response got = hook.authenticate(lines);
            Map<String, Object> expect = map(given.get("expect"));
            assertEquals(expect.get("allowed"), got.allowed(), name + ": " + got.body());
            assertEquals(expect.get("role"), JsonReader.objectStrict(got.body()).get("X-Hasura-Role"), name);
        }
    }

    // A policy that trusts the owner with both keys; `ruled` has rules of its own.
    private static Guard guardFor(AgentIdentity owner, AgentIdentity pinned, String ruled) {
        String allow = ",\"allow\":[{\"action\":\"read\",\"resource\":\"**\"}]}";
        String rules = "{\"did\":\"*\"" + allow + (ruled == null ? "" : ",{\"did\":\"" + ruled + "\"" + allow);
        String keys = pinned == null ? PinnedKeys.text(owner) : PinnedKeys.text(owner, pinned);
        return new Guard(Policy.fromJson("{\"version\":1,\"target\":\"acme\",\"trust\":{\"roots\":[\"" + owner.did()
                + "\"],\"keys\":" + keys + "},\"rules\":[" + rules + "]}"), alone());
    }

    private static String read(AgentIdentity agent, String grant, boolean postQuantum) {
        return agent.sign("read", "acme", "docs/q3",
                new AgentIdentity.SignOptions().parentCredential(grant).postQuantum(postQuantum));
    }

    @Test
    void aGrantThatNamesTheKeyNeedsOnlyTheOwnersPin() {
        AgentIdentity owner = AgentIdentity.create(null);
        AgentIdentity helper = AgentIdentity.create(null);
        String line = helper.agentLine();
        String grant = owner.delegate(line, "read", "acme", "docs");
        Map<String, Object> intent = map(map(JsonReader.objectStrict(grant).get("credentialSubject")).get("intent"));
        assertEquals(helper.did(), intent.get("delegatee"));
        assertEquals(line, helper.did() + "=" + map(intent.get("delegateeKeys")).get("mldsa"));
        Guard guard = guardFor(owner, null, null);
        Decision d = guard.check(read(helper, grant, true), DOCS);
        assertTrue(d.allowed(), why(d));
        assertEquals(owner.did(), d.passport().get("keyNamedBy"));
        // One signature alone, and a grant that names no key, are both refused.
        assertFalse(guard.check(read(helper, grant, false), DOCS).allowed());
        String bare = owner.delegate(helper.did(), "read", "acme", "docs");
        assertFalse(guard.check(read(helper, bare, true), DOCS).allowed());
    }

    // Below the owner's grant, an agent the server names itself needs a pinned key.
    @Test
    void anAgentTheServerNamesNeedsItsOwnPin() {
        AgentIdentity owner = AgentIdentity.create(null);
        AgentIdentity lead = AgentIdentity.create(null);
        AgentIdentity helper = AgentIdentity.create(null);
        String first = owner.delegate(lead.agentLine(), "read", "acme", "docs");
        String second = lead.delegate(helper.agentLine(), "read", "acme", "docs",
                new AgentIdentity.DelegateOptions().parentCredential(first));
        String chain = second.startsWith("[") ? second : "[" + first + "," + second + "]";
        Call byCode = new Call("read", "docs/q3").callersByName(List.of(helper.did()));
        assertTrue(guardFor(owner, null, null).check(read(helper, chain, true), DOCS).allowed());
        assertFalse(guardFor(owner, null, null).check(read(helper, chain, true), byCode).allowed());
        assertFalse(guardFor(owner, null, helper.did()).check(read(helper, chain, true), DOCS).allowed());
        assertTrue(guardFor(owner, helper, helper.did()).check(read(helper, chain, true), byCode).allowed());

        // An identity that checks the same call itself has no policy to name anybody.
        AgentIdentity server = AgentIdentity.create(null);
        server.trust(owner.did(), owner.publicKeyB64(), owner.mldsaPublicKeyB64());
        VerifyOutcome outcome = server.verifyWithOptions(read(helper, chain, true),
                new AgentIdentity.AgentVerifyOptions().trustedRoot(owner.did()));
        assertTrue(outcome.valid(), outcome.reason());
    }

    @Test
    void aReplicasGrantNamesItsKey() {
        AgentIdentity agent = AgentIdentity.create(null);
        Map.Entry<AgentIdentity, String> made = agent.issueReplica("read", "acme", "docs");
        assertTrue(made.getValue().contains("\"delegateeKeys\""));
        Decision d = guardFor(agent, null, null).check(read(made.getKey(), made.getValue(), true), DOCS);
        assertTrue(d.allowed(), why(d));
        String classical = agent.issueReplica("read", "acme", "docs", new ReplicaOptions().postQuantum(false)).getValue();
        assertFalse(classical.contains("\"delegateeKeys\""));
    }
}
