package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Live messages carry two signatures, Ed25519 and ML-DSA, and a check asks for
 * both: heartbeats, live passes, session proofs, a guard's reports and the
 * proof that one key was used twice.
 */
class LiveBothSignaturesTest {

    private final List<AgentIdentity> made = new ArrayList<>();

    private AgentIdentity agent() {
        AgentIdentity agent = AgentIdentity.create(null);
        made.add(agent);
        return agent;
    }

    private AgentIdentity oneKey() {
        AgentIdentity agent = AgentIdentity.create(null, 300, null);
        made.add(agent);
        return agent;
    }

    @AfterEach
    void stop() {
        made.forEach(AgentIdentity::stopHeartbeats);
    }

    private static String mldsa(AgentIdentity identity) {
        return Multikey.encodeMldsaPublic(Base64.getDecoder().decode(identity.mldsaPublicKeyB64()));
    }

    private static List<?> proofs(String message) {
        return (List<?>) JsonReader.objectStrict(message).get("proof");
    }

    private static String withProof(String message, Object proof) {
        Map<String, Object> out = new LinkedHashMap<>(JsonReader.objectStrict(message));
        out.put("proof", proof);
        return GuardNative.write(out);
    }

    // The message with its second signature taken off, and with it changed.
    private static List<String> spoiled(String message) {
        List<?> both = proofs(message);
        Map<String, Object> second = new LinkedHashMap<>(GuardNative.object(both.get(1)));
        String value = (String) second.get("proofValue");
        int at = value.length() / 2;
        second.put("proofValue", value.substring(0, at) + (value.charAt(at) == 'A' ? 'B' : 'A')
                + value.substring(at + 1));
        return List.of(withProof(message, both.get(0)), withProof(message, List.of(both.get(0), second)));
    }

    private static List<String> refused(Vitals vitals, String heartbeat) {
        return assertThrows(HeartbeatRefused.class, () -> vitals.check(heartbeat)).reasons();
    }

    @Test
    void heartbeatsAndLivePassesHaveTwoSignatures() {
        AgentIdentity a = agent();
        AgentIdentity service = agent();
        Vitals vitals = new Vitals(service, new Vitals.Options().agentKeys(a.agentLine()));
        String heartbeat = a.heartbeat(vitals.did());
        assertEquals(2, proofs(heartbeat).size());
        String pass = vitals.check(heartbeat);
        assertEquals(2, proofs(pass).size());

        LivePass.Options options = new LivePass.Options();
        assertEquals("mldsa_key_missing", LivePass.verify(pass, service.did(), options).reason);
        options.mldsaPublicKey = mldsa(service);
        assertTrue(LivePass.verify(pass, service.did(), options).ok);
        List<String> spoiled = spoiled(pass);
        assertEquals("post_quantum_required", LivePass.verify(spoiled.get(0), service.did(), options).reason);
        assertTrue(!LivePass.verify(spoiled.get(1), service.did(), options).ok);
        options.mldsaPublicKey = mldsa(a);
        assertTrue(!LivePass.verify(pass, service.did(), options).ok);
        LivePass.Options quorum = new LivePass.Options();
        quorum.mldsaPublicKeys = Map.of(service.did(), mldsa(service));
        assertTrue(LivePass.verifyQuorum(pass, List.of(service.did()), 1, quorum).ok);
        assertTrue(LivePass.verifyQuorum(pass, Map.of(service.did(), service.did().substring(8)), 1, quorum).ok);
        LivePass.Options alone = new LivePass.Options();
        alone.requirePostQuantum = false;
        assertTrue(LivePass.verify(spoiled.get(0), service.did(), alone).ok);
    }

    @Test
    void theServiceAsksForBothAndTakesTheKeyOnlyFromTheOneWhoStartedIt() {
        AgentIdentity a = agent();
        Vitals none = new Vitals(agent());
        String heartbeat = a.heartbeat(none.did());
        assertTrue(refused(none, heartbeat).toString().contains("mldsa_key_missing"));
        // Told of the agent afterwards.
        none.trustAgent(a.agentLine());
        a.stopHeartbeats();
        none.check(a.heartbeat(none.did()));

        AgentIdentity b = agent();
        Vitals wrong = new Vitals(agent());
        wrong.trustAgent(b.did(), mldsa(a));
        assertTrue(refused(wrong, b.heartbeat(wrong.did())).toString().contains("signature"));

        AgentIdentity c = agent();
        Vitals vitals = new Vitals(agent(), new Vitals.Options().agentKeys(c));
        String sent = c.heartbeat(vitals.did());
        List<String> spoiled = spoiled(sent);
        assertTrue(refused(vitals, spoiled.get(0)).toString().contains("post_quantum_required"));
        assertTrue(refused(vitals, spoiled.get(1)).toString().contains("signature"));
        vitals.check(sent);
    }

    @Test
    void aSignerWithOneKeyIsRefusedAndToldTheFix() {
        AgentIdentity a = oneKey();
        String said = assertThrows(AgentIdentity.AgentIdentityException.class, () -> a.heartbeat("did:web:v.example"))
                .getMessage();
        assertTrue(said.contains("--add-post-quantum-key") && said.contains("postQuantum false"), said);
        said = assertThrows(AgentIdentity.AgentIdentityException.class, () -> new Vitals(a)).getMessage();
        assertTrue(said.contains("--add-post-quantum-key") && said.contains("postQuantum(false)"), said);
    }

    @Test
    void theOptOutWorksOnBothSides() {
        AgentIdentity a = oneKey();
        AgentIdentity service = oneKey();
        Vitals vitals = new Vitals(service,
                new Vitals.Options().postQuantum(false).requirePostQuantum(false));
        String heartbeat = a.heartbeat(vitals.did(), false, false);
        assertTrue(JsonReader.objectStrict(heartbeat).get("proof") instanceof Map);
        String pass = vitals.check(heartbeat);
        assertTrue(JsonReader.objectStrict(pass).get("proof") instanceof Map);
        // One session signs one way.
        String said = assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> a.heartbeat(vitals.did(), false, true)).getMessage();
        assertTrue(said.contains("stopHeartbeats"), said);
        LivePass.Options options = new LivePass.Options();
        assertEquals("post_quantum_required", LivePass.verify(pass, service.did(), options).reason);
    }

    @Test
    void aGuardThatCannotSignBothOnItsReportsDoesNotStart() {
        AgentIdentity watcher = oneKey();
        VitalsJobStore store = new VitalsJobStore("http://127.0.0.1:1", agent().did(), "st_1");
        Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                + watcher.did() + "\"]},\"credential\":{\"requirePostQuantum\":false},"
                + "\"checks\":{\"revocation\":false},\"rules\":[]}");
        Guard.Options options = new Guard.Options().replayStore(new MemoryReplayStore()).audit(Audit.off())
                .identity(watcher).jobStore(store);
        String said = assertThrows(PolicyException.class, () -> new Guard(policy, options)).getMessage();
        assertTrue(said.contains("--add-post-quantum-key") && said.contains("signing.hybrid"), said);
    }

    @Test
    void aProofOfAKeyUsedTwiceNeedsBothKeysToBeChecked() throws Exception {
        Map<String, Object> vector = JsonReader.objectStrict(new String(java.nio.file.Files.readAllBytes(
                java.nio.file.Paths.get("..", "..", "test-vectors", "heartbeat-equivocation", "vector.json")),
                java.nio.charset.StandardCharsets.UTF_8));
        String proof = GuardNative.write(JsonReader.member(((List<?>) vector.get("cases")).get(0), "proof"));
        String did = (String) vector.get("agent_did");
        for (String got : new String[] {Vouch.verifyEquivocationProof(proof, did),
                Vouch.verifyEquivocationProof(proof, did, null)}) {
            assertEquals("post_quantum_required", JsonReader.objectStrict(got).get("reason"));
        }
    }

    // A card may name the second key of its vitals service. It counts only when
    // the guard's policy pins the ML-DSA key of the card's owner.
    @Test
    void theVitalsKeyComesFromACardOnlyWhenItsOwnerIsPinned() {
        AgentIdentity owner = agent();
        AgentIdentity worker = agent();
        AgentIdentity service = agent();
        String card = JobGuardTest.issueCard(owner, worker.agentLine(), "{\"title\":\"t\",\"endsIn\":3600,"
                + "\"vitals\":\"" + service.did() + "=" + mldsa(service) + "\",\"lines\":[{\"action\":\"run_tests\"}]}",
                (String) Job.newIds().get("storeId"));
        for (boolean pinned : new boolean[] {true, false}) {
            Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\""
                    + owner.did() + "\"]" + (pinned ? ",\"keys\":" + PinnedKeys.text(owner) : "")
                    + "},\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
            VitalsJobStore store = new VitalsJobStore("http://127.0.0.1:1", service.did(), service.did());
            Guard guard = new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore())
                    .audit(Audit.off()).jobStore(store));
            String key = ((VitalsJobStore) guard.storeForCall(card)).mldsaKey();
            assertEquals(pinned ? mldsa(service) : null, key);
        }
    }

    @Test
    void theStoreRefusesAKeyThatIsNoMldsaKey() {
        AgentIdentity service = agent();
        for (String bad : new String[] {"u", "nonsense", service.did().substring(8)}) {
            assertThrows(IllegalArgumentException.class, () -> new VitalsJobStore("http://127.0.0.1:1",
                    service.did(), "st_1", new RecordChecking().mldsaPublicKey(bad)), bad);
        }
        assertNotNull(new VitalsJobStore("http://127.0.0.1:1", service.did(), "st_1",
                new RecordChecking().mldsaPublicKey(mldsa(service))));
    }
}
