package com.vouchprotocol.core;

import static com.vouchprotocol.core.JobVectorsTest.json;
import static com.vouchprotocol.core.JobVectorsTest.list;
import static com.vouchprotocol.core.JobVectorsTest.load;
import static com.vouchprotocol.core.JobVectorsTest.map;
import static com.vouchprotocol.core.JobVectorsTest.same;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

import org.junit.jupiter.api.Test;

/**
 * Job passes and session proofs: a call under a card counted at a vitals
 * service needs that card's job pass and a proof by the session key it names.
 * The rules are the core's; this plays the shared vectors through the core
 * call, the {@link Job} wrappers and the guard.
 */
class JobPassTest {

    private static final String WITH_BOTH = "the call has its job pass and a session proof";

    /** The guard's session check in the core. */
    interface Core extends Library {
        Pointer vouch_guard_session_refusal(String request, PointerByReference err);

        void vouch_string_free(Pointer text);
    }

    private static List<Object> cases() throws Exception {
        return list(load("job-pass.json").get("cases"));
    }

    private static Map<String, Object> request(String what) throws Exception {
        for (Object c : cases()) {
            if (what.equals(map(c).get("what"))) return map(map(c).get("request"));
        }
        throw new AssertionError("no case: " + what);
    }

    @Test
    void theCoreGivesEachVectorItsCode() throws Exception {
        Core core = NativeText.load(Core.class);
        for (Object c : cases()) {
            String what = (String) map(c).get("what");
            PointerByReference err = new PointerByReference();
            Pointer result = core.vouch_guard_session_refusal(json(map(c).get("request")), err);
            assertNotNull(result, what);
            Map<String, Object> answer = JsonReader.objectStrict(NativeText.read(result));
            core.vouch_string_free(result);
            Object refusal = answer.get("refusal");
            assertEquals(map(c).get("code"), refusal == null ? null : map(refusal).get("code"), what);
        }
    }

    @Test
    void theSessionProofIsMadeByteForByte() throws Exception {
        Map<String, Object> vector = load("session-proof.json");
        byte[] seed = HexFormat.of().parseHex((String) vector.get("sessionSeed"));
        String call = json(vector.get("call"));
        String created = (String) vector.get("created");
        Job.SessionProofOptions one = new Job.SessionProofOptions().postQuantum(false);
        String proof = Job.sessionProof(call, seed, created, one);
        same(vector.get("oneSignature"), proof, "session proof");
        assertEquals(vector.get("sessionKey"), Job.sessionKeyOf(seed));
        byte[] shortSeed = Arrays.copyOf(seed, 31);
        assertThrows(IllegalArgumentException.class, () -> Job.sessionProof(call, shortSeed, created, one));
        assertThrows(IllegalArgumentException.class, () -> Job.sessionKeyOf(shortSeed));
        // Made and checked at the clock's time, with both signatures.
        Job.SessionProofOptions both = new Job.SessionProofOptions().mldsaKey(
                (String) vector.get("mldsaSecretKey"), (String) vector.get("mldsaPublicKey"));
        String now = Job.time(Instant.now());
        assertNull(Job.sessionProofProblem(Job.sessionProof(call, seed, now, both), call, Job.sessionKeyOf(seed), now,
                new RecordChecking().mldsaPublicKey((String) vector.get("sessionMldsaKey"))));
        // Without the session's ML-DSA key it is refused, naming the fix.
        String said = assertThrows(Vouch.VouchException.class, () -> Job.sessionProof(call, seed)).getMessage();
        assertTrue(said.contains("postQuantum(false)") && said.contains("mldsaKey"), said);
    }

    @Test
    void eachSessionProofCheck() throws Exception {
        Map<String, Object> vector = load("session-proof.json");
        RecordChecking checking = new RecordChecking().mldsaPublicKey((String) vector.get("sessionMldsaKey"));
        for (Object c : list(vector.get("checks"))) {
            Map<String, Object> check = map(c);
            String problem = Job.sessionProofProblem(json(check.get("sessionProof")), json(check.get("call")),
                    (String) vector.get("sessionKey"), (String) check.get("now"), checking);
            assertEquals(check.get("ok"), problem == null, (String) check.get("what"));
        }
    }

    @Test
    void thePassContextNamesTheCardsVitals() throws Exception {
        Map<String, Object> request = request(WITH_BOTH);
        Map<String, Object> context = JsonReader.objectStrict(Job.passContext(json(request.get("call"))));
        assertEquals(map(request.get("job")).get("vitals"), context.get("vitals"));
        assertEquals(map(request.get("job")).get("cardDigest"), context.get("cardDigest"));
        assertEquals("com.vouch-protocol/session-proof", Job.SESSION_PROOF_META_KEY);
    }

    private static Guard guard(Map<String, Object> credential) {
        Object issuer = map(map(list(map(credential.get("credentialSubject")).get("delegationChain")).get(0))
                .get("parentCredential")).get("issuer");
        String owner = issuer instanceof String ? (String) issuer : (String) map(issuer).get("id");
        Policy policy = Policy.fromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + owner
                + "\"]},\"credential\":{\"requirePostQuantum\":false},\"checks\":{\"revocation\":false},"
                + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"run_tests\",\"resource\":\"job:*/*\"}]}]}");
        return new Guard(policy, new Guard.Options().replayStore(new MemoryReplayStore())
                .jobStore(new MemoryJobStore()).audit(Audit.off()).log((line, d) -> { })
                .clock(Clock.fixed(Instant.parse("2026-12-28T10:00:00Z"), ZoneOffset.UTC)));
    }

    private static String code(Object livePass, Object sessionProof) throws Exception {
        Map<String, Object> credential = map(request(WITH_BOTH).get("call"));
        String resource = (String) map(map(credential.get("credentialSubject")).get("intent")).get("resource");
        Call call = new Call("run_tests", resource).arguments("{}");
        if (livePass != null) call.livePass(json(livePass));
        if (sessionProof != null) call.sessionProof(json(sessionProof));
        return guard(credential).check(json(credential), call).code();
    }

    @Test
    void theGuardWantsTheJobPassAndTheSessionProof() throws Exception {
        Object pass = request(WITH_BOTH).get("livePass");
        Object proof = request(WITH_BOTH).get("sessionProof");
        // With both, the session step passes, and the job step goes on to the
        // counter: here a memory store, not the card's vitals.
        assertEquals("job_wrong_store", code(pass, proof));
        assertEquals("job_session_proof_missing", code(pass, null));
        assertEquals("job_pass_missing", code(null, proof));
        assertEquals("job_pass_wrong_vitals",
                code(request("a pass from another vitals service").get("livePass"), proof));
        assertEquals("job_session_proof_invalid",
                code(pass, request("a session proof by another key").get("sessionProof")));
    }

    private static String toolCode(boolean withProof) throws Exception {
        Map<String, Object> request = request(WITH_BOTH);
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("com.vouch-protocol/credential", request.get("call"));
        meta.put("com.vouch-protocol/live-pass", request.get("livePass"));
        if (withProof) meta.put(Job.SESSION_PROOF_META_KEY, request.get("sessionProof"));
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("name", "run_tests");
        params.put("arguments", new LinkedHashMap<>());
        params.put("_meta", meta);
        return guard(map(request.get("call"))).checkToolCall(json(params)).code();
    }

    @Test
    void anMcpToolCallCarriesTheSessionProofInMeta() throws Exception {
        assertEquals("job_wrong_store", toolCode(true));
        assertEquals("job_session_proof_missing", toolCode(false));
    }
}
