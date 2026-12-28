package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Pace epochs, the keeper, and permission to load a model. */
class LimitPacingTest {

    private final Instant now = Instant.parse("2026-12-27T12:00:00Z");
    private final AgentIdentity a = AgentIdentity.create(null);
    private final AgentIdentity b = AgentIdentity.create(null);
    private final QuorumPolicy policy = new QuorumPolicy(List.of(a.did(), b.did()), 2);

    private static String key(AgentIdentity who) {
        return Multikey.encodeEd25519Public(java.util.Base64.getDecoder().decode(who.publicKeyB64()));
    }

    private Map<String, String> keys() {
        Map<String, String> keys = new LinkedHashMap<>();
        keys.put(a.did(), key(a));
        keys.put(b.did(), key(b));
        return keys;
    }

    private String epoch(long number, double rate) {
        return Pacing.paceEpoch(new Pacing.Epoch(number, rate).effectiveFrom(now.minusSeconds(60)));
    }

    private String signed(String record, AgentIdentity first, AgentIdentity second) {
        return PaceKeeper.candidate(record,
                List.of(Pacing.endorseEpoch(first, record, now), Pacing.endorseEpoch(second, record, now)));
    }

    @Test
    void theKeeperKeepsTheStricterPaceAfterARestart(@TempDir Path dir) {
        Path file = dir.resolve("pace.json");
        String slow = signed(epoch(1, 0.001), a, b);
        String strict = signed(epoch(2, 0.5), a, b);
        PaceKeeper first = new PaceKeeper(policy, keys(), new FileLimitStore(file), null, true);
        PaceAnswer taken = first.accept(List.of(strict), now, null);
        assertTrue(taken.allowed(), taken.reasons().toString());
        assertTrue(taken.changed());

        PaceKeeper restarted = new PaceKeeper(policy, keys(), new FileLimitStore(file), null, true);
        PaceAnswer replayed = restarted.accept(List.of(slow), now, null);
        assertFalse(replayed.changed());
        assertEquals(JsonReader.objectStrict(taken.storedPace()), JsonReader.objectStrict(replayed.storedPace()));
        assertEquals(0.5, Pacing.effectiveLambda(replayed.pace(), new Pacing.LambdaOptions().at(now)));
    }

    @Test
    void aForgedEndorsementIsNotCounted() {
        String record = epoch(3, 0.001);
        AgentIdentity mallory = AgentIdentity.create(null);
        String forged = Pacing.endorseEpoch(mallory, record, now).replace(mallory.did(), b.did());
        PaceKeeper keeper = new PaceKeeper(policy, keys(), new MemoryLimitStore(), null, true);
        PaceAnswer answer = keeper.accept(
                List.of(PaceKeeper.candidate(record, List.of(Pacing.endorseEpoch(a, record, now), forged))), now, null);
        assertFalse(answer.allowed());
        assertNull(answer.pace());
        assertTrue(answer.candidates().get(0).contains("invalid_endorsement"), answer.candidates().toString());
        assertFalse(Pacing.verifyEpoch(record, List.of(forged), policy, keys()).isEmpty());
    }

    @Test
    void aKeeperThatDoesNotSayWhereItStartsIsRefused() {
        PaceKeeper keeper = new PaceKeeper(policy, keys(), new MemoryLimitStore(), null, false);
        assertEquals(List.of("floor_needed"), keeper.accept(List.of(signed(epoch(1, 0.1), a, b)), now, null).reasons());
    }

    @Test
    void standingFadesAndRemovesTheHighestClassesFirst() {
        double left = Pacing.effectiveStanding(now, 1.0, 0.1, now.plusSeconds(10));
        assertTrue(left < 0.4 && left > 0.3);
        assertTrue(Pacing.permits(Pacing.CLASS_ROUTINE, 1.0, null));
        assertFalse(Pacing.permittedClasses(left, null).contains(Pacing.CLASS_IRREVERSIBLE));
        assertEquals(Double.POSITIVE_INFINITY, Pacing.halfLifeSeconds(0));
        assertNull(Pacing.selectEpoch(List.of(epoch(1, 0.1)), now, 2L, null));
    }

    @Test
    void onlyTheExactWeightsAreAdmitted() {
        Map<String, byte[]> weights = Map.of("layer", new byte[] {1, 2, 3});
        String record = LoadAuth.loadAuthorization(new LoadAuth.Authorization(
                LoadAuth.identifierFor(weights), "{\"maxConsequenceClass\":\"routine\"}", 0.0).anchoredAt(now));
        List<String> endorsed =
                List.of(LoadAuth.endorseAuthorization(a, record), LoadAuth.endorseAuthorization(b, record));
        LoadAuth.LoadDecision ok = LoadAuth.checkLoad(
                new LoadAuth.Load(record, endorsed, policy, keys(), weights, "routine").at(now));
        assertTrue(ok.admitted(), ok.reasons().toString());
        assertFalse(LoadAuth.checkLoad(new LoadAuth.Load(
                record, endorsed, policy, keys(), Map.of("layer", new byte[] {9}), "routine").at(now)).admitted());
    }
}
