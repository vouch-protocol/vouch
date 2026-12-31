package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The device census, against the shared cases. */
class LimitCensusTest {

    /** How a check reads these signers' two proofs: their ML-DSA keys, as JSON text. */
    static String proofs(AgentIdentity... who) {
        Map<String, Object> keys = new LinkedHashMap<>();
        for (AgentIdentity one : who) {
            keys.put(one.did(), Multikey.encodeMldsaPublic(java.util.Base64.getDecoder().decode(one.mldsaPublicKeyB64())));
        }
        return GuardNative.write(Map.of("mldsaKeys", keys));
    }

    private static Map<String, Object> vector(String part) throws IOException {
        Path dir = Path.of("").toAbsolutePath();
        while (!Files.isDirectory(dir.resolve("test-vectors"))) dir = dir.getParent();
        String text = Files.readString(dir.resolve("test-vectors/pacing/vector.json"));
        return GuardNative.object(JsonReader.objectStrict(text).get(part));
    }

    private static List<Object> list(Object value) {
        return LimitRules.array(value);
    }

    private static List<String> texts(Object value) {
        return GuardNative.texts(value);
    }

    private static List<String> records(Object value) {
        List<String> out = new ArrayList<>();
        for (Object one : list(value)) out.add(GuardNative.write(one));
        return out;
    }

    private static String word(Object value) {
        return (String) value;
    }

    private static long number(Object value) {
        return ((Number) value).longValue();
    }

    private static void same(Map<String, Object> one, CensusAnswer got) {
        assertEquals(texts(one.get("reasons")), got.reasons(), word(one.get("name")));
        if (one.get("census") == null) {
            assertNull(got.census());
            return;
        }
        Map<String, Object> wanted = GuardNative.object(one.get("census"));
        assertEquals(wanted.get("operator"), got.census().operator());
        assertEquals(wanted.get("root"), got.census().root());
        assertEquals(number(wanted.get("cardinality")), got.census().cardinality());
        assertEquals(texts(wanted.get("deviceDids")), got.census().deviceDids());
        assertEquals(wanted.get("commitmentDigest"), got.census().commitmentDigest());
    }

    @Test
    void theSharedCensusCasesHold() throws IOException {
        Map<String, Object> census = vector("census");
        Map<String, String> keys = new LinkedHashMap<>();
        GuardNative.object(census.get("publicKeys")).forEach((did, key) -> keys.put(did, word(key)));
        for (Object item : list(census.get("build"))) {
            Map<String, Object> one = GuardNative.object(item);
            same(one, Pacing.buildCensus(word(one.get("operator")), records(one.get("enrollments")), keys));
        }
        for (Object item : list(census.get("chain"))) {
            Map<String, Object> one = GuardNative.object(item);
            Census prior = new Census(GuardNative.object(one.get("prior")));
            same(one, Pacing.chainCensus(prior, word(one.get("period")), records(one.get("enrollments")),
                    records(one.get("decommissions")), records(one.get("priorEnrollments")), keys));
            assertEquals(texts(one.get("deviceDids")), Pacing.censusDeviceDids(records(one.get("enrollments"))));
        }
    }

    @Test
    void signedRecordsBuildAndChainACensus() {
        AgentIdentity owner = AgentIdentity.create(null);
        Map<String, String> keys = Map.of(owner.did(), Multikey.encodeEd25519Public(
                java.util.Base64.getDecoder().decode(owner.publicKeyB64())));
        String record = Pacing.enrollCensusDevice(owner, "did:web:gpu.example", "serial-1", "{\"quote\":\"q\"}");
        Census census = Pacing.buildCensus(owner.did(), List.of(record), keys).census();
        assertTrue(census.contains("did:web:gpu.example"));
        String gone = Pacing.decommissionCensusDevice(owner, "did:web:gpu.example", "2027-01", "retired",
                census.commitmentDigest());
        CensusAnswer next = Pacing.chainCensus(census, "2027-01", List.of(), List.of(gone), List.of(record), keys);
        assertTrue(next.reasons().isEmpty(), next.reasons().toString());
        assertEquals(0, next.census().cardinality());
    }
}
