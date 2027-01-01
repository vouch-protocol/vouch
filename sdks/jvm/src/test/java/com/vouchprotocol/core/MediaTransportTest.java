package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class MediaTransportTest {

    private static byte[] testSound(int samples) {
        byte[] sound = new byte[samples * 2];
        for (int i = 0; i < samples; i++) {
            short value = (short) ((i * 7919L) % 20001 - 10000);
            sound[2 * i] = (byte) value;
            sound[2 * i + 1] = (byte) (value >> 8);
        }
        return sound;
    }

    private static Map<String, Object> of(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> cases() throws IOException {
        Path root = Paths.get("").toAbsolutePath();
        while (!Files.isDirectory(root.resolve("test-vectors"))) {
            root = root.getParent();
        }
        List<Map<String, Object>> all = new ArrayList<>();
        for (String name : new String[] {"media/mt-vec1", "transport/mt-vec2"}) {
            byte[] text = Files.readAllBytes(root.resolve("test-vectors/" + name + ".json"));
            Map<String, Object> vector =
                    (Map<String, Object>) JsonReader.parseStrict(new String(text, StandardCharsets.UTF_8));
            all.addAll((List<Map<String, Object>>) vector.get("cases"));
        }
        return all;
    }

    @Test
    @SuppressWarnings("unchecked")
    void everyVectorAnswersAsTheReferenceDid() throws IOException {
        int count = 0;
        for (Map<String, Object> c : cases()) {
            count++;
            String rules = (String) c.get("rules");
            String name = (String) c.get("name");
            Map<String, Object> request = (Map<String, Object>) c.get("request");
            byte[] data = c.get("dataB64") != null
                    ? Base64.getDecoder().decode((String) c.get("dataB64"))
                    : c.get("sound") != null ? testSound(((Number) c.get("sound")).intValue()) : null;
            // The shared records have the Ed25519 signature alone, signed and checked.
            if (request.containsKey("seedB64") || request.containsKey("humanSeedB64")) {
                request = new java.util.LinkedHashMap<>(request);
                if (java.util.Set.of("recordSign", "provenanceSign", "attributionRecord",
                        "attributionFinalize", "toolSign").contains(request.get("fn"))) {
                    request.put("postQuantum", false);
                }
            }
            if (java.util.Set.of("recordStep", "provenanceVerify", "provenanceReplay", "replayCheck",
                    "attributionVerify", "attributionBlame", "toolCheck").contains(request.get("fn"))) {
                request = new java.util.LinkedHashMap<>(request);
                request.put("requirePostQuantum", false);
            }
            Map<String, Object> asked = request;
            java.util.function.Supplier<Map<String, Object>> run = () ->
                    rules.equals("media") ? VouchRules.media(asked)
                    : rules.equals("transport") ? VouchRules.transport(asked)
                    : rules.equals("tool") ? VouchRules.tool(asked)
                    : VouchRules.bytes(asked, data);
            if (c.get("error") != null) {
                assertThrows(Vouch.VouchException.class, run::get, name);
                continue;
            }
            Map<String, Object> answer = new java.util.LinkedHashMap<>(run.get());
            // Beyond the reference's answer: who was checked on one signature.
            if (Boolean.FALSE.equals(asked.get("requirePostQuantum"))) answer.remove("oneSignature");
            assertEquals(c.get("expect"), answer, name);
            if (c.get("markFound") != null) {
                Map<String, Object> found =
                        VouchMedia.detectWatermark(data, of("sampleRate", asked.get("sampleRate")));
                assertEquals(answer.get("payloadHash"), found.get("payloadHash"), name);
                // The very same samples on every platform.
                assertEquals(c.get("markedDigest"), VouchMedia.computeFileDigest(data), name);
            }
        }
        assertEquals(100, count);
    }

    private static Map<String, Object> agent() {
        @SuppressWarnings("unchecked")
        Map<String, Object> pair = (Map<String, Object>) JsonReader.parse(Vouch.generateEd25519());
        return pair;
    }

    private static boolean valid(Map<String, Object> answer) {
        return Boolean.TRUE.equals(answer.get("valid"));
    }

    @Test
    void recordRefusesTamperAndAnotherKey() {
        Map<String, Object> me = agent();
        String did = (String) me.get("did_key");
        String other = (String) agent().get("did_key");
        byte[] seed = Base64.getDecoder().decode((String) me.get("seed_b64"));
        byte[] file = {1, 2, 3};
        String record = (String) VouchMedia.signImageNative(file, seed, of("did", did, "displayName", "Ana", "postQuantum", false))
                .get("record");
        // This test is about other rules, so the record has the Ed25519 signature alone.
        Map<String, Object> one = of("requirePostQuantum", false);
        VouchMedia.MediaHost host = new VouchMedia.MediaHost();
        assertTrue(valid(VouchMedia.verifyImageNative(file, record, one, host)));
        assertFalse(valid(VouchMedia.verifyImageNative(new byte[] {1}, record, one, host)));
        assertFalse(valid(VouchMedia.verifyImageNative(
                file, record, of("publicKey", other, "requirePostQuantum", false), host)));
        assertFalse(valid(VouchMedia.verifyImageNative(file, record.replace("Ana", "Eve"), one, host)));
        assertFalse(valid(VouchMedia.verifyImageNative(file, "not a record", one, host)));
        assertThrows(Vouch.VouchException.class, () -> VouchMedia.signImageNative(
                file, seed, of("did", other, "displayName", "Ana", "postQuantum", false)));

        byte[] sound = testSound(220_500);
        VouchMedia.Marked marked = VouchMedia.embedWatermark(sound, of("sampleRate", 44100, "did", did));
        assertTrue(valid(VouchMedia.detectWatermark(marked.sound, of("sampleRate", 44100))));
        assertArrayEquals(testSound(220_500), sound);
    }

    private static VouchTransport.Transport fixed(String name, String to) {
        return new VouchTransport.Transport() {
            public String name() {
                return name;
            }

            public boolean canRoute(String did) {
                return true;
            }

            public String resolve(String did) {
                return to;
            }

            public String send(String wire, String where) {
                if (where.equals("down")) {
                    throw new VouchTransport.TransportUnavailable("it is down");
                }
                return "ok";
            }
        };
    }

    @Test
    void transportAndToolsRefuseWhatWasChanged() {
        String wire = (String) VouchTransport.buildEnvelope(of(
                "from", "did:web:a.example",
                "to", "did:web:b.example",
                "payload", "{\"issuer\":\"did:web:a.example\"}")).get("wire");
        VouchTransport.TransportManager manager = new VouchTransport.TransportManager(
                Arrays.asList(fixed("udna", null), fixed("relay", "down"), fixed("http", "here")));
        VouchTransport.DeliveryResult delivered = manager.dispatch(wire);
        assertEquals("http", delivered.transport);
        assertEquals(Arrays.asList("udna", "relay", "http"), delivered.attempts);
        String altered = wire.replace("did:web:a.example\"}", "did:web:evil.example\"}");
        assertThrows(VouchTransport.PayloadIntegrityError.class, () -> manager.dispatch(altered));
        VouchTransport.TransportError why = assertThrows(VouchTransport.TransportError.class,
                () -> new VouchTransport.TransportManager(Arrays.asList(fixed("relay", "down"))).dispatch(wire));
        assertEquals("no transport could deliver to did:web:b.example (tried: relay): it is down",
                why.getMessage());
        assertThrows(IllegalArgumentException.class,
                () -> new VouchTransport.TransportManager(new ArrayList<VouchTransport.Transport>()));

        Map<String, Object> me = agent();
        String did = (String) me.get("did_key");
        String seed = (String) me.get("seed_b64");
        Map<String, Object> route = VouchTransport.buildRouteRecord(
                of("seedB64", seed, "did", did, "endpoint", "https://a.example/inbox"));
        String record = (String) route.get("record");
        assertTrue(valid(VouchTransport.verifyRouteRecord(of("record", record))));
        assertFalse(valid(VouchTransport.verifyRouteRecord(
                of("record", record.replace("a.example", "evil.example")))));
        long seq = ((Number) route.get("seq")).longValue();
        assertNotNull(VouchTransport.acceptRouteRecord(
                of("record", record, "did", did, "highestSeq", seq + 1)).get("refused"));

        String tool = "{\"name\":\"read\",\"description\":\"Reads.\"}";
        String signed = (String) VouchTools.signTool(of("seedB64", seed, "did", did, "tool", tool, "postQuantum", false)).get("tool");
        java.util.function.Function<String, Object> allowed = text ->
                VouchTools.checkTool(
                        of("tool", text, "publishers", of(did, did), "requirePostQuantum", false)).get("allowed");
        assertEquals(true, allowed.apply(signed));
        assertEquals(false, allowed.apply(signed.replace("Reads.", "Sends.")));
        assertEquals(false, allowed.apply(tool));
        assertTrue(((List<?>) VouchTools.scanText("nothing").get("findings")).isEmpty());
    }
}
