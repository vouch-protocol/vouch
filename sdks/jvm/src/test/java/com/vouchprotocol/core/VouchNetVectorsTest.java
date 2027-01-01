package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/** The safe fetch and the sidecar client against the shared vectors. */
@SuppressWarnings("unchecked")
class VouchNetVectorsTest {

    private static final Map<String, String> FETCHED_AT = Map.of(
            "document", "did:web:example.com",
            "log", "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com",
            "statusList", "https://example.com/status/1");

    private static List<Map<String, Object>> list(Map<String, Object> file, String name) {
        return (List<Map<String, Object>>) file.get(name);
    }

    private static String fetch(String kind, String at, List<String> hosts, VouchFetch.VouchNetwork network) {
        if (kind.equals("document")) return VouchFetch.safeFetchDidDocument(at, hosts, network);
        if (kind.equals("log")) return VouchFetch.safeFetchDidLog(at, hosts, network);
        return VouchFetch.safeFetchJson(at, network);
    }

    // The answer, or null with the refusal added to said.
    private static String tried(String kind, String at, List<String> hosts, VouchFetch.VouchNetwork network,
            List<String> said) {
        try {
            return fetch(kind, at, hosts, network);
        } catch (VouchFetch.SafeFetchException e) {
            said.add(e.getMessage());
            return null;
        }
    }

    private static byte[] parts(Map<String, Object> one) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (Map<String, Object> part : list(one, "parts")) {
            byte[] bytes = Base64.getDecoder().decode((String) part.get("b64"));
            long count = part.get("count") == null ? 1 : ((Number) part.get("count")).longValue();
            for (long i = 0; i < count; i++) out.writeBytes(bytes);
        }
        return out.toByteArray();
    }

    private static boolean sameText(String text, Map<String, Object> expect, String prefix)
            throws NoSuchAlgorithmException {
        if (expect.get(prefix) != null) return text.equals(expect.get(prefix));
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (expect.get(prefix + "B64") != null) {
            return text.equals(new String(Base64.getDecoder().decode((String) expect.get(prefix + "B64")),
                    StandardCharsets.UTF_8));
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(bytes)) hex.append(String.format("%02x", b));
        return hex.toString().equals(expect.get(prefix + "Sha256"));
    }

    @Test
    void safeFetchUrls(@TempDir Path dir) throws Exception {
        Map<String, Object> file = GuardTest.vectors("safe-fetch/urls.json");
        List<String> wrong = new ArrayList<>();
        try (VouchWire wire = new VouchWire(dir)) {
            for (Map<String, Object> one : list(file, "cases")) {
                String name = (String) one.get("name");
                String kind = (String) one.get("kind");
                Map<String, Object> expect = (Map<String, Object>) one.get("expect");
                // The status list's host list is a verifier setting, not part of this call.
                if (kind.equals("statusList") && one.get("hosts") != null) continue;
                String at = (String) (one.get("did") != null ? one.get("did") : one.get("url"));
                wire.answer(VouchWire.ok("{}".getBytes(StandardCharsets.UTF_8)));
                List<String> said = new ArrayList<>();
                String got = tried(kind, at, (List<String>) one.get("hosts"),
                        wire.network((String) file.get("lookedUp")), said);
                if (expect.get("refusal") != null) {
                    boolean words = !Boolean.TRUE.equals(one.get("freeWords")) && !"lookup".equals(expect.get("stage"));
                    if (got != null || !wire.dialed.isEmpty()) wrong.add(name + ": not refused");
                    else if (words && !said.get(0).equals(expect.get("refusal"))) wrong.add(name + ": " + said);
                } else if (got == null) {
                    if (!Boolean.TRUE.equals(one.get("mayRefuse"))) wrong.add(name + ": " + said);
                } else if (!wire.requests.get(0).equals(expect.get("request"))
                        || wire.ports.get(0) != ((Number) expect.get("port")).intValue()) {
                    wrong.add(name + ": sent " + wire.requests);
                }
            }
        }
        assertEquals(List.of(), wrong);
    }

    // Java reads more spellings of an address than a look-up gives back.
    private static boolean lookupCanGive(String ip) {
        if (ip.matches("[0-9a-fA-F:.]+") && ip.contains(":")) return !ip.matches(".*[0-9a-fA-F]{5}.*");
        return ip.matches("((0|[1-9][0-9]{0,2})\\.){3}(0|[1-9][0-9]{0,2})");
    }

    @Test
    void safeFetchAddresses(@TempDir Path dir) throws Exception {
        List<String> wrong = new ArrayList<>();
        try (VouchWire wire = new VouchWire(dir)) {
            for (Map<String, Object> one : list(GuardTest.vectors("safe-fetch/addresses.json"), "cases")) {
                List<Object> given = (List<Object>) one.get("ips");
                if (!given.stream().allMatch(ip -> ip instanceof String && lookupCanGive((String) ip))) continue;
                List<String> ips = (List<String>) (List<?>) given;
                boolean allowed = (Boolean) ((Map<String, Object>) one.get("expect")).get("allowed");
                wire.answer(VouchWire.ok("{}".getBytes(StandardCharsets.UTF_8)));
                List<String> said = new ArrayList<>();
                String got = tried("statusList", "https://status.example/list", null,
                        wire.network(ips.toArray(new String[0])), said);
                if ((got != null) != allowed && !(Boolean.TRUE.equals(one.get("mayRefuse")) && got == null)) {
                    wrong.add(one.get("name") + ": " + said);
                }
                if (wire.dialed.isEmpty() != (got == null)) wrong.add(one.get("name") + ": dialed " + wire.dialed);
            }
        }
        assertEquals(List.of(), wrong);
    }

    @Test
    void safeFetchAnswers(@TempDir Path dir) throws Exception {
        Map<String, Object> file = GuardTest.vectors("safe-fetch/answers.json");
        List<String> wrong = new ArrayList<>();
        try (VouchWire wire = new VouchWire(dir)) {
            VouchFetch.VouchNetwork network = wire.network("93.184.215.14");
            for (Map<String, Object> one : list(file, "answers")) {
                String kind = (String) one.get("kind");
                Map<String, Object> expect = (Map<String, Object>) one.get("expect");
                wire.answer(parts(one));
                List<String> said = new ArrayList<>();
                String got = tried(kind, FETCHED_AT.get(kind), null, network, said);
                if (expect.get("refusal") != null) {
                    if (got != null || !said.get(0).equals(expect.get("refusal"))) {
                        wrong.add(one.get("name") + ": " + said);
                    }
                } else if (((Number) expect.get("status")).intValue() != 200) {
                    if (got != null) wrong.add(one.get("name") + ": taken");
                } else if (got != null) {
                    if (!sameText(got, expect, "body")) wrong.add(one.get("name") + ": another body");
                } else if (kind.equals("log")) { // Other bodies have rules of their own: see bodies.
                    wrong.add(one.get("name") + ": " + said);
                }
            }
            for (Map<String, Object> one : list(file, "bodies")) {
                String kind = (String) one.get("kind");
                Map<String, Object> expect = (Map<String, Object>) one.get("expect");
                boolean may = Boolean.TRUE.equals(one.get("mayRefuse"));
                wire.answer(VouchWire.ok(parts(one)));
                List<String> said = new ArrayList<>();
                String got = tried(kind, FETCHED_AT.get(kind), null, network, said);
                if (expect.get("refusal") != null) {
                    if (!may && (got != null || !said.get(0).equals(expect.get("refusal")))) {
                        wrong.add(one.get("name") + ": " + said);
                    }
                } else if (got == null) {
                    if (!may) wrong.add(one.get("name") + ": " + said);
                } else if (!sameText(got, expect, "text")) {
                    wrong.add(one.get("name") + ": another text");
                }
            }
        }
        assertEquals(List.of(), wrong);
    }

    // A server that answers with no document or log did answer: a guard refuses
    // the agent, also with both of its keys pinned. An error page is a fetch that
    // failed, and then the pins count.
    @Test
    void aGuardTellsAnUnusableAnswerFromAFailedFetch(@TempDir Path dir) throws Exception {
        Map<String, byte[]> cases = Map.of(
                "a-did-document-that-is-not-json-and-both-pins", "<html></html>".getBytes(StandardCharsets.UTF_8),
                "a-did-log-that-is-an-empty-body-and-both-pins", new byte[] {(byte) 0xff});
        int ran = 0;
        try (VouchWire wire = new VouchWire(dir)) {
            VouchFetch.VouchNetwork network = wire.network("93.184.215.14");
            for (Map<String, Object> given : list(GuardTest.vectors("delegatee-keys/vector.json"), "guards")) {
                byte[] unusable = cases.get((String) given.get("name"));
                if (unusable == null) continue;
                Map<String, Object> request = new java.util.LinkedHashMap<>();
                for (String member : new String[] {"action", "arguments", "credential"}) {
                    request.put(member, given.get(member));
                }
                for (boolean down : new boolean[] {false, true}) {
                    wire.answer(down ? "HTTP/1.1 500 Down\r\nContent-Length: 0\r\n\r\n"
                            .getBytes(StandardCharsets.US_ASCII) : VouchWire.ok(unusable));
                    Guard guard = new Guard(Policy.fromJson(GuardNative.write(given.get("policy"))), new Guard.Options()
                            .replayStore(new MemoryReplayStore()).audit(Audit.off()).log((line, d) -> { })
                            .jobStore(new MemoryJobStore((String) given.get("storeId")))
                            .clock(java.time.Clock.fixed(ProtocolTime.parseProtocolTime((String) given.get("now")),
                                    java.time.ZoneOffset.UTC))
                            .fetchDocument(did -> VouchFetch.safeFetchDidDocument(did, null, network))
                            .fetchDidLog(did -> VouchFetch.safeFetchDidLog(did, null, network)));
                    Decision decision = guard.checkCall(GuardNative.write(request));
                    assertEquals(down, decision.allowed(), given.get("name") + ": " + decision.reason());
                    ran++;
                }
            }
        }
        assertEquals(4, ran);
    }

    // The client reads HOME from its process, so the sidecar cases, the saved
    // token file among them, run in a process of their own with its own HOME.
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void sidecarClientAndTheSavedTokenFile(@TempDir Path dir) throws IOException, InterruptedException {
        ProcessBuilder command = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Djna.library.path=" + System.getProperty("jna.library.path"),
                "-cp", System.getProperty("java.class.path"), VouchSidecarProbe.class.getName(), dir.toString());
        command.environment().put("HOME", dir.toString());
        command.environment().remove("VOUCH_SIDECAR_TOKEN");
        command.environment().remove("VOUCH_SIDECAR_URL");
        Path log = dir.resolve("probe.log");
        Process probe = command.redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!probe.waitFor(120, TimeUnit.SECONDS)) probe.destroyForcibly();
        String said = java.nio.file.Files.readString(log);
        assertEquals(0, probe.waitFor(), said);
        org.junit.jupiter.api.Assertions.assertTrue(said.contains("sidecar cases passed"), said);
    }
}
