package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Runs the segmented-verification vector ({@code test-vectors/robotics/segment_vector.json})
 * through the JVM wrapper's robotics call: each case's segments fed in order with the state the
 * previous segment returned, the verdict and state after each, and the finish against a head.
 */
class VouchRoboticsSegmentTest {

    @SuppressWarnings("unchecked")
    @Test
    void segmentVectorHolds() throws Exception {
        Path p = Paths.get("").toAbsolutePath()
            .resolve(Paths.get("..", "..", "test-vectors", "robotics", "segment_vector.json")).normalize();
        Map<String, Object> doc = Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
        List<Object> cases = (List<Object>) doc.get("cases");
        assertTrue(cases.size() >= 15, "segment vector too small");
        List<String> failures = new ArrayList<>();
        for (Object co : cases) {
            Map<String, Object> c = (Map<String, Object>) co;
            String name = (String) c.get("name");
            boolean log = "log".equals(c.get("kind"));
            Map<String, Object> tamper = (Map<String, Object>) c.get("tamper");
            Object drop = c.get("dropKeyBefore");
            Map<String, Object> state = null;
            List<Object> segments = (List<Object>) c.get("segments");
            List<Object> expected = (List<Object>) c.get("expected");
            for (int k = 0; k < segments.size(); k++) {
                if (tamper != null && ((Number) tamper.get("before")).intValue() == k && state != null) {
                    state = new LinkedHashMap<>(state);
                    state.putAll((Map<String, Object>) tamper.get("set"));
                }
                Map<String, Object> req = new LinkedHashMap<>();
                req.put(log ? "entries" : "embodiments", segments.get(k));
                if (state != null) req.put("state", state);
                if (c.get("stateKey") != null && (drop == null || k < ((Number) drop).intValue())) {
                    req.put("stateKey", c.get("stateKey"));
                }
                Map<String, Object> out = Json.parseObject(VouchRobotics.call(
                    log ? "verify_log_segment" : "check_no_fork_segment", Json.write(req)));
                Map<String, Object> exp = (Map<String, Object>) expected.get(k);
                List<String> fields = new ArrayList<>(List.of("ok", "reason"));
                if (!log) fields.add("conflict");
                for (String f : fields) {
                    if (!Json.write(out.get(f)).equals(Json.write(exp.get(f)))) {
                        failures.add(name + " segment " + k + " " + f + ": " + Json.write(out.get(f)));
                    }
                }
                if (exp.containsKey("state")) {
                    if (out.get("state") != null) failures.add(name + " segment " + k + ": a state came back");
                    state = null;
                    continue;
                }
                state = (Map<String, Object>) out.get("state");
                for (String f : log ? List.of("nextSeq", "lastHash", "check") : List.of("count", "digest", "check")) {
                    if (!Json.write(state.get(f)).equals(Json.write(exp.get(f)))) {
                        failures.add(name + " segment " + k + " state " + f);
                    }
                }
            }
            Map<String, Object> fin = (Map<String, Object>) c.get("finish");
            if (fin != null) {
                Map<String, Object> req = new LinkedHashMap<>();
                req.put("state", state);
                req.put("head", fin.get("head"));
                req.put("count", fin.get("count"));
                if (c.get("stateKey") != null) req.put("stateKey", c.get("stateKey"));
                String got = Json.write(Json.parse(VouchRobotics.call("finish_log_segments", Json.write(req))));
                if (!got.equals(Json.write(fin.get("expected")))) failures.add(name + " finish: " + got);
            }
        }
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }

    @Test
    void limitsAreCappedAndRaise() {
        StringBuilder many = new StringBuilder("{\"entries\":[");
        for (int i = 0; i <= 1_000_000; i++) many.append(i == 0 ? "0" : ",0");
        many.append("]}");
        String req = many.toString();
        RuntimeException e = assertThrows(RuntimeException.class, () -> VouchRobotics.call("verify_safety_log", req));
        assertTrue(e.getMessage().contains("more than 1000000 items"), e.getMessage());
        Map<String, Object> out = Json.parseObject(VouchRobotics.callLimited("verify_safety_log", req, 0, 2_000_000));
        assertEquals("entry 0 is not an object", out.get("reason"));
        RuntimeException ceiling = assertThrows(RuntimeException.class,
            () -> VouchRobotics.callLimited("verify_safety_log", "{\"entries\":[]}", (1L << 30) + 1, 0));
        assertTrue(ceiling.getMessage().contains("hard ceiling of 1073741824 bytes"), ceiling.getMessage());
        Map<String, Object> empty = Json.parseObject(VouchRobotics.call("check_no_fork_segment", "{\"embodiments\":[]}"));
        assertEquals(Boolean.TRUE, empty.get("ok"));
        assertNull(empty.get("conflict"));
    }
}
