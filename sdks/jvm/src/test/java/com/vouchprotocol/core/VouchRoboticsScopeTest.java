package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Runs the robotics scope vector ({@code test-vectors/robotics/scope_vector.json})
 * through the JVM wrapper's robotics call: a limit the checks cannot read in full
 * never allows a motion, every case answers what the Python reference answered,
 * and a refused case is refused here too. The typed actions go through the plain
 * check with any value the case leaves out left out.
 */
class VouchRoboticsScopeTest {

    private static Map<String, Object> vector() throws Exception {
        Path module = Paths.get("").toAbsolutePath();
        Path p = module.resolve(Paths.get("..", "..", "test-vectors", "robotics", "scope_vector.json")).normalize();
        return Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Map<String, Object> doc, String key) {
        return (List<Object>) doc.get(key);
    }

    @Test
    @SuppressWarnings("unchecked")
    void scopeVectorHolds() throws Exception {
        List<Object> cases = list(vector(), "cases");
        assertTrue(cases.size() >= 60);
        List<String> failures = new ArrayList<>();
        for (Object o : cases) {
            Map<String, Object> c = (Map<String, Object>) o;
            String name = (String) c.get("name");
            String fn = (String) c.get("fn");
            String request = Json.write(c.get("request"));
            if (Boolean.TRUE.equals(c.get("error"))) {
                try {
                    VouchRobotics.call(fn, request);
                    failures.add(name + ": expected a refusal");
                } catch (RuntimeException expected) {
                    // refused, as the reference refuses it
                }
                continue;
            }
            Object got = Json.parse(VouchRobotics.call(fn, request));
            if (!java.util.Objects.equals(got, c.get("expect"))) failures.add(name + ": " + Json.write(got));
        }
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }

    @Test
    @SuppressWarnings("unchecked")
    void typedActionsMatchPython() throws Exception {
        List<Object> typed = list(vector(), "typedActions");
        assertFalse(typed.isEmpty());
        for (Object o : typed) {
            Map<String, Object> c = (Map<String, Object>) o;
            String req = "{\"scope\":" + Json.write(c.get("scope")) + ",\"action\":" + Json.write(c.get("action")) + "}";
            assertEquals(c.get("expect"), Json.parse(VouchRobotics.call("check_physical_action_scope", req)), (String) c.get("name"));
        }
    }
}
