package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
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

/**
 * Runs the robotics edge vector ({@code test-vectors/robotics/edge_vector.json})
 * through the JVM wrapper: every disconnected-edge, DTN and quorum-trust
 * function, called by name, returns the Python reference's result.
 */
class VouchRoboticsEdgeTest {

    // Core operations the SDK calls by a fuller name.
    private static final Map<String, String> METHODS = Map.of(
        "build_robot_identity", "buildRobotIdentityCredential",
        "build_custody_transfer", "buildBundleCustodyTransfer",
        "verify_custody_transfer", "verifyBundleCustodyTransfer",
        "custody_chain_ok", "bundleCustodyChainOk");

    private static String camel(String s) {
        if (METHODS.containsKey(s)) {
            return METHODS.get(s);
        }
        StringBuilder b = new StringBuilder();
        boolean up = false;
        for (char ch : s.toCharArray()) {
            if (ch == '_') {
                up = true;
            } else {
                b.append(up ? Character.toUpperCase(ch) : ch);
                up = false;
            }
        }
        return b.toString();
    }

    @SuppressWarnings("unchecked")
    private static boolean same(Object a, Object b, double tol) {
        if (a instanceof Double && b instanceof Double) {
            double x = (Double) a, y = (Double) b;
            return Math.abs(x - y) <= tol * Math.max(Math.max(Math.abs(x), Math.abs(y)), 1.0);
        }
        if (a instanceof List && b instanceof List) {
            List<Object> x = (List<Object>) a, y = (List<Object>) b;
            if (x.size() != y.size()) return false;
            for (int i = 0; i < x.size(); i++) if (!same(x.get(i), y.get(i), tol)) return false;
            return true;
        }
        if (a instanceof Map && b instanceof Map) {
            Map<String, Object> x = (Map<String, Object>) a, y = (Map<String, Object>) b;
            if (x.size() != y.size()) return false;
            for (Map.Entry<String, Object> e : x.entrySet()) {
                if (!y.containsKey(e.getKey()) || !same(e.getValue(), y.get(e.getKey()), tol)) return false;
            }
            return true;
        }
        return a == null ? b == null : a.equals(b);
    }

    /** Whether {@code fn} reads a signature: it has a form with the post-quantum rule. */
    private static boolean checksSignatures(String fn) {
        try {
            VouchRobotics.class.getMethod(fn, String.class, String.class);
            return true;
        } catch (NoSuchMethodException none) {
            return false;
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void edgeVectorMatchesPython() throws Exception {
        Path p = Paths.get("").toAbsolutePath()
            .resolve(Paths.get("..", "..", "test-vectors", "robotics", "edge_vector.json")).normalize();
        Map<String, Object> doc = Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
        double tol = (Double) doc.get("floatTolerance");
        List<String> failures = new ArrayList<>();
        List<Object> cases = (List<Object>) doc.get("cases");
        for (Object o : cases) {
            Map<String, Object> c = (Map<String, Object>) o;
            String fn = camel((String) c.get("fn"));
            Map<String, Object> params = new LinkedHashMap<>((Map<String, Object>) c.get("params"));
            // Java's JSON reader keeps 9.0 and 9 as the same double, so an
            // integral float cannot reach the core from here; the Rust tests
            // check that case (the core refuses it).
            if (Boolean.TRUE.equals(c.get("jsonNumberGrammar"))) continue;
            if (!params.containsKey("created")) params.putIfAbsent("now", doc.get("now"));
            Object got;
            try {
                String out;
                if (c.containsKey("seed")) {
                    byte[] seed = new byte[32];
                    Arrays.fill(seed, (byte) ((Double) c.get("seed")).intValue());
                    Method m = VouchRobotics.class.getMethod(fn, String.class, String.class);
                    out = (String) m.invoke(null, Base64.getEncoder().encodeToString(seed), Json.write(params));
                } else if (checksSignatures(fn)) {
                    // The vector is signed with the Ed25519 key alone: the opt-out.
                    Method m = VouchRobotics.class.getMethod(fn, String.class, String.class);
                    out = (String) m.invoke(null, Json.write(params), Classical.RULE);
                } else {
                    Method m = VouchRobotics.class.getMethod(fn, String.class);
                    out = (String) m.invoke(null, Json.write(params));
                }
                got = Json.parse(out);
            } catch (Exception e) {
                failures.add(c.get("name") + ": " + e);
                continue;
            }
            Object want = c.get("expect");
            boolean ok = c.get("fn").equals("validate_safety_summary") || c.get("fn").equals("verify_chain_against_head")
                ? ((Map<String, Object>) got).get("ok").equals(((Map<String, Object>) want).get("ok"))
                // An `exact` case's number decides something: no tolerance.
                : same(got, want, Boolean.TRUE.equals(c.get("exact")) ? 0.0 : tol);
            if (!ok) failures.add(c.get("name") + ": got " + Json.write(got));
        }
        assertTrue(cases.size() >= 130, "edge vector too small");
        assertTrue(failures.isEmpty(), failures.size() + " cases differ: " + String.join("\n", failures));
    }
}
