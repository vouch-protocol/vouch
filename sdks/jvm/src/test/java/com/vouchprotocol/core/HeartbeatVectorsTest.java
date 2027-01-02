package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * The shared heartbeat vectors (test-vectors/heartbeat-vitals and
 * heartbeat-agent) played step by step through the core, with the same answers
 * as the Python reference.
 */
@SuppressWarnings("unchecked")
class HeartbeatVectorsTest {

    private static Map<String, Object> load(String dir, String name) throws IOException {
        byte[] text = Files.readAllBytes(Paths.get("..", "..", "test-vectors", dir, name));
        return JsonReader.objectStrict(new String(text, StandardCharsets.UTF_8));
    }

    private static Map<String, Object> object(Object value) {
        return (Map<String, Object>) value;
    }

    private static List<Object> list(Object value) {
        return (List<Object>) value;
    }

    private static Map<String, Object> rules(Object... pairs) {
        return Heartbeats.ask(pairs);
    }

    private static Object sha(Object value) {
        if (!(value instanceof String)) return value;
        try {
            StringBuilder hex = new StringBuilder();
            for (byte b : MessageDigest.getInstance("SHA-256")
                    .digest(((String) value).getBytes(StandardCharsets.UTF_8))) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    // Words after these prefixes are the reference's own.
    private static List<Object> kinds(Object reasons) {
        List<Object> out = new ArrayList<>();
        for (Object reason : list(reasons)) {
            Object kind = reason;
            for (String p : new String[] {
                    "schema_invalid:", "canary_chain_error:", "behavioral_digest_invalid:"}) {
                if (((String) reason).startsWith(p)) kind = p;
            }
            out.add(kind);
        }
        return out;
    }

    private static Object sessionView(Object state) {
        if (state == null) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        object(state).forEach((k, v) -> {
            if (k.equals("last_heartbeat")) {
                out.put("last_heartbeat_sha256", sha(v));
            } else if (k.equals("evidence")) {
                out.put("evidence_sha256", list(v).stream().map(HeartbeatVectorsTest::sha).toList());
            } else {
                out.put(k, v);
            }
        });
        return out;
    }

    private static Map<String, Object> lineageView(Map<String, Object> view) {
        Object head = null;
        if (view.get("head") != null) {
            Map<String, Object> h = object(view.get("head"));
            head = map("session", h.get("session"), "key", h.get("key"), "opening_sha256", sha(h.get("opening")));
        }
        Map<String, Object> out = map("head", head, "frozenKeys", view.get("frozenKeys"));
        Object authority = view.get("authority");
        if (authority instanceof List && !list(authority).isEmpty()) out.put("authority", authority);
        return out;
    }

    private static Map<String, Object> passView(Map<String, Object> source, boolean quorum) {
        Map<String, Object> out = new LinkedHashMap<>(source);
        if (out.get("livePass") != null) {
            Map<String, Object> pass = new LinkedHashMap<>(object(out.get("livePass")));
            if (!quorum) pass.remove("id");
            out.put("livePass", pass);
        }
        out.put("reasons", kinds(out.get("reasons")));
        return out;
    }

    private static final class Service {
        private String state;

        Object step(Object now, Object event) {
            Map<String, Object> out = rules("fn", "vitalsStep", "vitals", state, "now", now, "event", event);
            state = (String) out.get("vitals");
            return out.get("answer");
        }
    }

    private static void playVitals(Map<String, Object> c) {
        Map<String, Object> settings = new LinkedHashMap<>(object(c.get("settings")));
        boolean quorum = settings.get("quorumMembers") instanceof List
                && !list(settings.get("quorumMembers")).isEmpty();
        settings.put("agentKeys", c.get("agentKeys"));
        settings.put("revoked", c.get("revoked"));
        List<Object> steps = list(c.get("steps"));
        Map<String, Object> start = map("fn", "vitalsStart", "settings", settings,
                "now", object(steps.get(0)).get("now"), "asText", true);
        if (c.containsKey("journal")) start.put("journal", c.get("journal"));
        Service service = new Service();
        service.state = (String) JsonReader.objectStrict(Heartbeats.rules(GuardNative.write(start))).get("vitals");
        for (int n = 0; n < steps.size(); n++) {
            Map<String, Object> s = object(steps.get(n));
            Object now = s.get("now");
            Map<String, Object> event = object(s.get("event"));
            Map<String, Object> got = new LinkedHashMap<>();
            Map<String, Object> want = new LinkedHashMap<>();
            for (String k : new String[] {"expect", "session", "lineage"}) {
                if (s.containsKey(k)) want.put(k, s.get(k));
            }
            if (want.get("session") != null) {
                // What the reference's own service keeps for job passes.
                Map<String, Object> session = new LinkedHashMap<>(object(want.get("session")));
                for (String k : new String[] {"session_key", "session_mldsa_key", "job_restart_commitment",
                        "job_clean"}) {
                    session.remove(k);
                }
                want.put("session", session);
            }
            if (event.get("type").equals("heartbeat")) {
                Map<String, Object> answer = object(service.step(now, event));
                Map<String, Object> seen = passView(map("ok", answer.get("ok"), "reasons", answer.get("reasons"),
                        "warnings", answer.get("warnings"), "evidence", answer.get("evidenceText"),
                        "equivocation", answer.get("equivocation"), "lineageHead", answer.get("lineageHead"),
                        "livePass", answer.get("livePass")), quorum);
                got.put("expect", seen);
                want.put("expect", passView(object(s.get("expect")), quorum));
                Map<String, Object> body = JsonReader.object((String) event.get("request"));
                if (body.get("subject_did") instanceof String && body.get("session_id") instanceof String) {
                    Object did = body.get("subject_did");
                    got.put("session", sessionView(object(service.step(now,
                            map("type", "session", "did", did, "sessionId", body.get("session_id"))))
                            .get("session")));
                    got.put("lineage", lineageView(object(service.step(now, map("type", "lineage", "did", did)))));
                }
            } else {
                got.put("expect", service.step(now, event));
                if (event.get("type").equals("reset")) {
                    Object did = event.get("did");
                    if (event.get("sessionId") instanceof String) {
                        got.put("session", sessionView(object(service.step(now,
                                map("type", "session", "did", did, "sessionId", event.get("sessionId"))))
                                .get("session")));
                    }
                    got.put("lineage", lineageView(object(service.step(now, map("type", "lineage", "did", did)))));
                }
            }
            assertEquals(want, got, c.get("name") + ", step " + n);
        }
    }

    private static final class Agent {
        private final String seed;
        private String agent;
        private String kept;

        Agent(String seed, String agent) {
            this.seed = seed;
            this.agent = agent;
        }

        Map<String, Object> step(Object... event) {
            return rules("fn", "agentStep", "agent", agent, "event", map(event));
        }

        Map<String, Object> apply(Object... event) {
            Map<String, Object> out = step(event);
            agent = (String) out.get("agent");
            return out;
        }

        // A step that may ask for a signature: the session moves only when it all worked.
        Object signed(boolean good, Object... event) {
            Map<String, Object> out = step(event);
            if (out.get("sign") == null) {
                agent = (String) out.get("agent");
                return null;
            }
            String signature = good
                    ? Heartbeats.ed25519Sign(seed, (String) object(out.get("sign")).get("signingInput"))
                    : Base64.getEncoder().encodeToString(new byte[64]);
            Map<String, Object> done = rules("fn", "agentStep", "agent", out.get("agent"),
                    "event", map("type", "signed", "signature", signature));
            agent = (String) done.get("agent");
            return done.get("request");
        }

        Object build(Object now, String fresh, String reveal, boolean good) {
            return signed(good, "type", "build", "now", now,
                    "commitment", Heartbeats.canaryCommitment(fresh), "reveal", reveal);
        }
    }

    private static String seedB64(Object hex) {
        byte[] out = new byte[((String) hex).length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(((String) hex).substring(2 * i, 2 * i + 2), 16);
        }
        return Base64.getEncoder().encodeToString(out);
    }

    private static void playAgent(Map<String, Object> keys, Map<String, Object> c) {
        Map<String, Object> spec = object(c.get("agent"));
        Map<String, Object> key = object(keys.get(spec.get("key")));
        Map<String, Object> start = map("fn", "agentStart", "did", spec.get("did"),
                "publicKey", key.get("publicKey"), "sessionId", spec.get("sessionId"),
                "audience", spec.get("audience"), "earlierReveals", spec.get("earlierReveals"),
                "predecessor", spec.get("predecessor"), "authorityState", spec.get("authorityState"),
                "asText", true, "postQuantum", false);
        Object store = c.get("lineageStore");
        if ("create".equals(store)) start.put("lineage", map("file", null, "create", true));
        if ("missing".equals(store)) start.put("lineage", map("file", null, "create", false));
        if ("file".equals(store)) {
            start.put("lineage", map("file", c.get("lineageFileAtStart"), "create", false));
        }
        Agent host = new Agent(seedB64(key.get("seed")),
                (String) JsonReader.objectStrict(Heartbeats.rules(GuardNative.write(start))).get("agent"));
        List<Object> secrets = list(c.get("secrets"));
        int used = 0;
        List<Object> steps = list(c.get("steps"));
        for (int n = 0; n < steps.size(); n++) {
            Map<String, Object> s = object(steps.get(n));
            String what = (String) s.get("do");
            if (what.equals("record")) {
                host.apply("type", "record", "actions", s.get("actions"), "calls", s.get("calls"), "now", s.get("now"));
                continue;
            }
            Object result;
            try {
                switch (what) {
                    case "build": {
                        String fresh = (String) secrets.get(used++);
                        Object request = host.build(s.get("now"), fresh, host.kept, true);
                        host.kept = fresh;
                        result = map("request", request);
                        break;
                    }
                    case "buildFails": {
                        String fresh = (String) secrets.get(used++);
                        boolean failed = false;
                        try {
                            host.build(s.get("now"), fresh, host.kept, false);
                        } catch (AgentIdentity.AgentIdentityException e) {
                            failed = true;
                        }
                        result = map("error", failed);
                        break;
                    }
                    case "resend":
                    case "openingResend":
                        result = map("request", host.signed(true, "type", what, "now", s.get("now")));
                        break;
                    case "newSession": {
                        Map<String, Object> event = map("type", "newSession", "sessionId", s.get("sessionId"));
                        if (s.containsKey("follow")) event.put("follow", s.get("follow"));
                        Map<String, Object> out = rules("fn", "agentStep", "agent", host.agent, "event", event);
                        host.agent = (String) out.get("agent");
                        host.kept = null;
                        result = map("sessionId", out.get("sessionId"));
                        break;
                    }
                    case "follow":
                    case "confirm":
                        host.apply("type", what, "sessionId", s.get("sessionId"));
                        result = map("error", false);
                        break;
                    case "dropAudience":
                    case "adoptAudience":
                        result = map("changed",
                                host.apply("type", what, "audience", s.get("audience")).get("changed"));
                        break;
                    case "authorityState":
                        host.apply("type", "authorityState", "state", s.get("state"));
                        result = map("error", false);
                        break;
                    default:
                        throw new AssertionError("unknown step " + what);
                }
            } catch (AgentIdentity.AgentIdentityException e) {
                result = map("error", true, "message", e.getMessage());
            }
            Map<String, Object> view = JsonReader.objectStrict(host.agent);
            Map<String, Object> got = map("expect", result, "intervalIndex", view.get("intervalIndex"));
            if (store instanceof String) {
                got.put("lineageFile", JsonReader.member(view.get("lineage"), "text"));
            }
            Map<String, Object> want = new LinkedHashMap<>();
            for (String k : new String[] {"expect", "lineageFile", "intervalIndex"}) {
                if (s.containsKey(k)) want.put(k, s.get(k));
            }
            assertEquals(want, got, c.get("name") + ", step " + n + " (" + what + ")");
        }
        assertEquals(secrets.size(), used, (String) c.get("name"));
    }

    @TestFactory
    List<DynamicTest> vitalsVectors() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (String file : new String[] {"vector.json", "both-signatures.json", "random.json"}) {
            for (Object c : list(load("heartbeat-vitals", file).get("cases"))) {
                tests.add(DynamicTest.dynamicTest(file + ": " + object(c).get("name"), () -> playVitals(object(c))));
            }
        }
        return tests;
    }

    @TestFactory
    List<DynamicTest> agentVectors() throws IOException {
        Map<String, Object> vector = load("heartbeat-agent", "vector.json");
        Map<String, Object> keys = object(vector.get("keys"));
        List<DynamicTest> tests = new ArrayList<>();
        for (Object c : list(vector.get("cases"))) {
            tests.add(DynamicTest.dynamicTest((String) object(c).get("name"), () -> playAgent(keys, object(c))));
        }
        return tests;
    }
}
