package com.vouchprotocol.core;

import static com.vouchprotocol.core.GuardTest.list;
import static com.vouchprotocol.core.GuardTest.vectors;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The shared cases in test-vectors/http-call, played through HttpGuard. */
class HttpGuardTest {

    private static HttpGuard gate(String did, List<?> allow, Object target, Object maxBytes) {
        List<Object> allowed = new ArrayList<>();
        for (Object resource : allow) {
            allowed.add(map("action", "*", "resource", resource));
        }
        Map<String, Object> policy = map("version", 1, "target", target,
                "trust", map("issuers", Collections.singletonList(did)),
                "rules", Collections.singletonList(map("did", did, "allow", allowed)),
                "checks", map("revocation", false),
                "credential", map("maxBytes", maxBytes));
        return new HttpGuard(new Guard(Policy.fromJson(GuardNative.write(policy)),
                new Guard.Options().replayStore(new MemoryReplayStore()).log((line, decision) -> { })));
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    private static Map<String, Object> object(Object value) {
        return GuardNative.object(value);
    }

    @Test
    void theSharedCasesGiveTheSameAnswers() throws Exception {
        Map<String, Object> vector = vectors("http-call/vector.json");
        String action = (String) vector.get("action");
        String target = (String) vector.get("target");
        List<Map<String, Object>> cases = list(vector.get("cases"));
        assertTrue(cases.size() >= 60);
        for (Map<String, Object> c : cases) {
            String name = (String) c.get("name");
            AgentIdentity agent = AgentIdentity.create(null);
            String credential = agent.sign(action, target, (String) c.get("sign"));
            Map<String, Object> request = object(c.get("request"));
            Map<String, Object> routeOf = object(c.get("route"));
            Map<String, Object> want = object(c.get("expect"));

            HttpCall call = new HttpCall((String) request.get("method"), (String) request.get("scheme"),
                    (String) request.get("target"));
            for (Object line : (List<?>) request.get("headers")) {
                List<?> pair = (List<?>) line;
                call.header((String) pair.get(0), (String) pair.get(1));
            }
            int copies = "header".equals(c.get("credential")) ? 1 : "twice".equals(c.get("credential")) ? 2 : 0;
            for (int i = 0; i < copies; i++) {
                call.header("Vouch-Credential", credential);
            }
            Map<String, Object> server = object(request.get("server"));
            call.server((String) server.get("host"), ((Number) server.get("port")).intValue());
            String text = (String) request.get("body");
            byte[] body = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
            call.body(max -> Arrays.copyOf(body, Math.min(body.length, max + 1)));

            HttpRoute route = new HttpRoute(action).resource((String) routeOf.get("resource"))
                    .bindBody((Boolean) routeOf.get("bindBody"));
            object(routeOf.get("params")).forEach((k, v) -> route.param(k, (String) v));

            HttpDecision got = gate(agent.did(), (List<?>) c.get("allow"), target, vector.get("maxBytes"))
                    .check(call, route);
            String told = name + ": " + got.decision().reason() + " " + got.decision().detail();
            assertEquals(want.get("allowed"), got.allowed(), told);
            if (!got.allowed()) {
                assertEquals(want.get("reason"), got.decision().reason(), name);
                assertEquals(want.get("detail"), got.decision().detail(), name);
                assertEquals(((Number) want.get("status")).intValue(), got.status(), name);
                assertTrue(got.body().startsWith("{\"error\":\"refused\",\"reason\":"), name);
            }
        }
    }

    @Test
    void anAmountIsReadFromTheBody() {
        AgentIdentity agent = AgentIdentity.create(null);
        byte[] body = "{\"total\":5}".getBytes(StandardCharsets.UTF_8);
        HttpCall call = new HttpCall("POST", "https", "/charge").header("Host", "api.example").body(max -> body);
        HttpDecision d = gate(agent.did(), Collections.singletonList("**"), "api", 4096)
                .check(call, new HttpRoute("charge").amount("total"));
        assertEquals(401, d.status());
        assertArrayEquals(body, d.requestBody());
    }

    @Test
    void aPostWithNoBodyReaderIsRefused() {
        AgentIdentity agent = AgentIdentity.create(null);
        HttpCall call = new HttpCall("POST", "https", "/items").header("Host", "api.example");
        HttpDecision d = gate(agent.did(), Collections.singletonList("**"), "api", 4096)
                .check(call, new HttpRoute("call"));
        assertEquals(false, d.allowed());
        assertEquals("the request's body did not reach the guard", d.decision().detail());
    }
}
