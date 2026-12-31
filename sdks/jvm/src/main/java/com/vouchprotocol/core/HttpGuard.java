package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Checks an HTTP request before its handler runs (new in 5.1.0).
 *
 * <pre>
 * HttpGuard http = new HttpGuard(gate);
 * HttpDecision d = http.check(call, new HttpRoute("charge").amount("body:total"));
 * if (!d.allowed()) respond(d.status(), d.contentType(), d.body());
 * </pre>
 *
 * The request is read by the core, the same way in every language: the host, the path, the query and the body are
 * checked, and what your router could read another way is refused.
 */
public final class HttpGuard {
    private static final Logger LOGGER = Logger.getLogger("vouch.guard");
    private static final Set<String> ADVISED = ConcurrentHashMap.newKeySet();

    private final Guard guard;

    public HttpGuard(Guard guard) {
        this.guard = Objects.requireNonNull(guard, "guard");
    }

    /** Whether {@code call} may run on {@code route}. What goes wrong is a refusal. */
    public HttpDecision check(HttpCall call, HttpRoute route) {
        Objects.requireNonNull(call, "call");
        Objects.requireNonNull(route, "route");
        byte[][] read = {null};
        boolean[] looked = {false};
        GuardNative.Core[] used = {null};
        int query = call.target.indexOf('?');
        String logResource = call.method + " " + (query < 0 ? call.target : call.target.substring(0, query));
        Decision decision = guard.checkHttp(route.action, logResource, call.peerCertificate, (policy, core) -> {
            used[0] = core;
            Object body = "unread";
            for (int round = 0; round < 2; round++) {
                Map<String, Object> asked = GuardNative.ask(core::guardRules, request(policy, call, route, body));
                if (!"body".equals(asked.get("next"))) {
                    for (Object advice : (List<?>) asked.getOrDefault("advice", Collections.emptyList())) {
                        if (ADVISED.size() < 1000 && ADVISED.add(String.valueOf(advice))) {
                            LOGGER.log(Level.WARNING, "Vouch Protocol: {0}", advice);
                        }
                    }
                    looked[0] = Boolean.TRUE.equals(asked.get("lookedInBody"));
                    return asked;
                }
                int limit = ((Number) asked.get("limit")).intValue();
                byte[] got = call.body == null ? null : call.body.read(limit);
                if (got == null) {
                    body = call.body == null ? "gone" : "failed";
                } else if (got.length > limit) {
                    body = "tooLarge";
                } else {
                    read[0] = got;
                    body = Collections.singletonMap("b64", Base64.getEncoder().encodeToString(got));
                }
            }
            throw new IllegalStateException("the core asked for the body twice");
        });
        if (decision.allowed()) {
            return new HttpDecision(decision, 200, "", "", read[0], looked[0]);
        }
        try {
            Map<String, Object> said = new LinkedHashMap<>();
            said.put("reason", decision.reason());
            said.put("detail", decision.detail());
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "httpAnswer");
            request.put("decision", said);
            request.put("action", route.action);
            Map<String, Object> answer = GuardNative.ask(used[0]::guardRules, request);
            return new HttpDecision(decision, ((Number) answer.get("status")).intValue(),
                    (String) answer.get("contentType"), (String) answer.get("body"), read[0], looked[0]);
        } catch (Exception e) {
            return new HttpDecision(decision, 403, "application/json", "{\"error\":\"refused\"}", read[0],
                    looked[0]);
        }
    }

    private static Map<String, Object> request(String policy, HttpCall call, HttpRoute route, Object body) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("method", call.method);
        request.put("scheme", call.scheme);
        request.put("target", call.target);
        request.put("routePath", call.routePath);
        request.put("headers", new ArrayList<>(call.headers));
        Map<String, Object> server = null;
        if (call.serverHost != null) {
            server = new LinkedHashMap<>();
            server.put("host", call.serverHost);
            server.put("port", call.serverPort);
        }
        request.put("server", server);
        request.put("body", body);
        Map<String, Object> asked = new LinkedHashMap<>();
        asked.put("resource", route.resource);
        asked.put("params", route.params);
        asked.put("bindBody", route.bindBody);
        asked.put("amount", route.amount);
        asked.put("bodyHasNoAmount", route.bodyHasNoAmount);
        asked.put("bodyCredential", route.bodyCredential);
        asked.put("amountLine", ".amount(\"{}\")");
        asked.put("overPath", route.pathOnly ? Collections.emptyList() : Arrays.asList("form", "query"));
        asked.put("header", route.header);
        asked.put("livePassHeader", route.livePassHeader);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("fn", "httpCall");
        out.put("policy", policy);
        out.put("action", route.action);
        out.put("request", request);
        out.put("route", asked);
        return out;
    }
}
