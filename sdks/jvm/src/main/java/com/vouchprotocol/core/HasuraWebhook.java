package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The auth webhook Hasura GraphQL Engine calls for each request. Serve
 * {@link #authenticate} with the server of your choice.
 */
public final class HasuraWebhook {

    /** What the webhook answers a request with. */
    public static final class Response {
        private final boolean allowed;
        private final int status;
        private final String body;

        private Response(boolean allowed, int status, String body) {
            this.allowed = allowed;
            this.status = status;
            this.body = body;
        }

        /**
         * Whether the guard allowed the request.
         *
         * @return true when it did
         */
        public boolean allowed() {
            return allowed;
        }

        /**
         * The HTTP status.
         *
         * @return 200 or 401
         */
        public int status() {
            return status;
        }

        /**
         * The JSON body: the session variables, or {@code {"error": reason}}.
         *
         * @return the body
         */
        public String body() {
            return body;
        }
    }

    private final Guard guard;
    private final String resource;
    private final Map<String, Object> roles;
    private final String header;

    /**
     * A webhook.
     *
     * @param guard the guard that decides
     * @param resource the GraphQL endpoint URL the agents sign for
     * @param rolesJson which signer has which Hasura role: {@code {"didRoles", "orgRoles", "orgPrefixRoles",
     *     "defaultRole", "delegatedRole"}}, or null
     * @throws IllegalArgumentException when the resource, the policy or the roles cannot be used
     */
    public HasuraWebhook(Guard guard, String resource, String rolesJson) {
        this(Objects.requireNonNull(guard, "guard"), resource,
                rolesJson == null ? null : JsonReader.objectStrict(rolesJson), null);
        if (resource == null || resource.isEmpty()) {
            throw new IllegalArgumentException("HasuraWebhook needs resource: the GraphQL endpoint URL agents sign for");
        }
        if (guard.target() == null || guard.target().isEmpty()) {
            throw new IllegalArgumentException("the policy has no target, the name callers sign for");
        }
        // Roles that cannot be read are found now, not at the first request.
        Map<String, Object> decision = new LinkedHashMap<>();
        decision.put("allowed", false);
        decision.put("reason", null);
        session(decision);
    }

    private HasuraWebhook(Guard guard, String resource, Map<String, Object> roles, String header) {
        this.guard = guard;
        this.resource = resource;
        this.roles = roles;
        this.header = header;
    }

    /**
     * The request header that carries the credential, when it is not {@code Vouch-Credential}.
     *
     * @param name the header
     * @return a webhook that reads it
     */
    public HasuraWebhook header(String name) {
        return new HasuraWebhook(guard, resource, roles, Objects.requireNonNull(name, "name"));
    }

    /**
     * Decide one request.
     *
     * @param headers each header's name and all its values, as a Java HTTP server gives them
     * @return what to answer
     */
    public Response authenticate(Map<String, ? extends List<String>> headers) {
        List<String[]> lines = new ArrayList<>();
        headers.forEach((name, values) -> {
            if (name != null && values != null) {
                for (String value : values) {
                    lines.add(new String[] {name, value});
                }
            }
        });
        return authenticate(lines);
    }

    /**
     * Decide one request from its header lines.
     *
     * @param lines one {@code {name, value}} for each line
     * @return what to answer
     */
    public Response authenticate(List<String[]> lines) {
        try {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "hasuraCall");
            List<Object> pairs = new ArrayList<>();
            for (String[] line : lines) {
                pairs.add(List.of(line));
            }
            request.put("headers", pairs);
            request.put("resource", resource);
            // The DIDs that have a role here: the guard then takes no key for one
            // of them that only a grant further down names.
            request.put("roles", roles);
            if (header != null) {
                request.put("header", header);
            }
            Map<String, Object> asked = GuardNative.ask(guard.core()::guardRules, request);
            Decision decision = guard.checkHasura((String) asked.get("credential"),
                    GuardNative.object(asked.get("call")));
            Map<String, Object> said = new LinkedHashMap<>();
            said.put("allowed", decision.allowed());
            said.put("reason", decision.reason());
            said.put("passport", decision.passport());
            Map<String, Object> answer = session(said);
            boolean allowed = decision.allowed() && Boolean.TRUE.equals(answer.get("allowed"));
            if (allowed != decision.allowed()) {
                return refused();
            }
            return new Response(allowed, ((Number) answer.get("status")).intValue(),
                    Objects.requireNonNull((String) answer.get("body")));
        } catch (RuntimeException | LinkageError e) {
            return refused();
        }
    }

    private Map<String, Object> session(Map<String, Object> decision) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "hasuraSession");
        request.put("decision", decision);
        request.put("roles", roles);
        return GuardNative.ask(guard.core()::guardRules, request);
    }

    private static Response refused() {
        return new Response(false, 401, GuardNative.write(Map.of("error", GuardReason.DID_NOT_VERIFY)));
    }
}
