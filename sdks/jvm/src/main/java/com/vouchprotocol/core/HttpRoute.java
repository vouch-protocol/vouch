package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** What one route asks of a request (new in 5.1.0). */
public final class HttpRoute {
    final String action;
    final Map<String, String> params = new LinkedHashMap<>();
    String resource;
    String amount;
    boolean bindBody = true;
    String header = "Vouch-Credential";
    String livePassHeader = "Vouch-Live-Pass";

    /** @param action what a credential must name */
    public HttpRoute(String action) {
        this.action = Objects.requireNonNull(action, "action");
    }

    /**
     * What the route acts on, such as {@code reports} or {@code reports/{name}}. Leave it out to bind the method, the
     * URL and, for a method that carries one, the body.
     *
     * @throws IllegalArgumentException when the template could not work, such as {@code files/{path...}}
     */
    public HttpRoute resource(String template) {
        check("resource", template);
        resource = template;
        return this;
    }

    /** One of the route's path parameters. */
    public HttpRoute param(String name, String value) {
        params.put(Objects.requireNonNull(name, "name"), Objects.requireNonNull(value, "value"));
        return this;
    }

    /** Whether the default resource binds the body. */
    public HttpRoute bindBody(boolean bind) {
        bindBody = bind;
        return this;
    }

    /**
     * What the request spends: a path parameter, or else a member of the JSON body, by its name. Write
     * {@code query:name} for one in the query. The handler then reads the query itself, and not
     * {@code getParameter}, which looks into a form too.
     *
     * @throws IllegalArgumentException when this is no name
     */
    public HttpRoute amount(String name) {
        check("amount", name);
        amount = name;
        return this;
    }

    private static void check(String member, String value) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "httpRoute");
        request.put(member, value);
        Object problem = GuardNative.ask(GuardNative.CORE::guardRules, request).get("problem");
        if (problem != null) {
            throw new IllegalArgumentException((String) problem);
        }
    }

    /** The header that carries the credential. */
    public HttpRoute header(String name) {
        header = Objects.requireNonNull(name, "name");
        return this;
    }

    /** The header that carries a LivePass. */
    public HttpRoute livePassHeader(String name) {
        livePassHeader = Objects.requireNonNull(name, "name");
        return this;
    }
}
