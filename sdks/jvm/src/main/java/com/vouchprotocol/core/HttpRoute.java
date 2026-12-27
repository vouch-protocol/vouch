package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** What one route asks of a request (new in the next release). */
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
     */
    public HttpRoute resource(String template) {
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

    /** What the request spends: a path parameter, a member of the JSON body, a query parameter, or {@code query:name}. */
    public HttpRoute amount(String name) {
        amount = name;
        return this;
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
