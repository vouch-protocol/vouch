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
    boolean bodyHasNoAmount;
    boolean bodyCredential;
    boolean pathOnly;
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
     * What the request spends. {@code total} is the path parameter you gave with {@link #param}, or else a member
     * of the JSON body, or a query parameter on a GET. To say the place yourself, write {@code path:total},
     * {@code body:total} or {@code query:total}. For the query, the handler reads the query itself, and not
     * {@code getParameter}, which looks into a form too.
     *
     * @throws IllegalArgumentException when this is no name
     */
    public HttpRoute amount(String name) {
        check("amount", name);
        amount = name;
        return this;
    }

    /**
     * Whether the handler never takes the amount from the body. Set it on a route with its amount in the URL that
     * takes a body the guard cannot look into, such as an upload. Such a body is refused otherwise. A plain
     * name is then a path parameter only. With {@code body:total} it changes nothing.
     */
    public HttpRoute bodyHasNoAmount(boolean none) {
        bodyHasNoAmount = none;
        return this;
    }

    /**
     * Whether a route with a {@link #resource} of its own, or with {@link #bindBody} off, takes a credential from the
     * JSON body too, as any other route does. The guard then reads every body to its end, and refuses one that is not
     * plain JSON or is over the limit, a body sent with a GET, and a request that uses both places (new in 5.1.0).
     */
    public HttpRoute bodyCredential(boolean take) {
        bodyCredential = take;
        return this;
    }

    /**
     * Whether the handler takes its path parameters from the path alone, with {@code @PathVariable} in Spring. When
     * Spring fills an object from a request, a query or form field comes before the path parameter of the same name.
     * So the guard reads the fields of a query, a form or an upload, and refuses one where a field named in
     * {@link #resource} has another value than the path, or where it cannot read a field's name. A photo or another
     * file is fine. The whole upload has to fit in the policy's {@code credential.maxBytes}. Set this when the handler
     * reads only the path: the guard then does not look into them for this.
     */
    public HttpRoute pathOnly(boolean only) {
        pathOnly = only;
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
