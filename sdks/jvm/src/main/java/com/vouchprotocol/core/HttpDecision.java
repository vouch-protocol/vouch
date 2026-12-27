package com.vouchprotocol.core;

/** The answer on one request (new in the next release). */
public final class HttpDecision {
    private final Decision decision;
    private final int status;
    private final String contentType;
    private final String body;
    private final byte[] requestBody;

    HttpDecision(Decision decision, int status, String contentType, String body, byte[] requestBody) {
        this.decision = decision;
        this.status = status;
        this.contentType = contentType;
        this.body = body;
        this.requestBody = requestBody;
    }

    /** Whether the handler may run. */
    public boolean allowed() {
        return decision.allowed();
    }

    /** The guard's answer. */
    public Decision decision() {
        return decision;
    }

    /** 200 when allowed, else 401, 403, 413 or 503. */
    public int status() {
        return status;
    }

    /** The type of {@link #body()}. Empty when allowed. */
    public String contentType() {
        return contentType;
    }

    /** The refusal to send back, as JSON text. Empty when allowed. */
    public String body() {
        return body;
    }

    /** The bytes that were checked, when the guard read the body, else null. Give these to the handler. */
    public byte[] requestBody() {
        return requestBody == null ? null : requestBody.clone();
    }
}
