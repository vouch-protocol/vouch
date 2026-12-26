package com.vouchprotocol.core;

/** A call to a guarded MCP server that was not sent, so the server never saw it. */
public final class CallNotSentException extends RuntimeException {
    CallNotSentException(String message) {
        super(message);
    }

    /** What to do next, or null. */
    public String help() {
        return Vouch.helpFor(getMessage(), null);
    }
}
