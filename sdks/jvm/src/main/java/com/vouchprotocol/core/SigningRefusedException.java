package com.vouchprotocol.core;

/** A function that was not run, because its call could not be signed. */
public final class SigningRefusedException extends RuntimeException {
    SigningRefusedException(String message) {
        super(message);
    }

    /** What to do next, or null. */
    public String help() {
        return Vouch.helpFor(getMessage(), null);
    }
}
