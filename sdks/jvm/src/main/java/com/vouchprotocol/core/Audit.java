package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Where a {@link Guard} records each decision, set in code (new in 5.0.0).
 * It wins over the policy's {@code "audit"}.
 *
 * <p>By default a guard writes one entry for each decision, allowed or
 * refused, to {@code vouch-audit.jsonl} next to the policy file (the working
 * directory for rules written in code), before its answer goes back. An entry
 * never holds the call's arguments or a secret. Read it with
 * {@code vouch history <DID>}.
 *
 * <pre>
 *   new Guard(policy, new Guard.Options().audit(Audit.off()));
 *   new Guard(policy, new Guard.Options().audit(Audit.file("logs/audit.jsonl").required()));
 * </pre>
 */
public final class Audit {

    private final boolean off;
    private final String file;
    private final boolean required;

    private Audit(boolean off, String file, boolean required) {
        this.off = off;
        this.file = file;
        this.required = required;
    }

    /**
     * Record nothing.
     *
     * @return the setting
     */
    public static Audit off() {
        return new Audit(true, null, false);
    }

    /**
     * Record in this file. A path that is not whole is read from the policy
     * file's folder. A guard whose named file cannot be written does not start.
     *
     * @param path the trail's file
     * @return the setting
     */
    public static Audit file(String path) {
        return new Audit(false, Objects.requireNonNull(path, "path"), false);
    }

    /**
     * Record in the usual place: {@code vouch-audit.jsonl} next to the policy
     * file. Add {@link #required()} to refuse calls that are not recorded.
     *
     * @return the setting
     */
    public static Audit defaultPlace() {
        return new Audit(false, null, false);
    }

    /**
     * Refuse a call whose entry could not be written ({@code audit not written}).
     *
     * @return the same setting, and required
     */
    public Audit required() {
        return new Audit(false, file, true);
    }

    /** The setting as the core reads it: false, or {@code {"file"?, "required"?}}. */
    Object given() {
        if (off) {
            return Boolean.FALSE;
        }
        Map<String, Object> given = new LinkedHashMap<>();
        if (file != null) given.put("file", file);
        if (required) given.put("required", true);
        return given;
    }
}
