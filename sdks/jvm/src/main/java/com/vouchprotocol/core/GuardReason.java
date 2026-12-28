package com.vouchprotocol.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Every reason a guard gives for a refusal, the same words in every language. */
public final class GuardReason {

    private GuardReason() {}

    /** The call came with no credential. */
    public static final String NO_CREDENTIAL = "no credential";
    /** What came is no credential. */
    public static final String NOT_READABLE = "credential not readable";
    /** The request's body is larger than the server reads. */
    public static final String BODY_TOO_LARGE = "request body too large";
    /** The policy does not trust who signed it. */
    public static final String UNTRUSTED_ISSUER = "untrusted issuer";
    /** Its signature, chain or dates did not check out. */
    public static final String DID_NOT_VERIFY = "credential did not verify";
    /** It is for another call. */
    public static final String MISMATCH = "credential does not match request";
    /** It was accepted before. */
    public static final String ALREADY_USED = "credential already used";
    /** It was revoked. */
    public static final String REVOKED = "credential revoked";
    /** It is suspended. */
    public static final String SUSPENDED = "credential suspended";
    /** Nobody could say whether it was revoked. */
    public static final String STATUS_UNAVAILABLE = "revocation status unavailable";
    /** A grant it is under was revoked. */
    public static final String GRANT_REVOKED = "grant revoked";
    /** A grant it is under is suspended. */
    public static final String GRANT_SUSPENDED = "grant suspended";
    /** Nobody could say whether a grant it is under was revoked. */
    public static final String GRANT_STATUS_UNAVAILABLE = "grant status unavailable";
    /** The server does not guard this tool. */
    public static final String NOT_PROTECTED = "tool is not protected";
    /** The server is checking too many credentials. */
    public static final String BUSY = "too many credential checks in progress";
    /** The server is checking too many credentials of this issuer. */
    public static final String BUSY_ISSUER = "too many credential checks in progress for this issuer";
    /** The tier needs a live session, and there is none. */
    public static final String NO_SESSION = "no live session";
    /** The session's trust has fallen too low for the tier. */
    public static final String LOW_TRUST = "trust below threshold";
    /** The caller's authority is not fresh enough for the tier. */
    public static final String AUTHORITY_NOT_FRESH = "authority not fresh";
    /** The intent was sealed too long ago for the tier. */
    public static final String INTENT_NOT_FRESH = "intent not fresh";
    /** The rules say nothing about this caller. */
    public static final String UNKNOWN_DID = "unknown did";
    /** No rule allows this action on this target. */
    public static final String NO_MATCHING_RULE = "no matching rule";
    /** No rule for this action covers this resource. */
    public static final String RESOURCE_OUTSIDE_SCOPE = "resource outside scope";
    /** The resource is not one the rules can read. */
    public static final String INVALID_RESOURCE = "invalid resource";
    /** The rules cannot be read. */
    public static final String MALFORMED_RULES = "malformed rules";
    /** The policy requires an entry in the audit trail for every call, and this one could not be written. */
    public static final String AUDIT_NOT_WRITTEN = "audit not written";

    /** All of them. */
    public static final List<String> ALL = Collections.unmodifiableList(Arrays.asList(
            NO_CREDENTIAL, NOT_READABLE, BODY_TOO_LARGE, UNTRUSTED_ISSUER, DID_NOT_VERIFY, MISMATCH,
            ALREADY_USED, REVOKED, SUSPENDED, STATUS_UNAVAILABLE, GRANT_REVOKED, GRANT_SUSPENDED,
            GRANT_STATUS_UNAVAILABLE, NOT_PROTECTED, BUSY, BUSY_ISSUER, NO_SESSION, LOW_TRUST,
            AUTHORITY_NOT_FRESH, INTENT_NOT_FRESH, UNKNOWN_DID, NO_MATCHING_RULE, RESOURCE_OUTSIDE_SCOPE,
            INVALID_RESOURCE, MALFORMED_RULES, AUDIT_NOT_WRITTEN));
}
