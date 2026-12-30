package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A {@link Guard}'s answer for one call. Run the call only when
 * {@link #allowed()} is true.
 */
public final class Decision {

    private final boolean allowed;
    private final String reason;
    private final String detail;
    private final String help;
    private final String code;
    private final String note;
    private final String issuer;
    private final String ruleId;
    private final String tier;
    private final String log;
    private final Map<String, Object> passport;
    private final Map<String, Object> arguments;

    /**
     * Reads one decision of the core. This is the only place that sets
     * {@code allowed}, and only a true in the answer makes it true.
     *
     * @param answer the decision, a JSON object
     * @param arguments the arguments that were checked, or null when there are none
     * @throws IllegalArgumentException when it is not a decision
     */
    Decision(Object answer, Map<String, Object> arguments) {
        Map<String, Object> d = GuardNative.object(answer);
        if (!(d.get("allowed") instanceof Boolean)) {
            throw new IllegalArgumentException("the decision does not say whether the call is allowed");
        }
        this.allowed = Boolean.TRUE.equals(d.get("allowed"));
        this.reason = text(d, "reason");
        this.detail = text(d, "detail");
        this.help = text(d, "help");
        this.code = text(d, "code");
        this.note = text(d, "note");
        this.issuer = text(d, "issuer");
        this.ruleId = text(d, "ruleId");
        this.tier = text(d, "tier");
        this.log = d.get("log") == null ? (allowed ? "ALLOW" : "DENY   " + reason) : text(d, "log");
        this.passport = d.get("passport") == null ? null : new PassportMap(GuardNative.object(d.get("passport")));
        this.arguments = allowed ? arguments : null;
        if (allowed == (reason != null)) {
            throw new IllegalArgumentException("the decision contradicts itself");
        }
    }

    private static String text(Map<String, Object> d, String name) {
        Object value = d.get(name);
        if (value != null && !(value instanceof String)) {
            throw new IllegalArgumentException("the decision's " + name + " is not text");
        }
        return (String) value;
    }

    /** A refusal of this SDK's own, for a check that could not be finished. */
    static Decision unfinished(String note, String action) {
        String reason = GuardReason.DID_NOT_VERIFY;
        String detail = "signature, issuer binding, or validity window failed";
        String help;
        try {
            help = Vouch.helpFor(reason, detail);
        } catch (RuntimeException | LinkageError e) {
            help = null; // no library, so no help either
        }
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("allowed", false);
        d.put("reason", reason);
        d.put("detail", detail);
        d.put("help", help);
        d.put("note", printable(note));
        d.put("log", "DENY   -  " + printable(action) + "  -  " + reason + " (" + detail + ") [" + printable(note) + "]");
        return new Decision(d, null);
    }

    /** A refusal that a rule beside the guard's worded, with the issuer and passport the guard verified. */
    static Decision refused(String reason, String detail, String note, String action, Decision verified) {
        String issuer = verified == null ? null : verified.issuer;
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("allowed", false);
        d.put("reason", reason);
        d.put("detail", detail);
        d.put("help", Vouch.helpFor(reason, detail));
        d.put("code", Vouch.codeFor(reason, detail));
        d.put("note", note == null ? null : printable(note));
        d.put("issuer", issuer);
        d.put("passport", verified == null ? null : verified.passport());
        d.put("log", "DENY   " + printable(issuer) + "  " + printable(action) + "  -  " + reason
                + (detail == null ? "" : " (" + detail + ")") + (note == null ? "" : " [" + printable(note) + "]"));
        return new Decision(d, null);
    }

    /** The note of that refusal, the same in every language. */
    static final String AUDIT_NOTE = "audit_not_written";

    /** The refusal when the policy requires an entry in the audit trail and it could not be written. */
    static Decision auditNotWritten(Decision was) {
        String reason = GuardReason.AUDIT_NOT_WRITTEN;
        String help;
        try {
            help = Vouch.helpFor(reason, null);
        } catch (RuntimeException | LinkageError e) {
            help = null; // no library, so no help either
        }
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("allowed", false);
        d.put("reason", reason);
        d.put("help", help);
        d.put("note", AUDIT_NOTE);
        d.put("issuer", was == null ? null : was.issuer);
        d.put("tier", was == null ? null : was.tier);
        d.put("log", "DENY   -  -  -  " + reason + " [" + AUDIT_NOTE + "]");
        return new Decision(d, null);
    }

    /** Text that stays on one short line of a log, or a stand-in for it. */
    static String printable(String text) {
        if (text == null) {
            return "-";
        }
        if (text.length() > 160 || !JsonReader.wholeText(text)) {
            return "<unprintable>";
        }
        for (int i = 0; i < text.length(); i++) {
            switch (Character.getType(text.charAt(i))) {
                case Character.CONTROL:
                case Character.FORMAT:
                case Character.LINE_SEPARATOR:
                case Character.PARAGRAPH_SEPARATOR:
                case Character.UNASSIGNED:
                case Character.PRIVATE_USE:
                    return "<unprintable>";
                default:
            }
        }
        return text;
    }

    /**
     * Whether the call may run.
     *
     * @return true only when every check passed
     */
    public boolean allowed() {
        return allowed;
    }

    /**
     * Why the call was refused.
     *
     * @return one of the texts in {@link GuardReason}, or null when the call is allowed
     */
    public String reason() {
        return reason;
    }

    /**
     * More about the reason. It can quote a short part of the credential.
     *
     * @return the detail, or null when there is none
     */
    public String detail() {
        return detail;
    }

    /**
     * What the caller can do next, in one or two plain sentences. It is fixed
     * text and never repeats what the caller sent, so it can go back to them.
     *
     * @return the help, or null when the call is allowed or there is none
     */
    public String help() {
        return help;
    }

    /**
     * The fixed code for the refusal.
     *
     * @return the code, or null when there is none for this reason
     */
    public String code() {
        return code;
    }

    /**
     * A note for this server's own log. Do not send it to the caller.
     *
     * @return the note, or null when there is none
     */
    public String note() {
        return note;
    }

    /**
     * Who signed the credential, or who it says signed it when the call was refused.
     *
     * @return the DID, or null when the credential names none
     */
    public String issuer() {
        return issuer;
    }

    /**
     * The id of the rule that allowed the call.
     *
     * @return the id, or null when the rule has none
     */
    public String ruleId() {
        return ruleId;
    }

    /**
     * The tier whose freshness checks the call was held to.
     *
     * @return {@code routine}, {@code sensitive} or {@code critical}, or null when the check ended before them
     */
    public String tier() {
        return tier;
    }

    /**
     * What the verified credential says: its issuer, intent, dates and chain.
     * The map cannot be changed. Asking it for {@code "iss"}, the old name of
     * {@code "issuer"}, throws, so old code fails loudly instead of reading null.
     *
     * @return the values, or null when the credential did not verify
     */
    public Map<String, Object> passport() {
        return passport;
    }

    /**
     * The arguments that {@link Guard#checkToolCall} checked. Give these to the
     * tool, and not the ones the request came with.
     *
     * @return the arguments, or null when the call was refused or was no tool call
     */
    public Map<String, Object> arguments() {
        return arguments;
    }

    /** The line for the log. */
    String log() {
        return log;
    }

    @Override
    public String toString() {
        return allowed ? "Decision[allowed]" : "Decision[refused: " + reason + "]";
    }
}
