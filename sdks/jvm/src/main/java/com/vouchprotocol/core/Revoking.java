package com.vouchprotocol.core;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Stopping an agent, or one grant, at a server from a script that has no
 * guard, and letting it in again (new in 4.5.0). A guard does the same with
 * {@link Guard#revoke}, {@link Guard#unrevoke} and {@link Guard#revoked}.
 *
 * <pre>{@code
 *   RevokeResult done = Revoking.revoke("did:key:z6Mk...", "vouch-policy.json");
 *   System.out.println(done.message());
 *   Revoking.unrevoke("did:key:z6Mk...", "vouch-policy.json");
 * }</pre>
 *
 * The change goes to the server's revoked list ({@code vouch-revoked.json}
 * next to the policy, or what {@code checks.revokedList} names), with the
 * same locks as the terminal command {@code vouch revoke}. Every guard reads
 * the list again for each call, so a change counts from the next call on, in
 * every process. Status-list slots, which the computer that gave a grant
 * publishes, stay with {@code vouch revoke} on that computer.
 */
public final class Revoking {

    private Revoking() {}

    /**
     * Stop an agent, or one grant, at the server of a policy.
     *
     * @param what the agent's DID, or a grant's JSON text. Text is never a
     *     file's name: give a grant's file as a {@link Path}
     * @param policyFile the server's policy file
     * @return what was done
     * @throws PolicyException when {@code what} names no agent or grant, or the
     *     list cannot be changed; the list is then as it was
     */
    public static RevokeResult revoke(String what, String policyFile) {
        return script("revoke", "what", whatText(what), policyFile);
    }

    /**
     * Stop one grant, given as its file, at the server of a policy.
     *
     * @param grantFile the grant's file, such as {@code Path.of("grant.json")}
     * @param policyFile the server's policy file
     * @return what was done
     * @throws PolicyException when the file holds no grant, or the list cannot
     *     be changed; the list is then as it was
     */
    public static RevokeResult revoke(Path grantFile, String policyFile) {
        return script("revoke", "grantFile", grantFile(grantFile), policyFile);
    }

    /**
     * Let an agent or a grant in again. Something that is not on the list is
     * no error: {@link RevokeResult#changed()} is false.
     *
     * @param what what {@link #revoke(String, String)} was given, or the grant's digest that
     *     {@link #revoked(String)} shows
     * @param policyFile the server's policy file
     * @return what was done
     * @throws PolicyException when the list cannot be changed
     */
    public static RevokeResult unrevoke(String what, String policyFile) {
        return script("unrevoke", "what", whatText(what), policyFile);
    }

    /**
     * Let a grant in again, given as its file.
     *
     * @param grantFile the grant's file
     * @param policyFile the server's policy file
     * @return what was done
     * @throws PolicyException when the file holds no grant, or the list cannot be changed
     */
    public static RevokeResult unrevoke(Path grantFile, String policyFile) {
        return script("unrevoke", "grantFile", grantFile(grantFile), policyFile);
    }

    /**
     * What the server of a policy has revoked.
     *
     * @param policyFile the server's policy file
     * @return one entry for each agent ({@code did}) or grant ({@code grant})
     * @throws PolicyException when the list cannot be read
     */
    public static List<Map<String, String>> revoked(String policyFile) {
        return list(policyFileOf(policyFile, "Revoking.revoked(\"vouch-policy.json\")"), null);
    }

    private static RevokeResult script(String fn, String key, Object what, String policyFile) {
        String policy = policyFileOf(policyFile, "Revoking." + fn + "(what, \"vouch-policy.json\")");
        String more = ", " + GuardNative.write(policy) + ")";
        return change(fn, policy, null, key, what, "Revoking.unrevoke({}" + more, "Revoking.revoke({}" + more);
    }

    private static String policyFileOf(String policyFile, String example) {
        if (policyFile == null || policyFile.trim().isEmpty()) {
            throw new PolicyException("give the policy file, such as " + example);
        }
        return policyFile;
    }

    /**
     * Revoke or let in again, at the list {@code policy} or {@code list} names.
     * With neither, the policy is in memory. {@code key} is {@code what} or
     * {@code grantFile}.
     */
    static RevokeResult change(String fn, String policy, String list, String key, Object what, String undoCall,
            String redoCall) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", fn);
        request.put("policy", policy);
        request.put("list", list);
        request.put(key, what);
        request.put("undoCall", undoCall);
        request.put("redoCall", redoCall);
        Map<String, Object> answer = ask(request);
        Object changed = answer.get("changed");
        if (!(changed instanceof Boolean)) {
            throw new PolicyException("the core gave no usable answer about the revoked list");
        }
        return new RevokeResult(text(answer, "stopped", ""), text(answer, "path", null), (Boolean) changed,
                text(answer, "undo", null), text(answer, "message", ""), entry(answer.get("entry")));
    }

    /** The entries of the list {@code policy} or {@code list} names. */
    static List<Map<String, String>> list(String policy, String list) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "revoked");
        request.put("policy", policy);
        request.put("list", list);
        Object entries = ask(request).get("entries");
        if (!(entries instanceof List)) {
            throw new PolicyException("the core gave no usable answer about the revoked list");
        }
        List<Map<String, String>> out = new ArrayList<>();
        for (Object each : (List<?>) entries) out.add(entry(each));
        return Collections.unmodifiableList(out);
    }

    /**
     * What is named as text: a DID, a web address or a grant's digest, sent as
     * text, and a grant's JSON text (it starts with { or [), sent as JSON. Text
     * is never a file's name.
     */
    static Object whatText(String what) {
        if (what == null) {
            throw new PolicyException("give an agent's DID, a grant, or the grant's file as a path");
        }
        String trimmed = what.trim();
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
            return what;
        }
        try {
            return JsonReader.parseStrict(what);
        } catch (IllegalArgumentException e) {
            throw new PolicyException("that grant is not JSON (" + e.getMessage() + ")");
        }
    }

    /** A grant's file, which the core reads. */
    static String grantFile(Path grantFile) {
        if (grantFile == null) {
            throw new PolicyException("give an agent's DID, a grant, or the grant's file as a path");
        }
        return grantFile.toAbsolutePath().toString();
    }

    /** One question to the core's writer. A refusal is a {@link PolicyException} with the core's words. */
    private static Map<String, Object> ask(Map<String, Object> request) {
        Map<String, Object> answer;
        try {
            answer = JsonReader.objectStrict(GuardNative.revokedListFile(GuardNative.write(request)));
        } catch (IllegalArgumentException e) {
            throw new PolicyException("the revoked list cannot be changed (" + e.getMessage() + ")", e);
        }
        Object problem = answer.get("error");
        if (problem instanceof String) {
            throw new PolicyException((String) problem);
        }
        return answer;
    }

    private static String text(Map<String, Object> answer, String name, String otherwise) {
        Object value = answer.get(name);
        return value instanceof String ? (String) value : otherwise;
    }

    private static Map<String, String> entry(Object value) {
        if (!(value instanceof Map)) {
            throw new PolicyException("the core gave no usable answer about the revoked list");
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> member : ((Map<?, ?>) value).entrySet()) {
            Object field = member.getValue();
            if (field instanceof String) {
                out.put((String) member.getKey(), (String) field);
            } else if (field != null) {
                out.put((String) member.getKey(), GuardNative.write(field));
            }
        }
        return Collections.unmodifiableMap(out);
    }
}
