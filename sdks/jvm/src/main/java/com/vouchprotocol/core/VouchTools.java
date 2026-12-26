package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Signed tools, checks for a set of tools, and the key scan. Every method takes
 * the request's members, with the same names in every Vouch Protocol SDK.
 */
public final class VouchTools {
    private VouchTools() {}

    private static Map<String, Object> run(String fn, Map<String, ?> members, boolean needsNow) {
        return VouchRules.tool(VouchRules.request(fn, members, needsNow));
    }

    public static Map<String, Object> signTool(Map<String, ?> members) {
        return run("toolSign", members, true);
    }

    public static Map<String, Object> checkTool(Map<String, ?> members) {
        return run("toolCheck", members, false);
    }

    /** Check a tool a person is approving. When allowed, keep its "digest" under its "name". */
    public static Map<String, Object> approveTool(Map<String, ?> members) {
        Map<String, Object> all = new LinkedHashMap<>(members);
        all.put("approve", true);
        return run("toolCheck", all, false);
    }

    public static Map<String, Object> toolDigest(Map<String, ?> members) {
        return run("toolDigest", members, false);
    }

    public static Map<String, Object> analyzeTrifecta(Map<String, ?> members) {
        return run("trifecta", members, false);
    }

    /** Find private keys in a text. The answer never holds a letter of a key. */
    public static Map<String, Object> scanText(String text) {
        return run("scanText", VouchRules.one("text", text), false);
    }
}
