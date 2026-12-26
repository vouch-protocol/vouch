package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Check that each permission in a chain is no wider than the one before. */
public final class Attenuation {

    /** What a chain is checked against. */
    public static final class Options {
        /** Null: the caller anchors trust elsewhere. Empty: nobody. */
        public List<String> trustedRoots;
        public List<Long> revokedIndices;
        public Long maxDepth;
        public Long maxCumulativeTtlSeconds;
        public String nowIso = "";
        public long clockSkewSeconds = 30;
    }

    /** {@code code} is such as scope_exceeds_parent, null when valid. {@code json} is the whole verdict. */
    public static final class Verdict {
        public final boolean valid;
        public final String code;
        public final String dimension;
        public final String detail;
        public final String json;

        private Verdict(boolean valid, String code, String dimension, String detail, String json) {
            this.valid = valid;
            this.code = code;
            this.dimension = dimension;
            this.detail = detail;
            this.json = json;
        }
    }

    private Attenuation() {}

    /** The same verdict text every language gives for a request (see the vectors). */
    public static String validateChainJson(String requestJson) {
        return TrustNative.delegation(requestJson);
    }

    private static Verdict malformed(String detail) {
        return new Verdict(false, "malformed_delegation", null, "request json: " + detail, null);
    }

    public static Verdict validateChain(List<String> chain) {
        return validateChain(chain, new Options());
    }

    /** Check a chain of links (each a JSON object), root first. */
    public static Verdict validateChain(List<String> chain, Options options) {
        List<Object> links = new ArrayList<>();
        for (String link : chain) {
            Object read = TrustNative.read(link);
            if (read == null) return malformed("a link is not one JSON value");
            links.add(read);
        }
        Map<String, Object> request = map("chain", links);
        if (options.trustedRoots != null) request.put("trustedRoots", options.trustedRoots);
        if (options.revokedIndices != null && !options.revokedIndices.isEmpty()) {
            request.put("revokedIndices", options.revokedIndices);
        }
        if (options.maxDepth != null || options.maxCumulativeTtlSeconds != null) {
            Map<String, Object> budget = map();
            if (options.maxDepth != null) budget.put("maxDepth", options.maxDepth);
            if (options.maxCumulativeTtlSeconds != null) {
                budget.put("maxCumulativeTtlSeconds", options.maxCumulativeTtlSeconds);
            }
            request.put("budget", budget);
        }
        request.put("nowIso", options.nowIso);
        request.put("clockSkewSeconds", options.clockSkewSeconds);
        String answer;
        try {
            answer = validateChainJson(GuardNative.write(request));
        } catch (IllegalArgumentException | Vouch.VouchException e) {
            return malformed(e.getMessage());
        }
        Map<String, Object> verdict = JsonReader.object(answer);
        return new Verdict(TrustNative.yes(verdict, "valid"), (String) verdict.get("code"),
                (String) verdict.get("dimension"), (String) verdict.get("detail"), answer);
    }
}
