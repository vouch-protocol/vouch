package com.vouchprotocol.core;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;

/** A core that hands out answers written in advance, and keeps what it was asked. */
final class FakeCore implements GuardNative.Core {

    static final String POLICY = "{\"policy\":{\"version\":1,\"target\":\"files\",\"checks\":{},"
            + "\"network\":{\"replayStore\":\"memory\",\"fetchBudget\":\"20s\"}},\"text\":\"{}\",\"errors\":[]}";

    static final String YES = "{\"allowed\":true,\"reason\":null,\"issuer\":\"did:key:zA\",\"passport\":{\"issuer\":\"did:key:zA\"},"
            + "\"log\":\"ALLOW  did:key:zA  read  reports/q3\"}";

    static final String NO = no("credential revoked", null);

    final Deque<Object> answers = new ArrayDeque<>();
    final List<Map<String, Object>> asked = new ArrayList<>();
    Object load = POLICY;
    Object start = "{\"errors\":[]}";

    /** Each answer is a text to hand out, or something to throw. */
    static FakeCore with(Object... answers) {
        FakeCore core = new FakeCore();
        for (Object answer : answers) {
            core.answers.add(answer);
        }
        return core;
    }

    static String no(String reason, String detail) {
        return "{\"allowed\":false,\"reason\":\"" + reason + "\",\"detail\":" + (detail == null ? "null" : "\"" + detail + "\"")
                + ",\"note\":null,\"log\":\"DENY   did:key:zA  read  reports/q3  " + reason + "\"}";
    }

    static String done(String decision) {
        return "{\"next\":\"done\",\"seen\":{},\"decision\":" + decision + "}";
    }

    static String mark(String key, long expiresAt) {
        return "{\"next\":\"mark\",\"seen\":{},\"replay\":{\"key\":\"" + key + "\",\"expiresAt\":" + expiresAt + "},\"ifFirst\":" + YES
                + ",\"ifUsed\":" + no("credential already used", null)
                + ",\"ifFailed\":" + no("credential did not verify", "replay store unavailable") + "}";
    }

    @Override
    public synchronized String policyRules(String request) {
        asked.add(JsonReader.objectStrict(request));
        return give(load);
    }

    @Override
    public synchronized String guardRules(String request) {
        Map<String, Object> read = JsonReader.objectStrict(request);
        asked.add(read);
        if ("start".equals(read.get("fn"))) {
            return give(start);
        }
        // The last answer is given again and again.
        return give(answers.size() > 1 ? answers.poll() : answers.peek());
    }

    /** A guard over this core records nothing: its policy is not one the real core reads. */
    @Override
    public String guardAudit(String request) {
        return "{\"policyId\":null,\"path\":null,\"required\":false,\"named\":false,\"ok\":false,\"say\":null,\"error\":null}";
    }

    /** The requests of one kind that came. */
    List<Map<String, Object>> asked(String fn) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> request : asked) {
            if (fn.equals(request.get("fn"))) out.add(request);
        }
        return out;
    }

    static String give(Object answer) {
        if (answer instanceof RuntimeException) throw (RuntimeException) answer;
        if (answer instanceof Error) throw (Error) answer;
        return (String) answer;
    }
}
