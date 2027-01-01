package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

// What AgentIdentity.call does: the core says what to sign, this sends it.
final class VouchCalls {
    private VouchCalls() {}

    static Map<String, Object> request(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            if (pairs[i + 1] != null) out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    // A request with `json`, which is JSON text, as the member `name`.
    static String splice(Map<String, Object> request, String name, String json) {
        String text = GuardNative.write(request);
        return text.substring(0, text.length() - 1) + ",\"" + name + "\":" + json + "}";
    }

    // The arguments must be one JSON object. They go to the core as written.
    static void checkArguments(String arguments) {
        if (arguments == null) throw new IllegalArgumentException("expected a JSON object");
        JsonReader.objectStrict(arguments);
    }

    // The core's own answer: does this call carry both proofs?
    static boolean postQuantum(Map<String, Object> answer) {
        return !Boolean.FALSE.equals(answer.get("postQuantum"));
    }

    // Sign the core's "sign" object. The grant VOUCH_GRANT names is read where
    // every credential is made, so only a grant the caller named goes in.
    @SuppressWarnings("unchecked")
    static String sign(AgentIdentity agent, Object signObject, String parentCredential, boolean postQuantum) {
        Map<String, Object> sign = (Map<String, Object>) signObject;
        Map<String, Object> what = new LinkedHashMap<>();
        for (String name : new String[] {"action", "target", "resource", "amount"}) {
            if (sign.get(name) != null) what.put(name, sign.get(name));
        }
        Number valid = (Number) sign.get("validSeconds");
        return agent.made(what, valid == null ? null : valid.intValue(), null, parentCredential, postQuantum);
    }

    private static long number(Object value) {
        return ((Number) value).longValue();
    }

    @SuppressWarnings("unchecked")
    static String call(AgentIdentity agent, McpSession session, String tool, String arguments, String target,
            String parentCredential, Boolean postQuantum) {
        java.util.Objects.requireNonNull(session, "session");
        if (tool == null || tool.isEmpty()) {
            throw new IllegalArgumentException("call() takes the tool's name as text, such as \"read_customer\"");
        }
        String notSent = tool + " was not sent: ";
        try {
            checkArguments(arguments);
        } catch (IllegalArgumentException e) {
            throw new CallNotSentException(notSent + "an argument has no JSON form (" + e.getMessage() + ")");
        }
        AgentIdentity.GrantUnder grant;
        try {
            grant = agent.grantUnder(parentCredential);
        } catch (AgentIdentity.AgentIdentityException e) {
            throw new CallNotSentException(notSent + e.getMessage());
        }
        synchronized (session) {
            Map<String, Object> answer;
            for (boolean listed = false;; listed = true) {
                Map<String, Object> ask = request("fn", "toolCall", "tool", tool, "listed", listed, "seen",
                        session.seen, "target", target, "parentCredential", grant.parent);
                ask.put("postQuantum", postQuantum);
                ask.put("helper", agent.isHelper);
                try {
                    answer = AgentIdentity.coreRule(splice(ask, "arguments", arguments));
                } catch (AgentIdentity.AgentIdentityException e) {
                    throw new CallNotSentException(notSent + e.getMessage());
                }
                if (answer.get("refusal") != null) throw new CallNotSentException((String) answer.get("refusal"));
                if (listed || answer.get("list") == null) break;
                readListing(session, tool);
            }
            Map<String, Object> rounds = (Map<String, Object>) answer.get("rounds");
            String sent = GuardNative.write(answer.get("arguments"));
            String responses = null;
            String state = null;
            long withoutAnswers = 0;
            for (long round = 1;; round++) {
                if (round > 1 && responses == null) withoutAnswers++;
                if (round > number(rounds.get("most"))
                        || withoutAnswers > number(rounds.get("mostWithoutAnswers"))) {
                    throw new CallNotSentException((String) rounds.get("tooMany"));
                }
                String start = round == 1 ? tool + " was not sent" : (String) rounds.get("notSent");
                String credential;
                try {
                    credential = sign(agent, answer.get("sign"), parentCredential,
                            postQuantum(answer));
                } catch (AgentIdentity.AgentIdentityException e) {
                    throw new CallNotSentException(start + ": it cannot be signed" + grant.words + " (" + e.getMessage() + ")");
                }
                String meta = meta(agent, credential);
                String result = session.callTool.apply(
                        new McpSession.ToolRequest(tool, sent, meta, responses, state));
                if (session.answerInput == null) return result;
                Map<String, Object> said = object(result);
                if (said == null || !"input_required".equals(said.get("resultType"))) return result;
                responses = null;
                Object asked = said.get("inputRequests");
                if (asked instanceof Map && !((Map<?, ?>) asked).isEmpty()) {
                    String answered = session.answerInput.apply(GuardNative.write(asked));
                    if (!answered.trim().equals("{}")) responses = answered;
                }
                state = said.get("requestState") instanceof String ? (String) said.get("requestState") : null;
            }
        }
    }

    /** The _meta of one signed call, with what a card counted at a vitals service needs. */
    private static String meta(AgentIdentity agent, String credential) {
        String[] passes = Heartbeats.passesFor(agent, credential);
        return "{\"com.vouch-protocol/credential\":" + credential
                + (passes[0] == null ? "" : ",\"com.vouch-protocol/live-pass\":" + passes[0])
                + (passes[1] == null ? "" : ",\"com.vouch-protocol/session-proof\":" + passes[1]) + "}";
    }

    private static Map<String, Object> object(String text) {
        try {
            return JsonReader.objectStrict(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static void readListing(McpSession session, String tool) {
        String listing = null;
        String cursor = null;
        while (true) {
            Map<String, Object> page = object(session.listTools.apply(cursor));
            if (page == null) throw new CallNotSentException(tool + " was not sent: the tool list cannot be read");
            Object found = page.get("nextCursor");
            String next = found instanceof String && !((String) found).isEmpty() ? (String) found : null;
            List<?> tools = page.get("tools") instanceof List ? (List<?>) page.get("tools") : new ArrayList<>();
            Map<String, Object> ask = request("fn", "readListing", "seen", session.seen, "listing", listing,
                    "tools", tools, "last", next == null, "tool", tool);
            Map<String, Object> answer;
            try {
                answer = AgentIdentity.coreRule(GuardNative.write(ask));
            } catch (AgentIdentity.AgentIdentityException e) {
                throw new CallNotSentException(tool + " was not sent: " + e.getMessage());
            }
            if (answer.get("refusal") != null) throw new CallNotSentException((String) answer.get("refusal"));
            if (next == null) {
                session.seen = (String) answer.get("seen");
                return;
            }
            listing = (String) answer.get("listing");
            cursor = next;
        }
    }
}
