package com.vouchprotocol.core;

import java.io.IOException;
import java.net.InetAddress;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Count a job card at a vitals service, for guards on many servers. A card's
 * limits hold for the whole family of agents, so every guard counts in one
 * place: the vitals service the card counts at ({@code vouch vitals --counter}).
 *
 * <pre>{@code
 * Guard guard = new Guard(policy,
 *     new Guard.Options().jobStore(new VitalsJobStore("http://127.0.0.1:8088", vitalsDid, storeId)));
 * }</pre>
 *
 * <p>For each call under the card, the guard sends the signed call to the
 * vitals service ({@code POST /count}). The vitals service checks the call
 * again itself, counts it in its own store, and signs its answer. The guard
 * takes the answer only when it is that vitals service's answer to this very
 * call and this very request (the core's {@code job.countVerify}). Once the
 * count says yes, the guard takes a last look ({@code POST /still-allowed}) as
 * its last step: a stop that landed after the count, or a counter that cannot
 * answer then, refuses the call.
 *
 * <p>When no answer comes within the timeout (2 seconds by default), the guard
 * sends the very same request once more: the vitals service keeps each answer
 * for 30 seconds and gives a request sent again the same answer, counted once.
 * When that try gets no answer either, or an answer does not check out, the
 * call is refused as {@code job_store_unavailable}, free calls too.
 *
 * <p>A slot can be used by a call that never runs, and this is the only way the
 * count and the calls that ran can differ: the counter counted the call, and
 * then the guard refused it, because neither answer came back in time, or
 * because the last look found the job stopped or got no answer. A call never
 * runs without its slot, so a limit is never passed.
 *
 * <p>Plain http goes only to this machine; use https for any other. The rules
 * are the core's, so this is the same store as Python's, TypeScript's, Go's,
 * C++'s, .NET's and Swift's.
 */
public final class VitalsJobStore implements JobStore, SignedCallCounter, ReportTaker {

    private final String url;
    private final String vitals;
    private final String storeId;
    private final String token;
    private final long timeoutMillis;
    private final VouchFetch.VouchNetwork network;

    /**
     * The counter at the vitals service at {@code url}, with a 2 second
     * timeout, no count token and this computer's network.
     *
     * @param url the vitals service's address: http to this machine, or https
     * @param vitals the vitals service's did:key; only its signed answers are believed
     * @param storeId the store it counts in: the card's {@code countedAt.store}, or the
     *     vitals DID when the card names {@code countedAt.vitals}
     */
    public VitalsJobStore(String url, String vitals, String storeId) {
        this(url, vitals, storeId, null, 2000, null);
    }

    /**
     * The counter at the vitals service at {@code url}.
     *
     * @param url the vitals service's address: http to this machine, or https
     * @param vitals the vitals service's did:key; only its signed answers are believed
     * @param storeId the store it counts in
     * @param token the count token ({@code VOUCH_VITALS_COUNT_TOKEN}), sent as
     *     Authorization: Bearer, or null
     * @param timeoutMillis how long one try may take, more than 0 and at most 30 seconds
     * @param network how names are looked up and connections made, or null for this computer's
     * @throws IllegalArgumentException for an address a count may not go to, or a vitals DID
     *     that is no did:key
     */
    public VitalsJobStore(String url, String vitals, String storeId, String token, long timeoutMillis,
            VouchFetch.VouchNetwork network) {
        if (url == null) throw new IllegalArgumentException("url must be the vitals service's address");
        if (vitals == null || !vitals.startsWith("did:key:")) {
            throw new IllegalArgumentException("vitals must be the vitals service's did:key");
        }
        if (storeId == null || storeId.isEmpty()) {
            throw new IllegalArgumentException("storeId must be the store the card counts at");
        }
        if (timeoutMillis <= 0 || timeoutMillis > 30_000) {
            throw new IllegalArgumentException("timeout must be more than 0 and at most 30 seconds");
        }
        this.url = url;
        this.vitals = vitals;
        this.storeId = storeId;
        this.token = token == null || token.trim().isEmpty() ? null : token;
        this.timeoutMillis = timeoutMillis;
        this.network = network == null ? new VouchFetch.VouchNetwork() : network;
        Object refused = request("/count", new LinkedHashMap<>()).get("refusal");
        if (refused != null) throw new IllegalArgumentException((String) refused);
    }

    @Override
    public String storeId() {
        return storeId;
    }

    @Override
    public String count(String credentialJson, String argumentsJson, String livePassJson, String sessionProofJson,
            String now) {
        try {
            Map<String, Object> made = Job.ask("job.countRequest", "credential", JsonReader.parseStrict(credentialJson),
                    "arguments", argumentsJson == null ? new LinkedHashMap<>() : JsonReader.objectStrict(argumentsJson),
                    "livePass", objectOrNull(livePassJson), "sessionProof", objectOrNull(sessionProofJson));
            Object body = made.get("request");
            long asked = System.nanoTime();
            Map<String, Object> reply = postOnceMore("/count", body);
            if (!(reply.get("answer") instanceof Map)) {
                Object reasons = reply.get("reasons");
                String said = reasons instanceof List && !((List<?>) reasons).isEmpty()
                        && ((List<?>) reasons).get(0) instanceof String ? (String) ((List<?>) reasons).get(0) : "no answer";
                return unavailable("the vitals service did not count the call: " + said);
            }
            return GuardNative.write(verified("count", body, reply.get("answer"), now, asked));
        } catch (RuntimeException e) {
            return unavailable(String.valueOf(e.getMessage()));
        }
    }

    @Override
    public String lastLook(String credentialJson, String now) {
        try {
            Map<String, Object> made = Job.ask("job.countRequest", "credential", JsonReader.parseStrict(credentialJson),
                    "arguments", new LinkedHashMap<>());
            Map<String, Object> look = new LinkedHashMap<>();
            look.put("credential", JsonReader.parseStrict(credentialJson));
            look.put("nonce", made.get("nonce"));
            long asked = System.nanoTime();
            Map<String, Object> reply = postOnceMore("/still-allowed", look);
            if (!(reply.get("answer") instanceof Map)) return "unavailable";
            Object answer = verified("look", look, reply.get("answer"), now, asked).get("answer");
            return "allowed".equals(answer) || "stopped".equals(answer) || "paused".equals(answer)
                    ? (String) answer
                    : "unavailable";
        } catch (RuntimeException e) {
            return "unavailable";
        }
    }

    /**
     * Send a signed report of tries ({@code job.reportBuild}) to the vitals
     * service. A guard with an identity ({@link Guard.Options#identity}) sends
     * these itself.
     *
     * @param reportJson the signed report
     * @param cardJson the job card it is under
     * @return {@code {"counted", "pause"?}}: how many of its tries were new real
     *     ones, and the pause id when they paused the agent
     * @throws Vouch.VouchException when the vitals service refused it, could not
     *     be reached, or sent no signed answer to it
     */
    @Override
    public String report(String reportJson, String cardJson) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("report", JsonReader.parseStrict(reportJson));
        body.put("card", JsonReader.parseStrict(cardJson));
        Map<String, Object> reply = postOnceMore("/report", body);
        if (!Boolean.TRUE.equals(reply.get("ok"))) {
            Object reasons = reply.get("reasons");
            String said = reasons instanceof List && !((List<?>) reasons).isEmpty()
                    ? String.valueOf(((List<?>) reasons).get(0))
                    : "refused";
            throw new Vouch.VouchException("the vitals service said " + said);
        }
        if (!(reply.get("answer") instanceof Map)) {
            throw new Vouch.VouchException("the vitals service sent no signed answer");
        }
        Map<String, Object> said = verified("report", body, reply.get("answer"), null, System.nanoTime());
        if (!"read".equals(said.get("answer"))) {
            throw new Vouch.VouchException("the vitals service did not say it read the report");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("counted", said.get("counted"));
        if (said.get("pause") instanceof String) out.put("pause", said.get("pause"));
        return GuardNative.write(out);
    }

    /**
     * Whether calls under the credential's card may still run.
     *
     * @param credentialJson a call's credential under the card
     * @return true only when the counter says so, signed for this call
     */
    public boolean stillAllowed(String credentialJson) {
        return "allowed".equals(lastLook(credentialJson, null));
    }

    /** A vitals counter needs the signed call, which a {@link Guard} given this store hands it. */
    @Override
    public String take(String checkJson, String argumentsJson, String now) {
        return unavailable("a vitals counter needs the signed call: give this store to a Guard");
    }

    /** As {@link #take(String, String, String)}. */
    @Override
    public String free(String checkJson) {
        return take(checkJson, null, null);
    }

    /** The owner stops the job at the vitals service, with the owner's key. */
    @Override
    public void stop(String stopJson, String cardJson, String now) {
        throw new Vouch.VouchException(
                "stop the job at the vitals service with the owner's key: vouch revoke <card file> --vitals <url>");
    }

    /** The counts are at the vitals service. */
    @Override
    public String read() {
        throw new Vouch.VouchException("the counts are at the vitals service; the owner reads them there: "
                + "vouch job approve <n> --vitals <url> --card <card file>");
    }

    /** The owner approves a request at the vitals service. */
    @Override
    public void approve(long n, String approvalJson, String cardJson, String now) {
        throw new Vouch.VouchException(
                "approve the request at the vitals service: vouch job approve <n> --vitals <url> --card <card file>");
    }

    private static String unavailable(String why) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("answer", "unavailable");
        out.put("why", why);
        return GuardNative.write(out);
    }

    private static Object objectOrNull(String json) {
        if (json == null || json.isEmpty()) return null;
        try {
            return JsonReader.objectStrict(json);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** The most seconds of waiting an answer's check counts (the core's MOST_WAITED_SECONDS): two tries at the longest wait, 30 seconds. */
    private static final long MOST_WAITED_SECONDS = 120;

    /**
     * The vitals service's answer of {@code kind} to the very body sent, from this store, fresh. Throws for anything else.
     * With no {@code now}, the time is the time now. {@code asked} is when the body was sent ({@link System#nanoTime}): an
     * answer that came slowly, but within this store's wait, is checked as fresh when it came, {@code now} plus the seconds
     * waited.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> verified(String kind, Object sent, Object signedAnswer, String now, long asked) {
        long waited = 0;
        if (now != null) {
            long nanos = System.nanoTime() - asked;
            waited = Math.min(MOST_WAITED_SECONDS, Math.max(0, (nanos + 999_999_999L) / 1_000_000_000L));
        }
        Object said = Job.ask("job.countVerify", "answer", signedAnswer, "vitals", vitals, "kind", kind, "request", sent,
                "store", storeId, "now", now != null ? now : Job.time(Instant.now()), "waited", waited).get("said");
        if (!(said instanceof Map)) throw new Vouch.VouchException("the core gave no answer");
        return (Map<String, Object>) said;
    }

    private Map<String, Object> request(String path, Object body) {
        return AgentIdentity.coreRule(GuardNative.write(VouchCalls.request("fn", "vitalsRequest", "url", url, "path", path,
                "body", body, "token", token)));
    }

    /** Nothing came back in time: only such a request is sent once more. */
    private static final class NoReply extends RuntimeException {
        NoReply(String message) {
            super(message);
        }
    }

    private Map<String, Object> postOnceMore(String path, Object body) {
        try {
            return post(path, body);
        } catch (NoReply e) {
            return post(path, body);
        }
    }

    private Map<String, Object> post(String path, Object body) {
        Map<String, Object> at = request(path, body);
        if (at.get("refusal") != null) throw new Vouch.VouchException((String) at.get("refusal"));
        String host = (String) at.get("host");
        int port = ((Number) at.get("port")).intValue();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        byte[] bytes = Base64.getDecoder().decode((String) at.get("bytesB64"));
        String text;
        try {
            InetAddress[] found;
            if (at.get("addresses") instanceof List) {
                List<?> ips = (List<?>) at.get("addresses");
                found = new InetAddress[ips.size()];
                for (int i = 0; i < found.length; i++) found[i] = InetAddress.getByName((String) ips.get(i));
            } else {
                found = network.addresses(host, deadline);
            }
            text = network.exchange(found, port, host, Boolean.TRUE.equals(at.get("tls")), bytes, "vitals", deadline);
        } catch (IOException e) {
            throw new NoReply("the vitals service could not be reached: " + e.getMessage());
        } finally {
            Arrays.fill(bytes, (byte) 0); // it holds the count token
        }
        try {
            return JsonReader.objectStrict(text);
        } catch (IllegalArgumentException e) {
            throw new Vouch.VouchException("the vitals service's answer is not a JSON object");
        }
    }
}
