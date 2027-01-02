package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The host's side of heartbeats: the calls into the core, the clock, the
 * agent's beats and their timer. Every rule runs in the core.
 */
final class Heartbeats {

    private interface Lib extends Library {
        void vouch_string_free(Pointer s);
        Pointer vouch_heartbeat_rules(String requestJson, PointerByReference err);
        Pointer vouch_canary_secret(PointerByReference err);
        Pointer vouch_ed25519_sign(String seedB64, String messageB64, PointerByReference err);
        Pointer vouch_canary_commitment(String secret, PointerByReference err);
    }

    private static final class Holder {
        static final Lib LIB = NativeText.load(Lib.class);
    }

    private Heartbeats() {}

    private static String take(Pointer result, PointerByReference err) {
        if (result == null) {
            Pointer said = err.getValue();
            String message = said == null ? "unknown error" : NativeText.read(said);
            if (said != null) Holder.LIB.vouch_string_free(said);
            throw new AgentIdentity.AgentIdentityException(message.replaceFirst("^json error: ", ""));
        }
        String text = NativeText.read(result);
        Holder.LIB.vouch_string_free(result);
        return text;
    }

    /** One heartbeat rule of the core, JSON text in and out. */
    static String rules(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(Holder.LIB.vouch_heartbeat_rules(requestJson, err), err);
    }

    /**
     * One rule. The session and service state stay JSON text ("asText"), so no
     * number in them is written back another way.
     */
    static Map<String, Object> ask(Object... pairs) {
        return JsonReader.objectStrict(rules(GuardNative.write(TrustNative.map(pairs))));
    }

    static String canarySecret() {
        PointerByReference err = new PointerByReference();
        return take(Holder.LIB.vouch_canary_secret(err), err);
    }

    static String canaryCommitment(String secret) {
        PointerByReference err = new PointerByReference();
        return take(Holder.LIB.vouch_canary_commitment(secret, err), err);
    }

    static String ed25519Sign(String seedB64, String messageB64) {
        PointerByReference err = new PointerByReference();
        return take(Holder.LIB.vouch_ed25519_sign(seedB64, messageB64, err), err);
    }

    static String now() {
        return Instant.now().toString();
    }

    static String newId() {
        return "urn:uuid:" + UUID.randomUUID();
    }

    static String multikey(AgentIdentity identity) {
        String key = identity.publicKeyB64().replace('-', '+').replace('_', '/');
        return Multikey.encodeEd25519Public(Base64.getDecoder().decode(key));
    }

    /** The signature, in base64, of the bytes a rule hands back to sign. */
    static String sign(AgentIdentity identity, Object signingInput) {
        byte[] input = Base64.getDecoder().decode((String) signingInput);
        return Base64.getEncoder().encodeToString(identity.signBytes(input));
    }

    /** The members that answer a rule's "sign": the Ed25519 signature, and the ML-DSA key pair when it asks for two (the core signs with it). */
    static Map<String, Object> signatures(AgentIdentity identity, Object signObject) {
        Map<?, ?> wanted = (Map<?, ?>) signObject;
        Map<String, Object> out = TrustNative.map("signature", sign(identity, wanted.get("signingInput")));
        if (wanted.get("mldsaSigningInput") instanceof String) {
            String[] pair = identity.mldsaPair();
            out.put("mldsaSecretKey", pair[0]);
            out.put("mldsaPublicKey", pair[1]);
        }
        return out;
    }

    static void checkEvery(double every) {
        if (!(every > 0) || Double.isInfinite(every)) {
            throw new AgentIdentity.AgentIdentityException("every must be a number of seconds above 0");
        }
    }

    // ---- the agent's beats ---------------------------------------------------

    private static final class Beats {
        final HeartbeatSession session;
        volatile String livePass;
        volatile boolean resend;
        // Its lock is taken before the session's own.
        final Object jobLock = new Object();
        JobBeats job;
        // The rest is read and written under the lock of BEATS.
        boolean onTimer;
        boolean stopped;
        ScheduledExecutorService timer;
        Thread timerThread;

        Beats(HeartbeatSession session) {
            this.session = session;
        }
    }

    /** What the heartbeats keep for the job card they run under, in memory only. */
    private static final class JobBeats {
        final Object card;
        final String vitals;
        final VitalsJobStore store;
        final Consumer<String> onProblem;
        Map<String, Object> key; // the session's key, as job.sessionKeyFor gives it
        Object held; // the latest job pass

        JobBeats(Object card, String vitals, VitalsJobStore store, Consumer<String> onProblem) {
            this.card = card;
            this.vitals = vitals;
            this.store = store;
            this.onProblem = onProblem;
        }
    }

    private static final Map<String, Beats> BEATS = new HashMap<>();
    private static final Map<String, String> ENDED = new HashMap<>();
    // The key of each of those that had one.
    private static final Map<String, Map<String, Object>> ENDED_KEYS = new HashMap<>();

    // postQuantum null: the caller did not say, so a new session signs with both.
    private static Beats beatsFor(AgentIdentity agent, Object to, Boolean postQuantum) {
        Beats beats = BEATS.get(agent.did());
        if (beats != null) {
            if (postQuantum != null && postQuantum != beats.session.postQuantum()) {
                throw new AgentIdentity.AgentIdentityException("This agent's heartbeat session was opened with "
                        + "postQuantum " + beats.session.postQuantum() + ". Call agent.stopHeartbeats() first.");
            }
            beats.session.check(to);
            return beats;
        }
        beats = new Beats(new HeartbeatSession(agent, to, ENDED.get(agent.did()),
                postQuantum == null || postQuantum));
        BEATS.put(agent.did(), beats);
        return beats;
    }

    static String heartbeat(AgentIdentity agent, Object to, boolean retry, Boolean postQuantum) {
        Beats beats;
        synchronized (BEATS) {
            beats = beatsFor(agent, to, postQuantum);
            if (beats.onTimer) {
                throw new AgentIdentity.AgentIdentityException("This agent's heartbeats run on a timer. "
                        + "Read agent.livePass(), or call agent.stopHeartbeats() first.");
            }
        }
        return retry ? beats.session.retry() : beats.session.build();
    }

    static void start(AgentIdentity agent, String did, Function<String, String> send, double every,
            Consumer<String> onProblem, Boolean postQuantum) {
        startBeats(agent, did, send, every, onProblem, postQuantum, null);
    }

    /** {@link AgentIdentity#startHeartbeatsAt(String, AgentIdentity.HeartbeatsAtOptions)}. */
    static void startAt(AgentIdentity agent, String url, AgentIdentity.HeartbeatsAtOptions options) {
        Object card = agent.heldChain(options.card).get(0);
        String context = Job.passContext(GuardNative.write(card));
        if (context == null) {
            throw new AgentIdentity.AgentIdentityException(
                    "the job card is not counted at a vitals service (countedAt.vitals)");
        }
        String vitals = JsonReader.string(JsonReader.object(context), "vitals");
        // The key the card names beside its vitals service checks the second
        // signature of that service's answers, as the card's DID names it.
        Object keys = Job.ask("job.heldVitalsKeys", "card", card).get("keys");
        Object key = keys instanceof Map ? ((Map<?, ?>) keys).get("mldsa") : null;
        VitalsJobStore store = new VitalsJobStore(url, vitals, vitals, null, 10_000, options.network,
                key instanceof String ? new RecordChecking().mldsaPublicKey((String) key) : null);
        startBeats(agent, vitals, heartbeat -> GuardNative.write(store.post("/heartbeat", JsonReader.objectStrict(heartbeat))),
                options.every, options.onProblem, null, new JobBeats(card, vitals, store, options.onProblem));
    }

    private static void startBeats(AgentIdentity agent, String did, Function<String, String> send, double every,
            Consumer<String> onProblem, Boolean postQuantum, JobBeats job) {
        checkEvery(every);
        Beats beats;
        synchronized (BEATS) {
            beats = beatsFor(agent, did, postQuantum);
            if (beats.onTimer) {
                throw new AgentIdentity.AgentIdentityException("This agent's heartbeats already run on a timer");
            }
            beats.onTimer = true;
            if (job != null) {
                job.key = ENDED_KEYS.get(agent.did());
                beats.job = job;
            }
        }
        tell(onProblem, beat(beats, send));
        synchronized (BEATS) {
            if (beats.stopped) return;
            beats.timer = Executors.newSingleThreadScheduledExecutor(run -> {
                Thread thread = new Thread(run, "vouch-heartbeats");
                thread.setDaemon(true);
                beats.timerThread = thread;
                return thread;
            });
            long nanos = Math.max(1, (long) Math.min(every * 1e9, Long.MAX_VALUE / 2.0));
            beats.timer.scheduleWithFixedDelay(() -> {
                try {
                    tell(onProblem, beat(beats, send));
                } catch (Throwable failed) {
                    // An error that escapes here would end the timer.
                    tell(onProblem, String.valueOf(failed.getMessage()));
                }
            }, nanos, nanos, TimeUnit.NANOSECONDS);
        }
    }

    private static void tell(Consumer<String> onProblem, String problem) {
        if (problem == null || onProblem == null) return;
        try {
            onProblem.accept(problem);
        } catch (Throwable ignored) {
            // A failing handler must not stop the heartbeats.
        }
    }

    // Send one heartbeat and read the answer: null when it gave a live pass, else the problem.
    private static String beat(Beats beats, Function<String, String> send) {
        String heartbeat;
        try {
            if (!beats.resend) {
                synchronized (beats.jobLock) {
                    if (beats.job != null) beats.job.key = beats.session.keyFor(beats.job.card, beats.job.key);
                }
            }
            heartbeat = beats.resend ? beats.session.retry() : beats.session.build();
        } catch (Throwable e) {
            return String.valueOf(e.getMessage());
        }
        String text;
        try {
            text = send.apply(heartbeat);
        } catch (Throwable e) {
            beats.resend = true;
            return "the heartbeat was not delivered: " + e.getMessage();
        }
        // Until the answer is read as accepted, the next beat sends this one again.
        beats.resend = true;
        Map<String, Object> answer;
        Map<String, Object> read;
        try {
            answer = JsonReader.objectStrict(text == null ? "" : text);
            read = beats.session.readAnswer(answer);
        } catch (Throwable e) {
            return String.valueOf(e.getMessage());
        }
        beats.resend = Boolean.TRUE.equals(read.get("resend"));
        if (!"pass".equals(read.get("outcome"))) return (String) read.get("problem");
        if (answer.get("livePass") instanceof Map) {
            beats.livePass = GuardNative.write(answer.get("livePass"));
            return null;
        }
        return "the answer carries no live pass";
    }

    static void stop(AgentIdentity agent) {
        Beats beats;
        ScheduledExecutorService timer;
        boolean ownThread;
        synchronized (BEATS) {
            beats = BEATS.remove(agent.did());
            if (beats == null) return;
            beats.stopped = true;
            timer = beats.timer;
            ownThread = beats.timerThread == Thread.currentThread();
        }
        if (timer != null) {
            timer.shutdown();
            // Wait for a beat under way, unless this is that beat.
            try {
                if (!ownThread) timer.awaitTermination(Long.MAX_VALUE, TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        String ended = beats.session.sessionId();
        Map<String, Object> key = lastJobBeat(beats, ended);
        synchronized (BEATS) {
            ENDED.put(agent.did(), ended);
            if (key != null) ENDED_KEYS.put(agent.did(), key);
        }
    }

    // The session's signed last heartbeat, best effort: without it the session
    // lapses as before. Gives back the session's key, when it had one.
    private static Map<String, Object> lastJobBeat(Beats beats, String session) {
        synchronized (beats.jobLock) {
            JobBeats job = beats.job;
            beats.job = null;
            if (job == null || job.key == null || !session.equals(job.key.get("sessionId"))) return null;
            if (beats.session.intervalIndex() > 0 && !beats.resend) {
                try {
                    job.store.post("/heartbeat", JsonReader.objectStrict(beats.session.build(true)));
                } catch (RuntimeException ignored) {
                    // Nobody waits for this answer.
                }
            }
            return job.key;
        }
    }

    private static Beats running(AgentIdentity agent) {
        synchronized (BEATS) {
            return BEATS.get(agent.did());
        }
    }

    static String jobPass(AgentIdentity agent) {
        Beats beats = running(agent);
        if (beats == null) return null;
        JobBeats job;
        String problem;
        synchronized (beats.jobLock) {
            job = beats.job;
            if (job == null || job.key == null) return null;
            try {
                Object pass = askJobPass(agent, job, beats.session.sessionId());
                return pass == null ? null : GuardNative.write(pass);
            } catch (RuntimeException e) {
                problem = "the vitals service gave no job pass: " + e.getMessage();
            }
        }
        tell(job.onProblem, problem);
        return null;
    }

    private static Object askJobPass(AgentIdentity agent, JobBeats job, String session) {
        Map<String, Object> asked = Job.ask("job.passAsk", "agent", agent.did(), "sessionId", session, "key", job.key,
                "card", job.card, "held", job.held, "vitals", job.vitals, "now", now());
        if (asked.get("signingInput") == null) return asked.get("jobPass");
        Map<String, Object> send = TrustNative.map("request", asked.get("request"), "signature",
                sign(agent, asked.get("signingInput")), "card", job.card);
        // A session with an ML-DSA session key asks with both signatures.
        Object request = asked.get("request");
        if (request instanceof Map && ((Map<?, ?>) request).get("sessionMldsaKey") instanceof String) {
            String[] pair = agent.mldsaPair();
            send.put("mldsaSecretKey", pair[0]);
            send.put("mldsaPublicKey", pair[1]);
        }
        Map<String, Object> sent = Job.ask("job.passSend", send);
        Map<String, Object> answer = job.store.post("/job-pass", sent.get("body"));
        Object pass = Job.ask("job.passTake", "answer", answer, "agent", agent.did(), "key", job.key, "card", job.card)
                .get("jobPass");
        if (!(pass instanceof Map)) {
            Object reasons = answer.get("reasons");
            boolean said = reasons instanceof java.util.List && !((java.util.List<?>) reasons).isEmpty();
            throw new AgentIdentity.AgentIdentityException(said ? String.valueOf(((java.util.List<?>) reasons).get(0))
                    : "its answer holds no pass for this agent");
        }
        job.held = pass;
        return pass;
    }

    static String sessionProof(AgentIdentity agent, String credential) {
        Beats beats = running(agent);
        if (beats == null) return null;
        Map<String, Object> key;
        synchronized (beats.jobLock) {
            if (beats.job == null || beats.job.key == null) return null;
            key = beats.job.key;
        }
        // A session with an ML-DSA session key signs its proofs with both keys.
        Object secret = key.get("sessionMldsaSecretKey");
        return GuardNative.write(Job.ask("job.sessionProofBuild", "call", JsonReader.objectStrict(credential),
                "sessionSeed", key.get("sessionSeed"), "created", now(), "postQuantum", secret instanceof String,
                "mldsaSecretKey", secret, "mldsaPublicKey", key.get("sessionMldsaPublicKey")).get("sessionProof"));
    }

    /**
     * What goes with a call under a job card that a vitals service counts: its
     * job pass and its session proof, each null when there is none.
     */
    static String[] passesFor(AgentIdentity agent, String credential) {
        if (running(agent) == null || Job.passContext(credential) == null) return new String[2];
        return new String[] {jobPass(agent), sessionProof(agent, credential)};
    }

    static String livePass(AgentIdentity agent) {
        Beats beats;
        synchronized (BEATS) {
            beats = BEATS.get(agent.did());
        }
        String latest = beats == null ? null : beats.livePass;
        if (latest == null) return null;
        String until = JsonReader.string(JsonReader.object(latest), "validUntil");
        try {
            return until != null && OffsetDateTime.parse(until).toInstant().isAfter(Instant.now()) ? latest : null;
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
