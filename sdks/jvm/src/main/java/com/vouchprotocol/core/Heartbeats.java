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
            throw new VouchAgent.VouchAgentException(message.replaceFirst("^json error: ", ""));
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

    static String multikey(VouchAgent identity) {
        String key = identity.publicKeyB64().replace('-', '+').replace('_', '/');
        return Multikey.encodeEd25519Public(Base64.getDecoder().decode(key));
    }

    /** The signature, in base64, of the bytes a rule hands back to sign. */
    static String sign(VouchAgent identity, Object signingInput) {
        byte[] input = Base64.getDecoder().decode((String) signingInput);
        return Base64.getEncoder().encodeToString(identity.signBytes(input));
    }

    static void checkEvery(double every) {
        if (!(every > 0) || Double.isInfinite(every)) {
            throw new VouchAgent.VouchAgentException("every must be a number of seconds above 0");
        }
    }

    // ---- the agent's beats ---------------------------------------------------

    private static final class Beats {
        final HeartbeatSession session;
        volatile String livePass;
        boolean resend;
        // The rest is read and written under the lock of BEATS.
        boolean onTimer;
        boolean stopped;
        ScheduledExecutorService timer;
        Thread timerThread;

        Beats(HeartbeatSession session) {
            this.session = session;
        }
    }

    private static final Map<String, Beats> BEATS = new HashMap<>();
    private static final Map<String, String> ENDED = new HashMap<>();

    private static Beats beatsFor(VouchAgent agent, Object to) {
        Beats beats = BEATS.get(agent.did());
        if (beats != null) {
            beats.session.check(to);
            return beats;
        }
        beats = new Beats(new HeartbeatSession(agent, to, ENDED.get(agent.did()), true));
        BEATS.put(agent.did(), beats);
        return beats;
    }

    static String heartbeat(VouchAgent agent, Object to, boolean retry) {
        Beats beats;
        synchronized (BEATS) {
            beats = beatsFor(agent, to);
            if (beats.onTimer) {
                throw new VouchAgent.VouchAgentException("This agent's heartbeats run on a timer. "
                        + "Read agent.livePass(), or call agent.stopHeartbeats() first.");
            }
        }
        return retry ? beats.session.retry() : beats.session.build();
    }

    static void start(VouchAgent agent, String did, Function<String, String> send, double every,
            Consumer<String> onProblem) {
        checkEvery(every);
        Beats beats;
        synchronized (BEATS) {
            beats = beatsFor(agent, did);
            if (beats.onTimer) {
                throw new VouchAgent.VouchAgentException("This agent's heartbeats already run on a timer");
            }
            beats.onTimer = true;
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
        // livePass, or live_pass as Python's service names it.
        for (String name : new String[] {"livePass", "live_pass"}) {
            if (answer.get(name) instanceof Map) {
                beats.livePass = GuardNative.write(answer.get(name));
                return null;
            }
        }
        return "the answer carries no live pass";
    }

    static void stop(VouchAgent agent) {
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
        synchronized (BEATS) {
            ENDED.put(agent.did(), ended);
        }
    }

    static String livePass(VouchAgent agent) {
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
