package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Pace epochs (new in the next release). A pace epoch says how fast permission
 * fades. A quorum of holders signs it and every verifier applies it. Records and
 * credentials are JSON text. Anything that cannot be decided is thrown, which
 * means refuse. {@link PaceKeeper} keeps the pace in force in a
 * {@link LimitStore}.
 */
public final class Pacing {
    private Pacing() {}

    /** A consequence class. */
    public static final String CLASS_ROUTINE = "routine";

    /** A consequence class. */
    public static final String CLASS_ELEVATED = "elevated";

    /** A consequence class. */
    public static final String CLASS_CONSEQUENTIAL = "consequential";

    /** A consequence class. */
    public static final String CLASS_IRREVERSIBLE = "irreversible";

    /** The members of a new pace epoch. */
    public static final class Epoch {
        private final long epoch;
        private final double paceLambda;
        private Instant effectiveFrom;
        private List<String> scope;
        private Map<String, Double> classOverrides;
        private String statement;

        /**
         * A new epoch.
         *
         * @param epoch its number, which only goes up
         * @param paceLambda how fast standing fades, per second
         */
        public Epoch(long epoch, double paceLambda) {
            this.epoch = epoch;
            this.paceLambda = paceLambda;
        }

        /**
         * When it takes effect. Left out: now.
         *
         * @param effectiveFrom the time
         * @return this
         */
        public Epoch effectiveFrom(Instant effectiveFrom) {
            this.effectiveFrom = effectiveFrom;
            return this;
        }

        /**
         * The activity classes it governs. Left out: all activity.
         *
         * @param scope the classes
         * @return this
         */
        public Epoch scope(List<String> scope) {
            this.scope = scope;
            return this;
        }

        /**
         * Rates for single classes.
         *
         * @param classOverrides the rate of each class
         * @return this
         */
        public Epoch classOverrides(Map<String, Double> classOverrides) {
            this.classOverrides = classOverrides;
            return this;
        }

        /**
         * A short note for people.
         *
         * @param statement the note
         * @return this
         */
        public Epoch statement(String statement) {
            this.statement = statement;
            return this;
        }
    }

    /** What else {@link #effectiveLambda} looks at. Everything is optional. */
    public static final class LambdaOptions {
        private String consequenceClass;
        private Double defaultLambda;
        private Instant lastObserved;
        private Long maxAgeSeconds;
        private Double staleLambda;
        private Instant at;

        /** Which class is asked about. Left out: routine. */
        public LambdaOptions consequenceClass(String consequenceClass) {
            this.consequenceClass = consequenceClass;
            return this;
        }

        /** The rate to use with no record. */
        public LambdaOptions defaultLambda(double defaultLambda) {
            this.defaultLambda = defaultLambda;
            return this;
        }

        /** When an epoch was last seen. Left out: not known, so the stale rate applies. */
        public LambdaOptions lastObserved(Instant lastObserved) {
            this.lastObserved = lastObserved;
            return this;
        }

        /** How old that may be before the stale rate applies. */
        public LambdaOptions maxAgeSeconds(long maxAgeSeconds) {
            this.maxAgeSeconds = maxAgeSeconds;
            return this;
        }

        /** The rate when the last epoch is too old. */
        public LambdaOptions staleLambda(double staleLambda) {
            this.staleLambda = staleLambda;
            return this;
        }

        /** The time asked about. Left out: now. */
        public LambdaOptions at(Instant at) {
            this.at = at;
            return this;
        }
    }

    private static Object ask(String request, String member) {
        Map<String, Object> answer = LimitRules.askText(request);
        if (!answer.containsKey(member)) throw LimitRules.noStep();
        return answer.get(member);
    }

    static String sign(AgentIdentity signer, Object credential, Instant now) {
        return GuardNative.write(LimitRules.withProof(signer, GuardNative.object(credential), now));
    }

    /**
     * An unsigned pace epoch record.
     *
     * @param epoch its members
     * @return the record
     */
    public static String paceEpoch(Epoch epoch) {
        Instant from = epoch.effectiveFrom == null ? Instant.now() : epoch.effectiveFrom;
        return LimitRules.json(ask(GuardNative.write(LimitRules.request("fn", "pacing.pace.paceEpoch",
                "epoch", epoch.epoch, "paceLambda", epoch.paceLambda, "effectiveFrom", LimitRules.time(from),
                "scope", epoch.scope, "classOverrides", epoch.classOverrides, "statement", epoch.statement)),
                "record"));
    }

    /**
     * What endorsements of a record bind to.
     *
     * @param record the record
     * @return the digest
     */
    public static String epochDigest(String record) {
        return LimitRules.text(ask(LimitRules.with(map("fn", "pacing.pace.epochDigest"),
                "record", LimitRules.object(record, "record")), "digest"));
    }

    /**
     * One holder's signed endorsement of a pace epoch.
     *
     * @param holder the holder, who signs
     * @param record the record
     * @return the endorsement credential
     */
    public static String endorseEpoch(AgentIdentity holder, String record) {
        return endorseEpoch(holder, record, null);
    }

    /** {@link #endorseEpoch(AgentIdentity, String)} valid from a given time. */
    public static String endorseEpoch(AgentIdentity holder, String record, Instant validFrom) {
        Instant now = validFrom == null ? Instant.now() : validFrom;
        return sign(holder, ask(LimitRules.with(
                map("fn", "pacing.pace.endorseEpoch", "holder", holder.did(), "validFrom", LimitRules.time(now)),
                "record", LimitRules.object(record, "record")), "credential"), now);
    }

    /**
     * Why a record is not in force.
     *
     * @param record the record
     * @param endorsements the endorsement credentials
     * @param policy the quorum
     * @param holderPublicKeys each holder's DID and key
     * @return the reasons; empty when a quorum of distinct holders signed this exact record
     */
    public static List<String> verifyEpoch(String record, List<String> endorsements, QuorumPolicy policy,
            Map<String, String> holderPublicKeys) {
        return List.copyOf(GuardNative.texts(ask(LimitRules.with(
                map("fn", "pacing.pace.verifyEpoch", "policy", policy.toMap(), "holderPublicKeys", holderPublicKeys),
                "record", LimitRules.object(record, "record"),
                "endorsements", LimitRules.objects(endorsements, "endorsement")), "reasons")));
    }

    /**
     * The epoch in force among records you already verified.
     *
     * @param records the records
     * @param at the time, or null for now
     * @param floorEpoch no lower epoch is taken, or null
     * @param lastAccepted the record this gave last, or null
     * @return the record, or null when none is in force
     */
    public static String selectEpoch(List<String> records, Instant at, Long floorEpoch, String lastAccepted) {
        return LimitRules.json(ask(LimitRules.with(
                LimitRules.request("fn", "pacing.pace.selectEpoch", "at", LimitRules.time(at == null ? Instant.now() : at),
                        "floorEpoch", floorEpoch),
                "records", LimitRules.objects(records, "record"),
                "lastAccepted", lastAccepted == null ? null : LimitRules.object(lastAccepted, "lastAccepted")),
                "record"));
    }

    /**
     * The fading rate to apply now. Silence makes it faster, never slower.
     *
     * @param record the record in force, or null
     * @param options the rest, or null
     * @return the rate per second
     */
    public static double effectiveLambda(String record, LambdaOptions options) {
        LambdaOptions o = options == null ? new LambdaOptions() : options;
        return LimitRules.number(ask(LimitRules.with(
                LimitRules.request("fn", "pacing.pace.effectiveLambda", "consequenceClass", o.consequenceClass,
                        "defaultLambda", o.defaultLambda, "lastObserved", LimitRules.timeOrNull(o.lastObserved),
                        "maxAgeSeconds", o.maxAgeSeconds, "staleLambda", o.staleLambda,
                        "at", LimitRules.time(o.at == null ? Instant.now() : o.at)),
                "record", LimitRules.object(record, "record")), "lambda"));
    }

    /**
     * What is left of a standing under a rate.
     *
     * @param anchoredAt when the grant started
     * @param initialStanding the standing then
     * @param paceLambda the rate
     * @param at the time, or null for now
     * @return the standing
     */
    public static double effectiveStanding(Instant anchoredAt, double initialStanding, double paceLambda, Instant at) {
        return LimitRules.number(ask(GuardNative.write(map("fn", "pacing.pace.effectiveStanding",
                "anchoredAt", LimitRules.time(Objects.requireNonNull(anchoredAt, "anchoredAt")),
                "initialStanding", initialStanding,
                "paceLambda", paceLambda, "at", LimitRules.time(at == null ? Instant.now() : at))), "standing"));
    }

    /**
     * The classes of action a standing still permits.
     *
     * @param standing the standing
     * @param thresholds the standing each class needs, or null for the usual table
     * @return the classes
     */
    public static List<String> permittedClasses(double standing, Map<String, Double> thresholds) {
        return List.copyOf(GuardNative.texts(ask(GuardNative.write(LimitRules.request(
                "fn", "pacing.pace.permittedClasses", "standing", standing, "thresholds", thresholds)), "classes")));
    }

    /**
     * Whether an action of a class may proceed at a standing.
     *
     * @param consequenceClass the class
     * @param standing the standing
     * @param thresholds the standing each class needs, or null for the usual table
     * @return true only when it may
     */
    public static boolean permits(String consequenceClass, double standing, Map<String, Double> thresholds) {
        return LimitRules.bool(ask(GuardNative.write(LimitRules.request("fn", "pacing.pace.permits",
                "consequenceClass", consequenceClass, "standing", standing, "thresholds", thresholds)), "permits"));
    }

    /**
     * How long standing takes to halve.
     *
     * @param paceLambda the rate
     * @return the seconds, infinite when it never does
     */
    public static double halfLifeSeconds(double paceLambda) {
        Object seconds = ask(GuardNative.write(
                map("fn", "pacing.pace.halfLifeSeconds", "paceLambda", paceLambda)), "seconds");
        return seconds == null ? Double.POSITIVE_INFINITY : LimitRules.number(seconds);
    }
}
