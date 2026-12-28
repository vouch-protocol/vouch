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

    static String sign(VouchAgent signer, Object credential, Instant now) {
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
    public static String endorseEpoch(VouchAgent holder, String record) {
        return endorseEpoch(holder, record, null);
    }

    /** {@link #endorseEpoch(VouchAgent, String)} valid from a given time. */
    public static String endorseEpoch(VouchAgent holder, String record, Instant validFrom) {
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

    // -- the device census ------------------------------------------------------

    /**
     * The operator's signed record that a device joins its census.
     *
     * @param operator the operator, who signs
     * @param deviceDid the device
     * @param deviceId its serial number or other stable name
     * @param hardwareAttestation the device's evidence, a JSON object, carried as given
     * @return the enrollment credential
     */
    public static String enrollCensusDevice(VouchAgent operator, String deviceDid, String deviceId,
            String hardwareAttestation) {
        return enrollCensusDevice(operator, deviceDid, deviceId, hardwareAttestation, null, null);
    }

    /** {@link #enrollCensusDevice(VouchAgent, String, String, String)} with a device class and a time. */
    public static String enrollCensusDevice(VouchAgent operator, String deviceDid, String deviceId,
            String hardwareAttestation, String deviceClass, Instant validFrom) {
        Instant now = validFrom == null ? Instant.now() : validFrom;
        return sign(operator, ask(LimitRules.with(
                LimitRules.request("fn", "pacing.census.enrollDevice", "operator", operator.did(),
                        "deviceDid", deviceDid, "deviceId", deviceId, "deviceClass", deviceClass,
                        "validFrom", LimitRules.time(now)),
                "hardwareAttestation", LimitRules.object(hardwareAttestation, "hardwareAttestation")),
                "credential"), now);
    }

    /**
     * The operator's signed record of why a device does no work in a period.
     *
     * @param operator the operator, who signs
     * @param deviceDid the device
     * @param period the period
     * @param reason why
     * @param censusCommitment the digest of the census it takes the device from, or null
     * @return the decommission credential
     */
    public static String decommissionCensusDevice(VouchAgent operator, String deviceDid, String period,
            String reason, String censusCommitment) {
        Instant now = Instant.now();
        return sign(operator, ask(GuardNative.write(LimitRules.request("fn", "pacing.census.decommissionDevice",
                "operator", operator.did(), "deviceDid", deviceDid, "period", period, "reason", reason,
                "censusCommitment", censusCommitment, "validFrom", LimitRules.time(now))), "credential"), now);
    }

    /**
     * The census over enrollments the operator signed.
     *
     * @param operator the operator's DID
     * @param enrollments the enrollment credentials
     * @param publicKeys the operator's DID and key
     * @return the census, or why there is none
     */
    public static CensusAnswer buildCensus(String operator, List<String> enrollments,
            Map<String, String> publicKeys) {
        return new CensusAnswer(LimitRules.askText(LimitRules.with(
                map("fn", "pacing.census.buildCensus", "operator", operator, "publicKeys", publicKeys),
                "enrollments", LimitRules.objects(enrollments, "enrollment"))));
    }

    /**
     * The next period's census, from the last one and the signed changes.
     *
     * @param prior the last census
     * @param period the new period
     * @param enrollments new enrollments
     * @param decommissions decommissions for this period
     * @param priorEnrollments the records behind the last census
     * @param publicKeys the operator's DID and key
     * @return the census, or why there is none
     */
    public static CensusAnswer chainCensus(Census prior, String period, List<String> enrollments,
            List<String> decommissions, List<String> priorEnrollments, Map<String, String> publicKeys) {
        return new CensusAnswer(LimitRules.askText(LimitRules.with(
                map("fn", "pacing.census.chainCensus", "prior", prior.toMap(), "period", period,
                        "publicKeys", publicKeys),
                "enrollments", LimitRules.objects(enrollments, "enrollment"),
                "decommissions", LimitRules.objects(decommissions, "decommission"),
                "priorEnrollments", LimitRules.objects(priorEnrollments, "enrollment"))));
    }

    /**
     * The devices a set of enrollments names, in order.
     *
     * @param enrollments the enrollment credentials
     * @return the device DIDs
     */
    public static List<String> censusDeviceDids(List<String> enrollments) {
        return List.copyOf(GuardNative.texts(ask(LimitRules.with(map("fn", "pacing.census.censusDeviceDids"),
                "enrollments", LimitRules.objects(enrollments, "enrollment")), "deviceDids")));
    }

    // -- sealed amounts ---------------------------------------------------------

    /**
     * Seal a number of units, below 2^53, under a fresh blinding.
     *
     * @param magnitude the number
     * @return the commitment and its blinding
     */
    public static MagnitudeCommitment commitMagnitude(long magnitude) {
        return commitMagnitude(magnitude, null);
    }

    /** {@link #commitMagnitude(long)} under a blinding you choose. */
    public static MagnitudeCommitment commitMagnitude(long magnitude, String blinding) {
        return new MagnitudeCommitment(LimitRules.ask(LimitRules.request(
                "fn", "pacing.commit.commit", "magnitude", magnitude, "blinding", blinding)));
    }

    /**
     * One commitment to the sum of the sealed amounts.
     *
     * @param commitments the commitments
     * @return their product
     */
    public static String aggregateCommitments(List<String> commitments) {
        return LimitRules.text(ask(GuardNative.write(
                map("fn", "pacing.commit.aggregate", "commitments", commitments)), "commitment"));
    }

    /**
     * The blinding that opens {@link #aggregateCommitments} of the same records.
     *
     * @param blindings the blindings
     * @return their sum
     */
    public static String aggregateBlindings(List<String> blindings) {
        return LimitRules.text(ask(GuardNative.write(
                map("fn", "pacing.commit.aggregateBlindings", "blindings", blindings)), "blinding"));
    }

    /**
     * Whether a magnitude and blinding open a commitment.
     *
     * @param commitment the sealed number
     * @param magnitude the number
     * @param blinding the secret
     * @param recordCount how many records were added up to make it, 1 for one record
     * @return true only when they open it
     */
    public static boolean verifyOpening(String commitment, long magnitude, String blinding, long recordCount) {
        return LimitRules.bool(ask(GuardNative.write(map("fn", "pacing.commit.verifyOpening",
                "commitment", commitment, "magnitude", magnitude, "blinding", blinding,
                "recordCount", recordCount)), "valid"));
    }
}
