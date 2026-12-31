package com.vouchprotocol.core;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

/**
 * What a {@link RobotTools} guard can also be given. Every function the guard
 * calls may fail: a failure counts against the call.
 */
public final class RobotToolsOptions {

    /** Turns a tool's image points into meters. */
    @FunctionalInterface
    public interface Resolver {
        /**
         * The place in meters for a tool's image points.
         *
         * @param tool the tool's name
         * @param arguments a copy of the checked arguments
         * @return {@code {"point": [x, y, z], "forceN"?, "speedMps"?}}, or null
         * @throws Exception when the place cannot be found; the call is refused
         */
        Map<String, ?> resolve(String tool, Map<String, Object> arguments) throws Exception;
    }

    /** Asks a person to approve one call. */
    @FunctionalInterface
    public interface Approver {
        /**
         * The person's signed approvals for the request.
         *
         * @param request the call waiting for a person
         * @return one signed approval, a list of them, or null
         * @throws Exception when nobody can answer; the call is refused
         */
        Object approve(RobotApprovalRequest request) throws Exception;
    }

    /** Fetches a signed status list by its URL. */
    @FunctionalInterface
    public interface StatusFetch {
        /**
         * The signed status list at a URL.
         *
         * @param url where the list is
         * @return the list, or null
         * @throws Exception when it cannot be fetched; the grant then counts as not checked
         */
        Map<String, ?> fetch(String url) throws Exception;
    }

    /** Gets each line of the audit trail as it is written. */
    @FunctionalInterface
    public interface RecordSink {
        /**
         * Take one line of the trail, for example into a file.
         *
         * @param line one JSON line, without the newline
         * @throws Exception when the line cannot be taken; it is then not kept
         */
        void record(String line) throws Exception;
    }

    private Callable<double[]> where;
    private Callable<Boolean> nearHumans;
    private Callable<String> zone;
    private Resolver resolve;
    private Approver approve;
    private Map<String, ?> approvers;
    private int threshold;
    private Duration approvalTimeout = Duration.ZERO;
    private Callable<?> stops;
    private Map<String, ?> stopAuthorities;
    private List<String> fleet;
    private StatusFetch statusLists;
    private Callable<? extends Map<String, ?>> heartbeat;
    private Map<String, ?> peers;
    private ReplayStore peerReplayStore;
    private Duration repeatWindow = Duration.ZERO;
    private Clock clock;
    private RecordSink onRecord;
    private byte[] mldsaSecretKey;
    private byte[] mldsaPublicKey;
    private boolean postQuantum = true;

    /**
     * The robot's position [x, y, z] in meters, for a tool with no point.
     *
     * @param value gives the position
     * @return these options
     */
    public RobotToolsOptions where(Callable<double[]> value) {
        where = value;
        return this;
    }

    /**
     * Whether a person is near. A null answer counts as near.
     *
     * @param value says whether a person is near
     * @return these options
     */
    public RobotToolsOptions nearHumans(Callable<Boolean> value) {
        nearHumans = value;
        return this;
    }

    /**
     * The zone the robot is in.
     *
     * @param value gives the zone
     * @return these options
     */
    public RobotToolsOptions zone(Callable<String> value) {
        zone = value;
        return this;
    }

    /**
     * Turns a tool's image points into meters.
     *
     * @param value the resolver
     * @return these options
     */
    public RobotToolsOptions resolve(Resolver value) {
        resolve = value;
        return this;
    }

    /**
     * Asks a person and returns the signed approvals.
     *
     * @param value the approver
     * @return these options
     */
    public RobotToolsOptions approve(Approver value) {
        approve = value;
        return this;
    }

    /**
     * The DIDs of the people who may approve, each with its pin:
     * {@code {"ed25519": key, "mldsa": Multikey}}, as a policy's
     * {@code trust.keys} has it.
     *
     * @param value the approvers
     * @return these options
     */
    public RobotToolsOptions approvers(Map<String, ?> value) {
        approvers = value;
        return this;
    }

    /**
     * How many of them must approve. Left out, 1.
     *
     * @param value how many
     * @return these options
     */
    public RobotToolsOptions threshold(int value) {
        threshold = value;
        return this;
    }

    /**
     * How long to wait for a person. Left out, 60 seconds. At most 300
     * seconds: how long the robot's signed call holds.
     *
     * @param value how long
     * @return these options
     */
    public RobotToolsOptions approvalTimeout(Duration value) {
        approvalTimeout = value == null ? Duration.ZERO : value;
        return this;
    }

    /**
     * The emergency stops seen so far (a list).
     *
     * @param value gives the stops
     * @return these options
     */
    public RobotToolsOptions stops(Callable<?> value) {
        stops = value;
        return this;
    }

    /**
     * The DIDs that may stop this robot, each with its pin. A stop counts with
     * its Ed25519 proof alone.
     *
     * @param value the stop authorities
     * @return these options
     */
    public RobotToolsOptions stopAuthorities(Map<String, ?> value) {
        stopAuthorities = value;
        return this;
    }

    /**
     * The fleets this robot answers to.
     *
     * @param value the fleet names
     * @return these options
     */
    public RobotToolsOptions fleet(List<String> value) {
        fleet = value == null ? null : List.copyOf(value);
        return this;
    }

    /**
     * Fetches a signed status list by its URL.
     *
     * @param value the fetcher
     * @return these options
     */
    public RobotToolsOptions statusLists(StatusFetch value) {
        statusLists = value;
        return this;
    }

    /**
     * The robot's latest signed heartbeat.
     *
     * @param value gives the heartbeat
     * @return these options
     */
    public RobotToolsOptions heartbeat(Callable<? extends Map<String, ?>> value) {
        heartbeat = value;
        return this;
    }

    /**
     * The DIDs of the robots that may message this one, each with its pin.
     *
     * @param value the peers
     * @return these options
     */
    public RobotToolsOptions peers(Map<String, ?> value) {
        peers = value;
        return this;
    }

    /**
     * Keeps the messages already read. Left out, they are kept in memory.
     *
     * @param value the store
     * @return these options
     */
    public RobotToolsOptions peerReplayStore(ReplayStore value) {
        peerReplayStore = value;
        return this;
    }

    /**
     * How long the same call, sent again, is not run again. Left out, it runs again.
     *
     * @param value how long
     * @return these options
     */
    public RobotToolsOptions repeatWindow(Duration value) {
        repeatWindow = value == null ? Duration.ZERO : value;
        return this;
    }

    /**
     * The time now, with the local time zone. Left out, the computer's clock.
     *
     * @param value the clock
     * @return these options
     */
    public RobotToolsOptions clock(Clock value) {
        clock = value;
        return this;
    }

    /**
     * Gets each line of the audit trail before it is kept, and before the tool
     * runs. When it throws, the line is not kept: an allowed call is refused
     * and the robot does not move, and a message from a peer is refused.
     *
     * @param value the sink
     * @return these options
     */
    public RobotToolsOptions onRecord(RecordSink value) {
        onRecord = value;
        return this;
    }

    /**
     * The robot's ML-DSA-44 secret key, beside its Ed25519 seed. The guard
     * takes its own copy and wipes it on close; the array you pass in is yours
     * to wipe.
     *
     * @param value the secret key
     * @return these options
     */
    public RobotToolsOptions mldsaSecretKey(byte[] value) {
        mldsaSecretKey = value;
        return this;
    }

    /**
     * The robot's ML-DSA-44 public key.
     *
     * @param value the public key
     * @return these options
     */
    public RobotToolsOptions mldsaPublicKey(byte[] value) {
        mldsaPublicKey = value;
        return this;
    }

    /**
     * Both proofs, Ed25519 and ML-DSA (true by default): the robot signs with
     * its ML-DSA key too, and every signer needs its ML-DSA proof. False is the
     * opt-out, and it is logged: the robot signs with its Ed25519 key alone,
     * and a signer pinned by its Ed25519 key alone is accepted. A pinned
     * ML-DSA key still needs its proof.
     *
     * @param value whether both proofs are asked for
     * @return these options
     */
    public RobotToolsOptions postQuantum(boolean value) {
        postQuantum = value;
        return this;
    }

    /** A copy, so a guard keeps the options it was made with. */
    RobotToolsOptions copy() {
        RobotToolsOptions c = new RobotToolsOptions();
        c.where = where;
        c.nearHumans = nearHumans;
        c.zone = zone;
        c.resolve = resolve;
        c.approve = approve;
        c.approvers = approvers;
        c.threshold = threshold;
        c.approvalTimeout = approvalTimeout;
        c.stops = stops;
        c.stopAuthorities = stopAuthorities;
        c.fleet = fleet;
        c.statusLists = statusLists;
        c.heartbeat = heartbeat;
        c.peers = peers;
        c.peerReplayStore = peerReplayStore;
        c.repeatWindow = repeatWindow;
        c.clock = clock;
        c.onRecord = onRecord;
        c.mldsaSecretKey = mldsaSecretKey;
        c.mldsaPublicKey = mldsaPublicKey;
        c.postQuantum = postQuantum;
        return c;
    }

    Callable<double[]> where() {
        return where;
    }

    Callable<Boolean> nearHumans() {
        return nearHumans;
    }

    Callable<String> zone() {
        return zone;
    }

    Resolver resolve() {
        return resolve;
    }

    Approver approve() {
        return approve;
    }

    Map<String, ?> approvers() {
        return approvers;
    }

    int threshold() {
        return threshold;
    }

    Duration approvalTimeout() {
        return approvalTimeout;
    }

    Callable<?> stops() {
        return stops;
    }

    Map<String, ?> stopAuthorities() {
        return stopAuthorities;
    }

    List<String> fleet() {
        return fleet;
    }

    StatusFetch statusLists() {
        return statusLists;
    }

    Callable<? extends Map<String, ?>> heartbeat() {
        return heartbeat;
    }

    Map<String, ?> peers() {
        return peers;
    }

    ReplayStore peerReplayStore() {
        return peerReplayStore;
    }

    Duration repeatWindow() {
        return repeatWindow;
    }

    Clock clock() {
        return clock;
    }

    RecordSink onRecord() {
        return onRecord;
    }

    byte[] mldsaSecretKey() {
        return mldsaSecretKey;
    }

    byte[] mldsaPublicKey() {
        return mldsaPublicKey;
    }

    boolean postQuantum() {
        return postQuantum;
    }
}
