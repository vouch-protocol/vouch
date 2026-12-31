package com.vouchprotocol.core;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

/** What {@link RobotTools#checkMotorCommand} is given beside the order. */
public final class MotorCommand {
    private double[] point = new double[0];
    private Double forceN;
    private Double speedMps;
    private Boolean nearHumans;
    private String zone;
    private Object stops;
    private Map<String, ?> stopAuthorities;
    private List<String> fleet;
    private Map<String, ?> robotKey;
    private boolean postQuantum = true;
    private OffsetDateTime now;

    /**
     * Where the command moves to, [x, y, z] in meters.
     *
     * @param value the point
     * @return this command
     */
    public MotorCommand point(double... value) {
        point = value == null ? new double[0] : value.clone();
        return this;
    }

    /**
     * The force in newtons.
     *
     * @param value the force, or null
     * @return this command
     */
    public MotorCommand forceN(Double value) {
        forceN = value;
        return this;
    }

    /**
     * The speed in meters a second.
     *
     * @param value the speed, or null
     * @return this command
     */
    public MotorCommand speedMps(Double value) {
        speedMps = value;
        return this;
    }

    /**
     * Whether a person is near. Left out (null), it counts as a person near.
     *
     * @param value whether a person is near
     * @return this command
     */
    public MotorCommand nearHumans(Boolean value) {
        nearHumans = value;
        return this;
    }

    /**
     * The zone the robot is in.
     *
     * @param value the zone, or null
     * @return this command
     */
    public MotorCommand zone(String value) {
        zone = value;
        return this;
    }

    /**
     * The emergency stops seen so far (a list), checked with
     * {@link #stopAuthorities} and {@link #fleet}. Null checks none.
     *
     * @param value the stops
     * @return this command
     */
    public MotorCommand stops(Object value) {
        stops = value;
        return this;
    }

    /**
     * The DIDs that may stop the robot, each with its pin. A stop counts with
     * its Ed25519 proof alone.
     *
     * @param value the stop authorities
     * @return this command
     */
    public MotorCommand stopAuthorities(Map<String, ?> value) {
        stopAuthorities = value;
        return this;
    }

    /**
     * The fleets the robot answers to.
     *
     * @param value the fleet names
     * @return this command
     */
    public MotorCommand fleet(List<String> value) {
        fleet = value;
        return this;
    }

    /**
     * The robot's pin, {@code {"ed25519": key, "mldsa": Multikey}}: the order
     * carries two proofs, and the pin's ML-DSA key checks the second. A did:key
     * robot carries its Ed25519 key in its DID, and its pin still names its
     * ML-DSA key. Any other robot (did:web, for example) is refused with
     * {@code robot_key_needed} without it. Take it from the controller's own
     * configuration, never from the order or a message: it is what ties the
     * order to the robot. It only checks the robot's own signature: it never
     * lets the robot start a grant.
     *
     * @param value the robot's pin, or null
     * @return this command
     */
    public MotorCommand robotKey(Map<String, ?> value) {
        robotKey = value;
        return this;
    }

    /**
     * Both proofs (true by default). False is the opt-out, for a robot whose
     * guard runs with it, and it is logged: an order or grant signed with the
     * Ed25519 key alone is accepted when its signer's pin names no ML-DSA key.
     *
     * @param value whether both proofs are asked for
     * @return this command
     */
    public MotorCommand postQuantum(boolean value) {
        postQuantum = value;
        return this;
    }

    /**
     * The time to check at. Left out, now.
     *
     * @param value the time, or null
     * @return this command
     */
    public MotorCommand now(OffsetDateTime value) {
        now = value;
        return this;
    }

    double[] point() {
        return point;
    }

    Double forceN() {
        return forceN;
    }

    Double speedMps() {
        return speedMps;
    }

    Boolean nearHumans() {
        return nearHumans;
    }

    String zone() {
        return zone;
    }

    Object stops() {
        return stops;
    }

    Map<String, ?> stopAuthorities() {
        return stopAuthorities;
    }

    List<String> fleet() {
        return fleet;
    }

    Map<String, ?> robotKey() {
        return robotKey;
    }

    boolean postQuantum() {
        return postQuantum;
    }

    OffsetDateTime now() {
        return now;
    }
}
