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
    private byte[] robotKey;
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
     * The DIDs that may stop the robot, each with its key.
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
     * The robot's 32-byte Ed25519 public key, for a robot whose DID is not a
     * did:key (a did:web robot, for example). Without it such a command is
     * refused with {@code robot_key_needed}. Take it from the controller's
     * own configuration, never from the order or a message: it is what ties
     * the order to the robot. It only checks the robot's own signature: it
     * never lets the robot start a grant.
     *
     * @param value the robot's public key, or null
     * @return this command
     */
    public MotorCommand robotKey(byte[] value) {
        robotKey = value == null ? null : value.clone();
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

    byte[] robotKey() {
        return robotKey;
    }

    OffsetDateTime now() {
        return now;
    }
}
