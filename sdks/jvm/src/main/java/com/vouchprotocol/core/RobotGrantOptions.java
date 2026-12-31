package com.vouchprotocol.core;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/** What {@link RobotTools#issueRobotGrant} is given beside the operator. */
public final class RobotGrantOptions {
    private String robot = "";
    private List<String> tools = List.of();
    private Map<String, ?> area;
    private Duration valid = Duration.ZERO;
    private Map<String, ?> limits;
    private Map<String, ?> rate;
    private List<String> needsApproval = List.of();
    private String resource;
    private String grantId;
    private byte[] mldsaSecretKey;
    private byte[] mldsaPublicKey;
    private boolean postQuantum = true;

    /**
     * The robot's DID (any DID, did:web included).
     *
     * @param value the robot's DID
     * @return these options
     */
    public RobotGrantOptions robot(String value) {
        robot = value;
        return this;
    }

    /**
     * The tools the robot may call.
     *
     * @param value the tool names
     * @return these options
     */
    public RobotGrantOptions tools(List<String> value) {
        tools = value == null ? List.of() : List.copyOf(value);
        return this;
    }

    /**
     * The work area: a box, sphere or altitude band in meters, for example
     * {@code {"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}}.
     *
     * @param value the work area
     * @return these options
     */
    public RobotGrantOptions area(Map<String, ?> value) {
        area = value;
        return this;
    }

    /**
     * How long both grants hold (whole seconds).
     *
     * @param value how long
     * @return these options
     */
    public RobotGrantOptions valid(Duration value) {
        valid = value == null ? Duration.ZERO : value;
        return this;
    }

    /**
     * The physical limits ({@code maxForceN}, {@code maxSpeedMps},
     * {@code maxSpeedNearHumansMps}, {@code allowedZones}, {@code shiftWindows}).
     *
     * @param value the limits, or null to leave them out
     * @return these options
     */
    public RobotGrantOptions limits(Map<String, ?> value) {
        limits = value;
        return this;
    }

    /**
     * The call rate, for example {@code {"limit": 30, "window": "PT1M"}}.
     *
     * @param value the rate, or null
     * @return these options
     */
    public RobotGrantOptions rate(Map<String, ?> value) {
        rate = value;
        return this;
    }

    /**
     * The tools that need a person's approval, for example {@code ["grip"]}.
     * Every guard under the grant asks a person before they run, and a step
     * handed to the robot's controller may then do only what the other tools
     * may do.
     *
     * @param value the tool names
     * @return these options
     */
    public RobotGrantOptions needsApproval(List<String> value) {
        needsApproval = value == null ? List.of() : List.copyOf(value);
        return this;
    }

    /**
     * The resource. Left out, {@code robot/<robot DID>}.
     *
     * @param value the resource
     * @return these options
     */
    public RobotGrantOptions resource(String value) {
        resource = value;
        return this;
    }

    /**
     * The work area's grant id. Left out, a fresh {@code urn:uuid}.
     *
     * @param value the grant id
     * @return these options
     */
    public RobotGrantOptions grantId(String value) {
        grantId = value;
        return this;
    }

    /**
     * The operator's ML-DSA-44 secret key, beside its Ed25519 seed.
     *
     * @param value the secret key
     * @return these options
     */
    public RobotGrantOptions mldsaSecretKey(byte[] value) {
        mldsaSecretKey = value;
        return this;
    }

    /**
     * The operator's ML-DSA-44 public key.
     *
     * @param value the public key
     * @return these options
     */
    public RobotGrantOptions mldsaPublicKey(byte[] value) {
        mldsaPublicKey = value;
        return this;
    }

    /**
     * Both proofs, Ed25519 and ML-DSA (true by default). False signs both
     * grants with the Ed25519 key alone, which a robot accepts only when its
     * guard runs with {@code postQuantum(false)} too.
     *
     * @param value whether both proofs are signed
     * @return these options
     */
    public RobotGrantOptions postQuantum(boolean value) {
        postQuantum = value;
        return this;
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

    String robot() {
        return robot;
    }

    List<String> tools() {
        return tools;
    }

    Map<String, ?> area() {
        return area;
    }

    Duration valid() {
        return valid;
    }

    Map<String, ?> limits() {
        return limits;
    }

    Map<String, ?> rate() {
        return rate;
    }

    List<String> needsApproval() {
        return needsApproval;
    }

    String resource() {
        return resource;
    }

    String grantId() {
        return grantId;
    }
}
