package com.vouchprotocol.core;

import java.util.Map;

/**
 * What a robot tool function gets: the arguments it runs with (read and
 * checked, defaults filled in), the function call id and, for a hand-off
 * tool, the signed order to hand the robot's own controller with the
 * instruction (see {@link RobotTools#checkMotorCommand}).
 */
public final class RobotCall {
    private final Map<String, Object> arguments;
    private final String callId;
    private final Map<String, Object> order;

    RobotCall(Map<String, Object> arguments, String callId, Map<String, Object> order) {
        this.arguments = arguments;
        this.callId = callId;
        this.order = order;
    }

    /**
     * The arguments, read and checked, with defaults filled in.
     *
     * @return the arguments (they cannot be changed)
     */
    public Map<String, Object> arguments() {
        return arguments;
    }

    /**
     * The function call id.
     *
     * @return the call id
     */
    public String callId() {
        return callId;
    }

    /**
     * For a hand-off tool, the signed order for the robot's controller.
     *
     * @return the order, or null for any other tool
     */
    public Map<String, Object> order() {
        return order;
    }
}
