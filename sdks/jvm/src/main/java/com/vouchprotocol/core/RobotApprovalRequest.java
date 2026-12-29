package com.vouchprotocol.core;

import java.util.Map;

/**
 * One call waiting for a person's approval. The person signs a
 * physical-action approval for {@link #actionId()} and {@link #robotDid()}
 * ({@link VouchRobotics#buildActionApproval}), and the approve function
 * returns it.
 */
public final class RobotApprovalRequest {
    private final String tool;
    private final Map<String, Object> arguments;
    private final String actionId;
    private final String robotDid;
    private final String callId;
    private final String expires;
    private final Map<String, Object> world;

    RobotApprovalRequest(String tool, Map<String, Object> arguments, String actionId, String robotDid,
            String callId, String expires, Map<String, Object> world) {
        this.tool = tool;
        this.arguments = arguments;
        this.actionId = actionId;
        this.robotDid = robotDid;
        this.callId = callId;
        this.expires = expires;
        this.world = world;
    }

    /** @return the tool's name */
    public String tool() {
        return tool;
    }

    /** @return the arguments the tool would run with */
    public Map<String, Object> arguments() {
        return arguments;
    }

    /** @return the action id the approval must name */
    public String actionId() {
        return actionId;
    }

    /** @return the robot the approval must name */
    public String robotDid() {
        return robotDid;
    }

    /** @return the function call id */
    public String callId() {
        return callId;
    }

    /** @return when the request ends, as a protocol time */
    public String expires() {
        return expires;
    }

    /** @return the place in meters the image points were turned into, or null */
    public Map<String, Object> world() {
        return world;
    }
}
