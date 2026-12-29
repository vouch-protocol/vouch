package com.vouchprotocol.core;

import java.util.Map;

/**
 * One robot tool: how its arguments map to the physical checks, and the
 * function that drives the hardware.
 *
 * <p>The spec is {@code {"name", "description"?, "parameters": {name: "number" | "integer" |
 * "boolean" | "string" | anything else for plain JSON}, "defaults"?: {name:
 * value}, "robotTool"?: {"position"?: [x, y, z names], "force"?, "speed"?,
 * "zone"?, "needsApproval"?, "imagePoints"?, "instruction"?}}}. A force or
 * speed is an argument name, a fixed number, or a list of argument names
 * whose vector size is checked. Left out, x, y, z, force_n, speed_mps and
 * zone are read by name. The description goes into the tool's declaration
 * ({@link RobotTools#declarations()}). Give the parameters as a map that keeps
 * its order (a {@code LinkedHashMap}), so the declaration lists the required
 * ones in that order.
 */
public final class RobotTool {

    /** The function that drives the hardware. Its answer goes back to the model as the output. */
    @FunctionalInterface
    public interface Runner {
        /**
         * Run the tool on the robot.
         *
         * @param call the checked arguments, the call id and any signed order
         * @return what goes back to the model (JSON: a map, list, text, number, true or false, or null)
         * @throws Exception when the tool failed; the model is told it failed
         */
        Object run(RobotCall call) throws Exception;
    }

    private final Map<String, ?> spec;
    private final Runner run;

    /**
     * A tool with its spec and the function that drives the hardware.
     *
     * @param spec the tool's spec (see the class notes)
     * @param run the function that drives the hardware
     */
    public RobotTool(Map<String, ?> spec, Runner run) {
        if (spec == null) {
            throw new IllegalArgumentException("each tool needs a spec");
        }
        if (run == null) {
            throw new IllegalArgumentException("each tool needs a run function");
        }
        this.spec = spec;
        this.run = run;
    }

    /**
     * The tool's spec.
     *
     * @return the spec
     */
    public Map<String, ?> spec() {
        return spec;
    }

    /**
     * The function that drives the hardware.
     *
     * @return the function
     */
    public Runner run() {
        return run;
    }
}
