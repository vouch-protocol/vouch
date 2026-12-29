package com.vouchprotocol.core;

import java.util.List;

/** What {@link RobotTools#checkMotorCommand} found: send the command only when {@link #ok()}. */
public final class MotorCheck {
    private final boolean ok;
    private final List<String> reasons;
    private final String instruction;

    MotorCheck(boolean ok, List<String> reasons, String instruction) {
        this.ok = ok;
        this.reasons = List.copyOf(reasons);
        this.instruction = instruction;
    }

    /** @return true when the command may go to the motors */
    public boolean ok() {
        return ok;
    }

    /** @return why it may not, as short codes such as {@code outside_area} */
    public List<String> reasons() {
        return reasons;
    }

    /** @return the instruction the signed order carries */
    public String instruction() {
        return instruction;
    }
}
