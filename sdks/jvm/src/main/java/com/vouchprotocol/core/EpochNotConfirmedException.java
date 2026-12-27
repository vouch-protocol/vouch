package com.vouchprotocol.core;

import java.util.List;

/**
 * A worker's epoch is not stored and confirmed by every tool (new in the next
 * release). Do not issue grants for the worker, and do not take its tasks as
 * ended.
 */
public final class EpochNotConfirmedException extends LimitRefusedException {

    private static final long serialVersionUID = 1L;

    EpochNotConfirmedException(List<String> reasons) {
        super(reasons, null);
    }
}
