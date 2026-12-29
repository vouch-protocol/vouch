package com.vouchprotocol.core;

/**
 * What a guard needs from a job counter: {@link MemoryJobStore} for one
 * process, {@link FileJobStore} for every guard on this computer. Everything
 * goes in and out as JSON text.
 */
public interface JobStore {

    /**
     * The id a card's {@code countedAt.store} names.
     *
     * @return the store's id
     */
    String storeId();

    /**
     * Take what one limited or ask-first call needs, in one step. An owner's
     * approval counts only when it checks out at {@code now}.
     *
     * @param checkJson the core's job step for the call ({@code job.check})
     * @param argumentsJson the call's arguments, a JSON object
     * @param now a protocol time ({@code YYYY-MM-DDTHH:MM:SSZ}), or null for the clock
     * @return the answer, {@code {"answer", "full"?, "request"?, "usedApproval"?}}
     */
    String take(String checkJson, String argumentsJson, String now);

    /**
     * {@link #take(String, String, String)} on the clock.
     *
     * @param checkJson the core's job step for the call
     * @param argumentsJson the call's arguments, a JSON object
     * @return the answer
     */
    default String take(String checkJson, String argumentsJson) {
        return take(checkJson, argumentsJson, null);
    }

    /**
     * For a free call: allowed, or stopped.
     *
     * @param checkJson the core's job step for the call
     * @return the answer
     */
    String free(String checkJson);

    /**
     * Stop every card counted here, free lines too. With {@code stopJson}, the
     * owner's signed stop file, the store stops only when it checks out against
     * {@code cardJson} at {@code now} and the card is counted here: how a stop
     * reaches a device that counts on its own.
     *
     * @param stopJson the signed stop, or null to stop here and now
     * @param cardJson the card the stop is for, or null
     * @param now a protocol time, or null for the clock
     * @throws Vouch.VouchException when the stop does not check out; nothing is stopped then
     */
    void stop(String stopJson, String cardJson, String now);

    /** Stop every card counted here, free lines too. */
    default void stop() {
        stop(null, null, null);
    }

    /**
     * The counts, the requests and the family.
     *
     * @return {@code {"storeId", "stopped", "lines", "requests", "members"}}, as JSON text
     */
    String read();

    /**
     * Keep the owner's approval of request {@code n}, once the core has checked it.
     *
     * @param n the request's number, from 1
     * @param approvalJson the owner's signed yes
     * @param cardJson the card the request is under
     * @param now a protocol time, or null for the clock
     * @throws RuntimeException when the yes does not check out, or the request is used or approved already
     */
    void approve(long n, String approvalJson, String cardJson, String now);
}
