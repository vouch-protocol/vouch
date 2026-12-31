package com.vouchprotocol.core;

/**
 * A job store that counts signed calls somewhere else, such as a vitals
 * service ({@link VitalsJobStore}). A {@link Guard} given one hands it the
 * signed call in place of {@link JobStore#take} and {@link JobStore#free}, and
 * takes a last look there right before it allows a call it counted.
 * Everything goes in and out as JSON text.
 */
public interface SignedCallCounter {

    /**
     * Count one signed call.
     *
     * @param credentialJson the call's credential, as it came
     * @param argumentsJson the call's arguments, a JSON object
     * @param livePassJson the live pass that came with the call, or null
     * @param sessionProofJson the session proof that came with the call, or null
     * @param now a protocol time, or null for the clock
     * @return {@code {"answer", "full"?, "request"?}}, as a take (or a free call) says it
     */
    String count(String credentialJson, String argumentsJson, String livePassJson, String sessionProofJson,
            String now);

    /**
     * The counter's word on the call's card right now. Nothing is counted.
     *
     * @param credentialJson the call's credential, as it came
     * @param now a protocol time, or null for the clock
     * @return "allowed", "stopped", "paused" or "unavailable"
     */
    String lastLook(String credentialJson, String now);
}
