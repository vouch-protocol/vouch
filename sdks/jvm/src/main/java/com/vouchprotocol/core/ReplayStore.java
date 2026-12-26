package com.vouchprotocol.core;

import java.time.Instant;

/**
 * Remembers the credentials a {@link Guard} has accepted, so that each one is
 * good for one call. Servers that share their work must share one store. Write
 * one over a database your servers already use, such as Redis, or use
 * {@link MemoryReplayStore} for a single process.
 */
@FunctionalInterface
public interface ReplayStore {

    /**
     * Mark a key as used, in one step that no other call can come between.
     * With Redis that is {@code SET key 1 NX PXAT expiresAt}.
     *
     * @param key names the credential
     * @param expiresAt keep the key until this moment, and at this moment too
     * @param now the time of the check
     * @return true when this is the first use of the key, false when it was used before
     * @throws Exception when the store cannot say. The guard then refuses the call.
     */
    boolean checkAndMark(String key, Instant expiresAt, Instant now) throws Exception;
}
