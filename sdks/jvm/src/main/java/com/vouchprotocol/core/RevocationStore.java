package com.vouchprotocol.core;

import java.time.Instant;

/**
 * Where your own revocations are kept. {@link MemoryRevocationStore} keeps them
 * in this process. Write your own over Redis or a database to share them between
 * servers, or to keep them over a restart.
 */
public interface RevocationStore {
    /**
     * Whether a DID is revoked now.
     *
     * @param did the DID
     * @return true when it is
     * @throws Exception when the store cannot say; the guard then refuses the call
     */
    boolean isRevoked(String did) throws Exception;

    /**
     * Revoke a DID.
     *
     * @param did the DID
     * @param effectiveFrom the time it counts from, or null for at once
     */
    void revoke(String did, Instant effectiveFrom);

    /**
     * Take a DID off the list.
     *
     * @param did the DID
     */
    void reinstate(String did);
}
