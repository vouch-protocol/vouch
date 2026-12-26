package com.vouchprotocol.core;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Revocations kept in this process. They are gone after a restart. */
public final class MemoryRevocationStore implements RevocationStore {
    /** By DID, the time from which the revocation counts. */
    private final Map<String, Instant> own = new ConcurrentHashMap<>();
    private final Clock clock;

    /** An empty store. */
    public MemoryRevocationStore() {
        this(Clock.systemUTC());
    }

    MemoryRevocationStore(Clock clock) {
        this.clock = clock;
    }

    @Override
    public boolean isRevoked(String did) {
        Instant from = own.get(did);
        return from != null && !clock.instant().truncatedTo(ChronoUnit.SECONDS).isBefore(from);
    }

    @Override
    public void revoke(String did, Instant effectiveFrom) {
        own.put(did, effectiveFrom == null ? Instant.MIN : effectiveFrom);
    }

    @Override
    public void reinstate(String did) {
        own.remove(did);
    }
}
