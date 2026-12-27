package com.vouchprotocol.core;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * DIDs you revoked, and the lists that domains publish about their own agents.
 * Give it to a guard with {@code new Guard.Options().revocationRegistry(registry)}.
 */
public final class RevocationRegistry {

    /** The HTTP status and the body of one domain's revocation list. */
    public static final class ListResponse {
        private final int status;
        private final byte[] body;

        /**
         * One answer.
         *
         * @param status the HTTP status
         * @param body the body
         */
        public ListResponse(int status, byte[] body) {
            this.status = status;
            this.body = Objects.requireNonNull(body, "body").clone();
        }
    }

    /** Gets one address over https, with no redirects and a time and size limit of its own. */
    @FunctionalInterface
    public interface Fetch {
        /**
         * Get it.
         *
         * @param url the address of the list
         * @return the status and the body
         * @throws Exception when it could not be had
         */
        ListResponse get(String url) throws Exception;
    }

    private final RevocationStore own;
    private final Fetch fetch;
    private final Clock clock;

    /** A registry of your own list only. */
    public RevocationRegistry() {
        this(null, Clock.systemUTC());
    }

    /**
     * A registry that keeps your revocations in your own store.
     *
     * @param domainLists how to get an address, or null to ask no domain
     * @param store where your revocations are kept
     */
    public RevocationRegistry(Fetch domainLists, RevocationStore store) {
        this(domainLists, Clock.systemUTC(), Objects.requireNonNull(store, "store"));
    }

    /**
     * A registry that also asks the domain of a did:web or did:webvh for its
     * list at {@code /.well-known/did-revocations.json}.
     *
     * @param domainLists how to get an address
     */
    public RevocationRegistry(Fetch domainLists) {
        this(Objects.requireNonNull(domainLists, "domainLists"), Clock.systemUTC());
    }

    RevocationRegistry(Fetch fetch, Clock clock) {
        this(fetch, clock, new MemoryRevocationStore(clock));
    }

    private RevocationRegistry(Fetch fetch, Clock clock, RevocationStore store) {
        this.own = store;
        this.fetch = fetch;
        this.clock = clock;
    }

    /**
     * Revoke a DID at once.
     *
     * @param did the DID
     */
    public void revoke(String did) {
        revoke(did, null);
    }

    /**
     * Revoke a DID from a time on.
     *
     * @param did the DID
     * @param effectiveFrom the time, or null for at once
     */
    public void revoke(String did, Instant effectiveFrom) {
        own.revoke(did, effectiveFrom);
    }

    /**
     * Take a DID off your own list. A domain's list is not changed.
     *
     * @param did the DID
     */
    public void reinstate(String did) {
        own.reinstate(did);
    }

    /**
     * Whether a DID is revoked.
     *
     * @param did the DID
     * @return true when it is
     * @throws Exception when nobody can say
     */
    public boolean isRevoked(String did) throws Exception {
        if (own.isRevoked(did)) {
            return true;
        }
        if (fetch == null) {
            return false;
        }
        Map<String, Object> ask = new LinkedHashMap<>();
        ask.put("fn", "registryAddress");
        ask.put("did", did);
        Map<String, Object> address = GuardNative.ask(GuardNative.CORE::guardRules, ask);
        Object url = address.get("url");
        if (url == null && address.containsKey("url")) {
            return false;
        }
        ListResponse got = fetch.get((String) url);
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Map<String, Object> read = new LinkedHashMap<>();
        read.put("fn", "registryRead");
        read.put("did", did);
        read.put("status", got.status);
        read.put("body", Map.of("b64", Base64.getEncoder().encodeToString(got.body)));
        read.put("now", now.toString());
        Object revoked = GuardNative.ask(GuardNative.CORE::guardRules, read).get("revoked");
        if (!(revoked instanceof Boolean)) {
            throw new IllegalStateException("the revocation list cannot be used");
        }
        return (Boolean) revoked;
    }
}
