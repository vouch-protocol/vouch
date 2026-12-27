package com.vouchprotocol.core;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

/**
 * The highest authority epoch verified for each DID, from the AuthorityStates
 * its trusted authorities publish. Give it to a guard with
 * {@code new Guard.Options().authorityEpochs(epochs)}: each grant of a chain
 * must then hold its delegate's current epoch.
 */
public final class AuthorityEpochs {

    private static final String REFUSED = "the authority state does not verify under a trusted authority";

    private final Object trusted;
    private final Clock clock;
    /** Subject DID, then authority DID: the highest epoch it said. */
    private final Map<String, Map<String, Long>> highest = new HashMap<>();

    /**
     * Trust these authorities.
     *
     * @param trusted each authority's DID and its base64 Ed25519 key, or null for a did:key
     * @throws IllegalArgumentException when the list is empty or cannot be used
     */
    public AuthorityEpochs(Map<String, String> trusted) {
        this(new LinkedHashMap<>(trusted), Clock.systemUTC());
    }

    /**
     * Trust these authorities.
     *
     * @param trustedDidKeys their did:key DIDs
     * @throws IllegalArgumentException when the list is empty or cannot be used
     */
    public AuthorityEpochs(List<String> trustedDidKeys) {
        this(List.copyOf(trustedDidKeys), Clock.systemUTC());
    }

    /**
     * Trust these authorities.
     *
     * @param trustedDidKeys their did:key DIDs
     */
    public AuthorityEpochs(String... trustedDidKeys) {
        this(Arrays.asList(trustedDidKeys));
    }

    private AuthorityEpochs(Object trusted, Clock clock) {
        boolean empty = trusted instanceof Map ? ((Map<?, ?>) trusted).isEmpty() : ((List<?>) trusted).isEmpty();
        if (empty) {
            throw new IllegalArgumentException("trustedAuthorities is empty");
        }
        this.trusted = trusted;
        this.clock = clock;
        try {
            verify("{}"); // a list that cannot be read is found now
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("trustedAuthorities cannot be used: " + e.getMessage(), e);
        }
    }

    private Map<String, Object> verify(String state) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("trustedAuthorities", trusted);
        request.put("nowIso", clock.instant().truncatedTo(ChronoUnit.SECONDS).toString());
        request.put("clockSkewSeconds", 30);
        return JsonReader.objectStrict(Vouch.verifyAuthorityStateBound(state, GuardNative.write(request)));
    }

    /**
     * Verify a state under a trusted authority and keep its epoch.
     *
     * @param state the AuthorityState, as JSON text
     * @return its subject's highest epoch, which never goes down
     * @throws IllegalArgumentException when it does not verify
     */
    public long publish(String state) {
        Map<String, Object> answer;
        try {
            JsonReader.objectStrict(state); // a name twice is refused
            answer = verify(state);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(REFUSED, e);
        }
        if (!Boolean.TRUE.equals(answer.get("valid")) || !(answer.get("passport") instanceof Map)) {
            throw new IllegalArgumentException(REFUSED);
        }
        Map<String, Object> passport = GuardNative.object(answer.get("passport"));
        Object subject = passport.get("subjectDid");
        Object issuer = passport.get("issuerDid");
        Object epoch = passport.get("authorityEpoch");
        if (!(subject instanceof String) || !(issuer instanceof String) || !(epoch instanceof Long)) {
            throw new IllegalArgumentException(REFUSED);
        }
        synchronized (highest) {
            Map<String, Long> said = highest.computeIfAbsent((String) subject, k -> new LinkedHashMap<>());
            said.merge((String) issuer, (Long) epoch, Math::max);
            return said.values().stream().mapToLong(Long::longValue).max().getAsLong();
        }
    }

    /**
     * The highest epoch verified for a DID.
     *
     * @param did the DID
     * @return the epoch, or empty when none was
     */
    public OptionalLong epoch(String did) {
        return said(did).values().stream().mapToLong(Long::longValue).max();
    }

    /** What each authority said of a DID. */
    Map<String, Long> said(String did) {
        synchronized (highest) {
            return new LinkedHashMap<>(highest.getOrDefault(did, Map.of()));
        }
    }
}
