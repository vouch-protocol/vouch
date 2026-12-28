package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The options of {@link Vouch#verifyWithKeys(String, VerifyOptions)}. The C++,
 * .NET and Swift SDKs use the same option names. Each setter returns this
 * object, so the options read as one line:
 *
 * <pre>{@code
 * Vouch.verifyWithKeys(credentialJson,
 *     new VerifyOptions().publicKeyB64(key).trustedRoot("did:web:yourcompany.com"));
 * }</pre>
 */
public final class VerifyOptions {

    // Read by Vouch.verifyWithKeys, in this package.
    String publicKeyB64;
    String mldsaPublicKeyB64;
    String slhdsa128PublicKeyB64;
    String now;
    long clockSkewSeconds = 30;
    /** The root DIDs, when they came without keys. */
    List<String> trustedRootDids = Collections.emptyList();
    /** The root DIDs with their keys, or null when they came without keys. */
    Map<String, String> trustedRootKeys;
    boolean requirePostQuantum = true;
    /** ML-DSA keys (base64) of grant issuers, by DID. */
    Map<String, String> mldsaKeys = Collections.emptyMap();

    /** The issuer's Ed25519 public key, base64. Required. */
    public VerifyOptions publicKeyB64(String publicKeyB64) {
        this.publicKeyB64 = publicKeyB64;
        return this;
    }

    /** The issuer's ML-DSA public key (ML-DSA-44 or ML-DSA-65), base64. Giving it makes the ML-DSA signature required. Default: none. */
    public VerifyOptions mldsaPublicKeyB64(String mldsaPublicKeyB64) {
        this.mldsaPublicKeyB64 = mldsaPublicKeyB64;
        return this;
    }

    /** The issuer's SLH-DSA public key (SLH-DSA-SHA2-128s), base64. Giving it makes the SLH-DSA signature required. Default: none. */
    public VerifyOptions slhdsa128PublicKeyB64(String slhdsa128PublicKeyB64) {
        this.slhdsa128PublicKeyB64 = slhdsa128PublicKeyB64;
        return this;
    }

    /** The time to check at, as protocol time text such as {@code 2026-12-01T10:01:00Z}. Default: the current time. */
    public VerifyOptions now(String now) {
        this.now = now;
        return this;
    }

    /** How far two clocks may differ, in seconds, from 0 to 120. Default: 30. */
    public VerifyOptions clockSkewSeconds(long clockSkewSeconds) {
        this.clockSkewSeconds = clockSkewSeconds;
        return this;
    }

    /**
     * Who may start a chain of grants: one DID. Default: nobody, so a
     * credential with a chain is refused. Each call to a {@code trustedRoot}
     * setter replaces what an earlier one set.
     */
    public VerifyOptions trustedRoot(String did) {
        List<String> one = new ArrayList<>();
        if (did != null) {
            one.add(did);
        }
        return roots(one, null);
    }

    /** Who may start a chain of grants: a list of DIDs. An empty list trusts nobody. */
    public VerifyOptions trustedRoot(Collection<String> dids) {
        return roots(dids == null ? new ArrayList<>() : new ArrayList<>(dids), null);
    }

    /** Who may start a chain of grants: a map from each DID to its Ed25519 public key (base64). An empty map trusts nobody. */
    public VerifyOptions trustedRoot(Map<String, String> keysByDid) {
        return roots(Collections.emptyList(), keysByDid == null ? new LinkedHashMap<>() : new LinkedHashMap<>(keysByDid));
    }

    /** Ask for a post-quantum signature (ML-DSA or SLH-DSA) on the credential and on every grant. Default: true. Set it to false to accept a credential with the Ed25519 signature alone. */
    public VerifyOptions requirePostQuantum(boolean requirePostQuantum) {
        this.requirePostQuantum = requirePostQuantum;
        return this;
    }

    /**
     * ML-DSA public keys (base64) of grant issuers, by DID: a grant whose issuer
     * has a key here has its ML-DSA signature checked. A did:key names only its
     * Ed25519 key, so pin each ML-DSA key here. Default: none.
     */
    public VerifyOptions mldsaKeys(Map<String, String> keysByDid) {
        this.mldsaKeys = keysByDid == null ? Collections.emptyMap() : new LinkedHashMap<>(keysByDid);
        return this;
    }

    private VerifyOptions roots(List<String> dids, Map<String, String> keys) {
        this.trustedRootDids = dids;
        this.trustedRootKeys = keys;
        return this;
    }
}
