package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.util.Base64;

/** A did:key is the public key itself, so it needs no registry and no network. */
public final class DidKey {

    private DidKey() {}

    public static boolean isDidKey(String did) {
        return did != null && did.startsWith("did:key:");
    }

    /** The did:key of a 32-byte Ed25519 public key. */
    public static String didKeyFromEd25519Public(byte[] publicKey) {
        if (publicKey == null || publicKey.length != 32) {
            throw new Vouch.VouchException("Ed25519 public key must be 32 bytes");
        }
        Object problem = Multikey.ask(map("op", "ed25519KeyProblem",
                "publicKey", Base64.getEncoder().encodeToString(publicKey))).get("problem");
        if (problem != null) throw new Vouch.VouchException((String) problem);
        return "did:key:" + Multikey.encodeEd25519Public(publicKey);
    }

    /** The Ed25519 public key a did:key carries. */
    public static byte[] ed25519PublicFromDidKey(String did) {
        if (!isDidKey(did)) throw new Vouch.VouchException("not a did:key identifier");
        Multikey.Decoded decoded = Multikey.decode(did.substring("did:key:".length()));
        if (!"Ed25519".equals(decoded.algorithm())) {
            throw new Vouch.VouchException("unsupported did:key algorithm: " + decoded.algorithm());
        }
        return decoded.publicKey();
    }
}
