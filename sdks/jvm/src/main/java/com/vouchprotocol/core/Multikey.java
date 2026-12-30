package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.util.Base64;
import java.util.Map;

/** A public key as one short text. */
public final class Multikey {

    /** A decoded public key: "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" or "SLH-DSA-SHA2-128s", and its bytes. */
    public static final class Decoded {
        private final String algorithm;
        private final byte[] publicKey;

        private Decoded(String algorithm, byte[] publicKey) {
            this.algorithm = algorithm;
            this.publicKey = publicKey;
        }

        public String algorithm() { return algorithm; }

        public byte[] publicKey() { return publicKey.clone(); }
    }

    private Multikey() {}

    static Map<String, Object> ask(Map<String, Object> request) {
        return TrustNative.ask(TrustNative::proof, request, Vouch.VouchException::new);
    }

    private static String encode(String algorithm, byte[] publicKey) {
        return (String) ask(map("op", "multikeyEncode", "algorithm", algorithm,
                "publicKey", Base64.getEncoder().encodeToString(publicKey))).get("multikey");
    }

    public static String encodeEd25519Public(byte[] publicKey) { return encode("Ed25519", publicKey); }

    /** An ML-DSA public key as a Multikey. The key's length says its level: 1312 bytes is ML-DSA-44, 1952 ML-DSA-65, 2592 ML-DSA-87. */
    public static String encodeMldsaPublic(byte[] publicKey) {
        int length = publicKey == null ? 0 : publicKey.length;
        return encode(length == 1952 ? "ML-DSA-65" : length == 2592 ? "ML-DSA-87" : "ML-DSA-44", publicKey);
    }

    public static String encodeSlhdsa128Public(byte[] publicKey) { return encode("SLH-DSA-SHA2-128s", publicKey); }

    /** Read a public key. A private key, a wrong length or a weak Ed25519 key throws. */
    public static Decoded decode(String multikey) {
        Map<String, Object> answer = ask(map("op", "multikeyDecode", "multikey", multikey));
        return new Decoded((String) answer.get("algorithm"),
                Base64.getDecoder().decode((String) answer.get("publicKey")));
    }

    public static String algorithmOf(String multikey) { return decode(multikey).algorithm(); }
}
