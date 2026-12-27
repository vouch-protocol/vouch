package com.vouchprotocol.core;

/**
 * One question the certificate check of {@link PeerCertificate} asks: did this
 * key sign these bytes?
 */
public final class SignatureCheck {
    private final String algorithm;
    private final byte[] publicKey;
    private final byte[] message;
    private final byte[] signature;

    SignatureCheck(String algorithm, byte[] publicKey, byte[] message, byte[] signature) {
        this.algorithm = algorithm;
        this.publicKey = publicKey;
        this.message = message;
        this.signature = signature;
    }

    /**
     * The signature algorithm.
     *
     * @return "ecdsa-sha256", "ecdsa-sha384", "ecdsa-sha512", "rsa-sha256",
     *     "rsa-sha384", "rsa-sha512", "rsa-pss-sha256", "rsa-pss-sha384" or
     *     "rsa-pss-sha512". Ed25519 is checked in the core.
     */
    public String algorithm() {
        return algorithm;
    }

    /**
     * The signer's key.
     *
     * @return a DER SubjectPublicKeyInfo
     */
    public byte[] publicKey() {
        return publicKey.clone();
    }

    /**
     * What was signed.
     *
     * @return the bytes
     */
    public byte[] message() {
        return message.clone();
    }

    /**
     * The signature to check.
     *
     * @return it as the certificate holds it (ECDSA in DER)
     */
    public byte[] signature() {
        return signature.clone();
    }
}
