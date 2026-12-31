package com.vouchprotocol.core;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * A live authority co-sign: for a critical action, the authority's quorum signs
 * its current state at the moment of that one action. Wire a FROST group's
 * signer in as the sign function, so the quorum must be reachable and willing
 * right now. Its signature is a plain Ed25519 signature, so the verifier needs
 * no FROST code. The same rules as the Python reference
 * ({@code build_live_authority_cosign}, {@code verify_live_authority_cosign}).
 */
public final class LiveCosign {
    /** How old a co-sign may be, in seconds, when nothing is said. */
    public static final long DEFAULT_MAX_AGE_SECONDS = 30;

    private static final DateTimeFormatter MICROS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'").withZone(ZoneOffset.UTC);

    private LiveCosign() {}

    /** What {@link #verify} found. */
    public static final class Result {
        private final boolean ok;
        private final String reason;
        private final Long authorityEpoch;
        private final String status;

        Result(boolean ok, String reason, Long authorityEpoch, String status) {
            this.ok = ok;
            this.reason = reason;
            this.authorityEpoch = authorityEpoch;
            this.status = status;
        }

        /** The co-sign is fresh, signed by the group key, for this nonce, and its status is active. */
        public boolean ok() {
            return ok;
        }

        /** A stable reason: "live co-sign fresh and valid", or why not, such as {@code cosign_nonce_mismatch}. */
        public String reason() {
            return reason;
        }

        /** The epoch the co-sign states, once its signature verified, or null. */
        public Long authorityEpoch() {
            return authorityEpoch;
        }

        /** The status the co-sign states, once its signature verified, or null. */
        public String status() {
            return status;
        }
    }

    /** {@link #build(String, long, Function, String, String, Instant)} with an active status, a fresh nonce, made now. */
    public static String build(String authorityDid, long authorityEpoch, Function<byte[], byte[]> sign) {
        return build(authorityDid, authorityEpoch, sign, "active", null, null);
    }

    /**
     * Make a live co-sign. {@code sign} gets the bytes to sign and gives back the
     * 64-byte Ed25519 signature. {@code nonce} binds it to one action: use the
     * nonce the verifier challenged you with. Null or empty makes a fresh one.
     * {@code created} null is now. Returns the co-sign as JSON.
     *
     * @throws Vouch.VouchException a status outside the five, an epoch outside 0
     *     to 2^53 - 1, or a sign function that failed or gave no 64-byte signature
     */
    public static String build(String authorityDid, long authorityEpoch, Function<byte[], byte[]> sign,
            String status, String nonce, Instant created) {
        if (sign == null) throw new Vouch.VouchException("a live co-sign needs a function that signs");
        Map<String, Object> prepare = new LinkedHashMap<>();
        prepare.put("fn", "liveCosignPrepare");
        prepare.put("authority", authorityDid);
        prepare.put("authorityEpoch", authorityEpoch);
        prepare.put("status", status == null ? "active" : status);
        prepare.put("nonce", nonce == null || nonce.isEmpty() ? null : nonce);
        prepare.put("created", AgentIdentity.iso(created == null ? Instant.now() : created));
        Map<String, Object> prepared = JsonReader.objectStrict(Vouch.authorityStateRules(GuardNative.write(prepare)));
        byte[] signature;
        try {
            signature = sign.apply(Base64.getDecoder().decode((String) prepared.get("signingInput")));
        } catch (RuntimeException e) {
            throw new Vouch.VouchException("the signing function did not sign");
        }
        Map<String, Object> attach = new LinkedHashMap<>();
        attach.put("fn", "liveCosignAttach");
        attach.put("cosign", prepared.get("cosign"));
        attach.put("signature", Base64.getEncoder().encodeToString(signature == null ? new byte[0] : signature));
        Map<String, Object> made = JsonReader.objectStrict(Vouch.authorityStateRules(GuardNative.write(attach)));
        return GuardNative.write(made.get("cosign"));
    }

    /** {@link #verify(String, byte[], String, long, Instant)} with the default age limit, now. */
    public static Result verify(String cosignJson, byte[] groupPublicKey, String expectedNonce) {
        return verify(cosignJson, groupPublicKey, expectedNonce, DEFAULT_MAX_AGE_SECONDS, null);
    }

    /**
     * Check a live co-sign for a critical action: the nonce you challenged with
     * (so an old co-sign cannot be replayed), its age (at most
     * {@code maxAgeSeconds}, and not from the future), the signature under the
     * 32-byte {@code groupPublicKey}, and an active status. Anything malformed
     * is a no, never an exception.
     */
    public static Result verify(String cosignJson, byte[] groupPublicKey, String expectedNonce, long maxAgeSeconds,
            Instant now) {
        Result malformed = new Result(false, "cosign_malformed", null, null);
        try {
            Object cosign = JsonReader.parseStrict(cosignJson);
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "verifyLiveCosign");
            request.put("cosign", cosign);
            request.put("groupPublicKey",
                    Base64.getEncoder().encodeToString(groupPublicKey == null ? new byte[0] : groupPublicKey));
            request.put("expectedNonce", expectedNonce);
            request.put("maxAgeSeconds", maxAgeSeconds);
            request.put("now", MICROS.format(now == null ? Instant.now() : now));
            Map<String, Object> answer = JsonReader.objectStrict(Vouch.authorityStateRules(GuardNative.write(request)));
            Object epoch = answer.get("authorityEpoch");
            Object status = answer.get("status");
            Object reason = answer.get("reason");
            return new Result(Boolean.TRUE.equals(answer.get("ok")),
                    reason instanceof String ? (String) reason : "cosign_malformed",
                    epoch instanceof Number ? ((Number) epoch).longValue() : null,
                    status instanceof String ? (String) status : null);
        } catch (RuntimeException e) {
            return malformed;
        }
    }
}
