package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.IntFunction;

/**
 * Signed media, covenants, and who made what.
 *
 * <p>Your program opens files and decodes pictures and sound. The core signs
 * and checks the bytes it is given, and never decodes a codec. Every method
 * takes the request's members, with the same names in every Vouch Protocol SDK,
 * and gives back the core's answer. {@code now} is the current time unless you
 * give it.
 */
public final class VouchMedia {
    private VouchMedia() {}

    /**
     * What only your program can do while a record is checked. With neither, a
     * did:key signer of a format 3.2 record is checked offline.
     */
    public static final class MediaHost {
        final IntFunction<String> pixelDigest;
        final Function<String, String> fetchDocument;

        public MediaHost() {
            this(null, null);
        }

        /**
         * @param pixelDigest the pixel digest of an older record, or null
         * @param fetchDocument the DID document of a did:web signer as JSON text, or null
         */
        public MediaHost(IntFunction<String> pixelDigest, Function<String, String> fetchDocument) {
            this.pixelDigest = pixelDigest;
            this.fetchDocument = fetchDocument;
        }
    }

    /** The marked sound and what was marked. */
    public static final class Marked {
        public final Map<String, Object> answer;
        public final byte[] sound;

        Marked(Map<String, Object> answer, byte[] sound) {
            this.answer = answer;
            this.sound = sound;
        }
    }

    private static Map<String, Object> run(String fn, Map<String, ?> members, boolean needsNow) {
        return VouchRules.media(VouchRules.request(fn, members, needsNow));
    }

    /** The SHA-256 digest of a file's bytes, as a record holds it. */
    public static String computeFileDigest(byte[] data) {
        return (String) VouchRules.bytes(VouchRules.one("fn", "fileDigest"), data.clone()).get("digest");
    }

    /**
     * Sign a file and get the record that goes beside it. {@code members} takes
     * "did", "displayName" and, as you like, "email", "claim", "exif", "parent",
     * "credentialType" and "credentials". The record carries two signatures: give the ML-DSA key as
     * "mldsaSecretKey" and "mldsaPublicKey" (standard base64), or "postQuantum": false for the
     * Ed25519 key alone.
     */
    public static Map<String, Object> signImageNative(byte[] data, byte[] seed, Map<String, ?> members) {
        Map<String, Object> all = new LinkedHashMap<>(members);
        all.put("seedB64", Base64.getEncoder().encodeToString(seed));
        all.put("fileDigest", computeFileDigest(data));
        return run("recordSign", all, true);
    }

    /**
     * Check the record that goes beside {@code data}. {@code members} takes
     * "publicKey" to pin the signer's key, "mldsaPublicKey" (a "u" Multikey) for the second
     * signature, "requirePostQuantum" false to read a record of 5.0.0, and "minVersion". The answer has
     * "valid", "reason", "did", "claimed", "keySource" and "warning".
     */
    public static Map<String, Object> verifyImageNative(
            byte[] data, String record, Map<String, ?> members, MediaHost host) {
        Map<String, Object> request = VouchRules.request("recordStep", members, true);
        request.put("record", record);
        request.put("canFetch", host.fetchDocument != null);
        Map<String, Object> digests = new LinkedHashMap<>();
        Map<String, Object> documents = new LinkedHashMap<>();
        for (int i = 0; i < 16; i++) {
            Map<String, Object> answers = VouchRules.one("digests", digests);
            answers.put("documents", documents);
            request.put("answers", answers);
            Map<String, Object> answer = VouchRules.media(request);
            if (!"need".equals(answer.get("next"))) {
                return answer;
            }
            Object version = answer.get("digest");
            if (version != null) {
                int number = ((Number) version).intValue();
                String digest = number == 4 ? computeFileDigest(data)
                        : host.pixelDigest == null ? null : host.pixelDigest.apply(number);
                digests.put(Integer.toString(number), digest);
            }
            Object wanted = answer.get("documents");
            for (Object did : wanted == null ? new ArrayList<>() : (List<?>) wanted) {
                documents.put((String) did,
                        host.fetchDocument == null ? null : host.fetchDocument.apply((String) did));
            }
        }
        throw new Vouch.VouchException("the check did not finish");
    }

    public static Map<String, Object> verifyImageNative(byte[] data, String record) {
        return verifyImageNative(data, record, new LinkedHashMap<String, Object>(), new MediaHost());
    }

    public static Map<String, Object> finishImageNative(Map<String, ?> members) {
        return run("recordFinish", members, false);
    }

    public static Map<String, Object> verifyMediaChain(Map<String, ?> members) {
        return run("chain", members, false);
    }

    public static Map<String, Object> suggestClaim(Map<String, ?> members) {
        return run("suggestClaim", members, true);
    }

    public static Map<String, Object> generateVerifyShortlink(Map<String, ?> members) {
        return run("badge", members, false);
    }

    public static Map<String, Object> signInferenceProvenance(Map<String, ?> members) {
        return run("provenanceSign", members, true);
    }

    public static Map<String, Object> verifyInferenceProvenance(Map<String, ?> members) {
        return run("provenanceVerify", members, false);
    }

    public static Map<String, Object> checkReplay(Map<String, ?> members) {
        return run("replayCheck", members, false);
    }

    public static Map<String, Object> outputDigest(Map<String, ?> members) {
        return run("outputDigest", members, false);
    }

    public static Map<String, Object> contextRoot(Map<String, ?> members) {
        return run("contextRoot", members, false);
    }

    public static Map<String, Object> observeAttribution(Map<String, ?> members) {
        return run("attributionObserve", members, true);
    }

    public static Map<String, Object> recordAttributionEdit(Map<String, ?> members) {
        return run("attributionRecord", members, true);
    }

    public static Map<String, Object> finalizeAttribution(Map<String, ?> members) {
        return run("attributionFinalize", members, true);
    }

    public static Map<String, Object> verifyAttributionManifest(Map<String, ?> members) {
        return run("attributionVerify", members, false);
    }

    public static Map<String, Object> blameAttribution(Map<String, ?> members) {
        return run("attributionBlame", members, false);
    }

    public static Map<String, Object> covenant(Map<String, ?> members) {
        return run("covenant", members, false);
    }

    public static Map<String, Object> checkCovenantCompliance(Map<String, ?> members) {
        return run("covenantCheck", members, true);
    }

    /**
     * What an identity signs for one file and its C2PA manifest. Its credential
     * carries both proofs by default: give "seedB64" with the identity's ML-DSA
     * key as "mldsaSecretKey" and "mldsaPublicKey" (standard base64).
     * "postQuantum": false signs with the Ed25519 key alone. A key held
     * elsewhere ("publicKeyB64") signs the Ed25519 proof alone, so it needs
     * "postQuantum": false.
     */
    public static Map<String, Object> bindMediaIdentity(Map<String, ?> members) {
        return run("identityBind", members, true);
    }

    /** {@link #bindMediaIdentity(AgentIdentity, Map, boolean)} with both proofs. */
    public static Map<String, Object> bindMediaIdentity(AgentIdentity identity, Map<String, ?> members) {
        return bindMediaIdentity(identity, members, true);
    }

    /**
     * The same for an identity you hold: its DID and keys go in for you. Both
     * proofs by default; {@code postQuantum} false signs with the Ed25519 key
     * alone, as an identity whose key is held elsewhere must. That identity's
     * key signs where it is held.
     */
    public static Map<String, Object> bindMediaIdentity(
            AgentIdentity identity, Map<String, ?> members, boolean postQuantum) {
        java.util.Objects.requireNonNull(identity, "identity");
        java.util.Objects.requireNonNull(members, "members");
        Map<String, Object> request = new LinkedHashMap<>(members);
        request.put("did", identity.did());
        request.put("postQuantum", postQuantum);
        if (!request.containsKey("now")) {
            request.put("now", java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString());
        }
        if (identity.heldElsewhere()) {
            request.put("publicKeyB64", identity.standardPublicKeyB64());
            Map<String, Object> prepared = bindMediaIdentity(request);
            request.put("issuedAt", prepared.get("issuedAt"));
            request.put("unsigned", prepared.get("unsigned"));
            request.put("signatureB64", identity.signElsewhere((String) prepared.get("signingInput")));
            return bindMediaIdentity(request);
        }
        request.put("seedB64", identity.seedB64());
        String secret = identity.mldsaSecretKeyB64();
        String pub = identity.mldsaPublicKeyB64();
        if (postQuantum && secret != null && pub != null) {
            request.put("mldsaSecretKey", secret);
            request.put("mldsaPublicKey", pub);
        }
        return bindMediaIdentity(request);
    }

    public static Map<String, Object> mediaManifest(Map<String, ?> members) {
        return run("manifest", members, true);
    }

    public static Map<String, Object> checkSignedMedia(Map<String, ?> members) {
        return run("selfCheck", members, false);
    }

    /**
     * One step of the check of a file's C2PA manifest. The identity needs its
     * ML-DSA proof by default: pin each identity's ML-DSA key as "mldsaKeys"
     * {DID: "u..." Multikey}. "requirePostQuantum": false accepts the Ed25519
     * proof alone from an identity whose ML-DSA key is not pinned.
     */
    public static Map<String, Object> c2paStep(Map<String, ?> members) {
        return run("c2paStep", members, true);
    }

    /** The C2PA store in the bytes of a PNG, JPEG, WAV or WebP file. */
    public static Map<String, Object> manifestStore(byte[] data, String mime) {
        Map<String, Object> request = VouchRules.one("fn", "manifestStore");
        request.put("mime", mime);
        return VouchRules.bytes(request, data.clone());
    }

    /**
     * Put a mark people do not hear into 16-bit mono sound ("sampleRate",
     * "did"). {@code sound} is left as it was; the marked copy comes back.
     */
    public static Marked embedWatermark(byte[] sound, Map<String, ?> members) {
        byte[] marked = sound.clone();
        Map<String, Object> answer =
                VouchRules.bytes(VouchRules.request("watermarkEmbed", members, true), marked);
        return new Marked(answer, marked);
    }

    /** Whether a sound holds a mark ("sampleRate"). A mark never names a signer. */
    public static Map<String, Object> detectWatermark(byte[] sound, Map<String, ?> members) {
        return VouchRules.bytes(VouchRules.request("watermarkDetect", members, false), sound.clone());
    }
}
