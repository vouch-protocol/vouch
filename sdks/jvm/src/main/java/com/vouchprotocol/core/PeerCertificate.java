package com.vouchprotocol.core;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;
import java.util.logging.Logger;

/**
 * Reads the caller's SPIFFE ID from the client certificate of its TLS
 * connection, with the same rules as the Python SDK: exactly one URI subject
 * alternative name, a SPIFFE ID with a path; no CA; inside its validity window;
 * and a chain to an authority of the trust domain its own ID names.
 *
 * <p>The certificate comes from your TLS layer, which checked that the client
 * holds its key, never from a header. Give it to a guard as
 * {@code new Guard.Options().peerCertificate(reader)} and set
 * {@link Call#peerCertificate} on each call.
 */
public final class PeerCertificate {
    private static final Logger LOGGER = Logger.getLogger("vouch.guard");

    private final Map<String, Object> bundles = new LinkedHashMap<>();
    private final Predicate<SignatureCheck> verify;
    private final GuardNative.Core core;
    private final Map<String, List<String>> kept = new LinkedHashMap<>();
    private final Set<String> told = new HashSet<>();

    /**
     * Accepted: ECDSA P-256 or P-384 with SHA-256 or SHA-384, and RSA of 2048
     * to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, -65 and
     * -87. Signatures are checked with Java's own cryptography, and ML-DSA ones
     * in the core.
     *
     * @param bundles for each trust domain you accept, the PEM text of its
     *     certificate authorities
     */
    public PeerCertificate(Map<String, String> bundles) {
        this(bundles, PeerCertificate::verifyWithJava);
    }

    /**
     * @param bundles for each trust domain you accept, the PEM text of its
     *     certificate authorities
     * @param verify says whether the key signed the message
     */
    public PeerCertificate(Map<String, String> bundles, Predicate<SignatureCheck> verify) {
        this(bundles, verify, GuardNative.CORE);
    }

    PeerCertificate(Map<String, String> bundles, Predicate<SignatureCheck> verify, GuardNative.Core core) {
        this.bundles.putAll(Objects.requireNonNull(bundles, "bundles"));
        this.verify = Objects.requireNonNull(verify, "verify");
        this.core = core;
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "peerId");
        request.put("bundles", this.bundles);
        GuardNative.ask(core::guardRules, request);
    }

    /**
     * @param chain what the client showed, in DER ({@code getEncoded()}), leaf first
     * @return the SPIFFE ID
     * @throws PeerCertificateException when the certificate names no workload
     */
    public String read(List<byte[]> chain) {
        return read(chain, Instant.now());
    }

    /**
     * {@link #read(List)} at a time of your choosing.
     *
     * @param chain the certificates, in DER, leaf first
     * @param at the time
     * @return the SPIFFE ID
     */
    public String read(List<byte[]> chain, Instant at) {
        List<Object> certificates = new ArrayList<>();
        for (byte[] one : chain) {
            certificates.add(Base64.getEncoder().encodeToString(one == null ? new byte[0] : one));
        }
        List<Object> answers = new ArrayList<>();
        // One look at what was kept, for the whole read: every round asks the
        // same questions in the same order. The core reads the leaf's domain only.
        Map<String, Object> kept = keptCertificates();
        // The search asks at most 64 signatures, twice over.
        for (int round = 0; round <= 128; round++) {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "peerId");
            request.put("bundles", bundles);
            request.put("chain", certificates);
            request.put("nowMs", at.toEpochMilli());
            request.put("kept", kept);
            request.put("answers", answers);
            Map<String, Object> answer = GuardNative.ask(core::guardRules, request);
            if ("verify".equals(answer.get("next"))) {
                // Each answer names the question it answers.
                Map<String, Object> one = new LinkedHashMap<>();
                one.put("question", answer.get("question"));
                one.put("yes", ask(answer));
                answers.add(one);
                continue;
            }
            Object id = answer.get("spiffeId");
            if (!(id instanceof String)) {
                Object reason = answer.get("reason");
                Object detail = answer.get("detail");
                throw new PeerCertificateException(reason instanceof String ? (String) reason : "svid_untrusted",
                        detail instanceof String ? (String) detail : null);
            }
            keep((String) id, GuardNative.texts(answer.get("kept")));
            return (String) id;
        }
        throw new PeerCertificateException("svid_untrusted");
    }

    /**
     * {@link #read(List)}, but null on any refusal, said once to the log for
     * each reason. Only the first one of a reason says its detail too: a detail
     * can quote what the client sent, so it is never what counts as the same thing.
     *
     * @param chain the certificates, in DER, leaf first
     * @param at the time
     * @return the SPIFFE ID, or null
     */
    public String readOrNull(List<byte[]> chain, Instant at) {
        String reason;
        String why;
        try {
            return read(chain, at);
        } catch (PeerCertificateException e) {
            reason = e.reason();
            why = e.getMessage();
        } catch (RuntimeException e) {
            reason = "svid_malformed";
            why = reason;
        }
        synchronized (told) {
            if (told.add(reason)) {
                LOGGER.warning("Vouch Protocol: a call's client certificate names no workload this server accepts ("
                        + why + ")");
            }
        }
        return null;
    }

    private boolean ask(Map<String, Object> question) {
        try {
            Base64.Decoder b64 = Base64.getDecoder();
            return verify.test(new SignatureCheck((String) question.get("algorithm"),
                    b64.decode((String) question.get("publicKey")), b64.decode((String) question.get("message")),
                    b64.decode((String) question.get("signature"))));
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean verifyWithJava(SignatureCheck check) {
        String algorithm = check.algorithm();
        String hash = "SHA" + algorithm.substring(algorithm.lastIndexOf('-') + 4);
        try {
            boolean ec = algorithm.startsWith("ecdsa-");
            PublicKey key = KeyFactory.getInstance(ec ? "EC" : "RSA")
                    .generatePublic(new X509EncodedKeySpec(check.publicKey()));
            Signature signature;
            if (algorithm.startsWith("rsa-pss-")) {
                signature = Signature.getInstance("RSASSA-PSS");
                String dashed = "SHA-" + hash.substring(3);
                signature.setParameter(new PSSParameterSpec(dashed, "MGF1", new MGF1ParameterSpec(dashed),
                        Integer.parseInt(hash.substring(3)) / 8, 1));
            } else {
                signature = Signature.getInstance(hash + (ec ? "withECDSA" : "withRSA"));
            }
            signature.initVerify(key);
            signature.update(check.message());
            return signature.verify(check.signature());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private Map<String, Object> keptCertificates() {
        Map<String, Object> all = new LinkedHashMap<>();
        synchronized (kept) {
            kept.forEach((domain, list) -> all.put(domain, new ArrayList<Object>(list)));
        }
        return all;
    }

    // Remember the certificates that signed a leaf: a resumed TLS session shows the leaf alone.
    // Each is checked again whenever it is used.
    private void keep(String id, List<String> between) {
        String domain = id.split("/")[2];
        synchronized (kept) {
            List<String> list = kept.computeIfAbsent(domain, d -> new ArrayList<>());
            for (String cert : between) {
                if (!list.contains(cert)) {
                    list.add(cert);
                }
            }
            while (list.size() > 32) {
                list.remove(0);
            }
        }
    }
}
