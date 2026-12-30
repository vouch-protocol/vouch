package com.vouchprotocol.core;

/**
 * Why a certificate names no workload. {@link #reason} is a fixed code, the same
 * in every SDK: "svid_unavailable", "svid_malformed", "svid_expired",
 * "svid_not_yet_valid", "svid_untrusted" or "trust_domain_not_accepted".
 */
public final class PeerCertificateException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final String reason;

    private final String detail;

    PeerCertificateException(String reason) {
        this(reason, null);
    }

    PeerCertificateException(String reason, String detail) {
        super(detail == null ? reason : reason + ": " + detail);
        this.reason = reason;
        this.detail = detail;
    }

    /** @return the fixed code */
    public String reason() {
        return reason;
    }

    /**
     * @return more in plain words, when there is more to say (an algorithm or a
     *     key that is not accepted), else null
     */
    public String detail() {
        return detail;
    }
}
