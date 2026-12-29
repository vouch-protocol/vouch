package com.vouchprotocol.core;

/**
 * Why a certificate names no workload. {@link #reason} is a fixed code, the same
 * in every SDK: "svid_unavailable", "svid_malformed", "svid_expired",
 * "svid_not_yet_valid", "svid_untrusted" or "trust_domain_not_accepted".
 */
public final class PeerCertificateException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final String reason;

    PeerCertificateException(String reason) {
        super(reason);
        this.reason = reason;
    }

    /** @return the fixed code */
    public String reason() {
        return reason;
    }
}
