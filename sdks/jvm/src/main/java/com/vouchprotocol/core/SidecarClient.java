package com.vouchprotocol.core;

import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Asks the signing sidecar to sign, so the key stays out of this program. A
 * token goes over https to any host, and over plain http only to a nearby
 * sidecar: this machine, a private or link-local address, or a one-word name
 * whose addresses are all filtered to those. No proxy is used and no redirect
 * is followed.
 */
public final class SidecarClient {

    /** The sidecar refused a request, or could not be reached (status 0). */
    public static final class SidecarException extends RuntimeException {
        public final int status;
        public final String reason;

        SidecarException(int status, String reason) {
            super(status != 0 ? "sidecar answered " + status + ": " + reason : reason);
            this.status = status;
            this.reason = reason;
        }

        /** What to do next, or null. */
        public String help() {
            return Vouch.helpFor(reason, null);
        }

        /** One fixed word when a grant is the reason, or null. */
        public String code() {
            return Vouch.codeFor(reason, null);
        }
    }

    /** What {@link #sign(String, SignOptions)} can also say. */
    public static final class SignOptions {
        private Integer validSeconds;
        private String parentCredential;
        private Integer reputationScore;
        private String credentialStatus;
        private boolean postQuantum = true;

        public SignOptions validSeconds(int value) {
            validSeconds = value;
            return this;
        }

        /** The grant, or the grant chain root first, to act under, as JSON. */
        public SignOptions parentCredential(String value) {
            parentCredential = value;
            return this;
        }

        public SignOptions reputationScore(int value) {
            reputationScore = value;
            return this;
        }

        public SignOptions credentialStatus(String json) {
            credentialStatus = json;
            return this;
        }

        /** Ask for post-quantum signatures too. Default: true. False asks for the Ed25519 signature alone. */
        public SignOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }
    }

    private final String url;
    private final String token;
    private final boolean fromFile;
    private final double timeoutSeconds;
    private final VouchFetch.VouchNetwork network;
    private final String problem;

    /** The sidecar VOUCH_SIDECAR_URL names, else the one on this machine. */
    public SidecarClient() {
        this(null, null, 10, null);
    }

    /**
     * @param url the sidecar's address, or null for VOUCH_SIDECAR_URL, else http://127.0.0.1:8877
     * @param token the bearer token, "" for none, or null for VOUCH_SIDECAR_TOKEN, else the saved
     *     token file, which is sent to this machine only
     * @param timeoutSeconds how long one call may take; infinity for no limit
     * @param network how names are looked up and connections made, or null
     */
    public SidecarClient(String url, String token, double timeoutSeconds, VouchFetch.VouchNetwork network) {
        if (Double.isNaN(timeoutSeconds) || timeoutSeconds < 0) {
            throw new IllegalArgumentException("timeout is a number of seconds, or infinity for no limit");
        }
        String named = url != null && !url.isEmpty() ? url : System.getenv("VOUCH_SIDECAR_URL");
        if (named == null || named.isEmpty()) named = "http://127.0.0.1:8877";
        this.url = named.replaceAll("/+$", "");
        this.timeoutSeconds = timeoutSeconds;
        this.network = network == null ? new VouchFetch.VouchNetwork() : network;
        String found = token != null ? token.trim() : System.getenv("VOUCH_SIDECAR_TOKEN");
        boolean saved = false;
        String why = null;
        if (found != null) found = found.trim();
        if (token == null && (found == null || found.isEmpty())) {
            try {
                found = (String) AgentIdentity.coreStore(VouchCalls.request("fn", "sidecarToken")).get("token");
                saved = found != null;
            } catch (AgentIdentity.AgentIdentityException e) {
                why = e.getMessage();
            }
        }
        this.token = found;
        this.fromFile = saved;
        this.problem = why;
    }

    private static Object read(String json, String name) {
        try {
            return JsonReader.parseStrict(json);
        } catch (IllegalArgumentException e) {
            throw new SidecarException(0, name + " is not valid JSON");
        }
    }

    /**
     * Ask the sidecar to sign {@code intent} (JSON). Returns the credential, or
     * the whole grant chain when the intent names a delegatee.
     */
    public String sign(String intent) {
        return sign(intent, new SignOptions());
    }

    public String sign(String intent, SignOptions options) {
        Map<String, Object> body = VouchCalls.request(
                "intent", read(intent, "intent"),
                "validSeconds", options.validSeconds == null ? null : (long) options.validSeconds,
                "parentCredential", options.parentCredential == null ? null
                        : read(options.parentCredential, "parent_credential"),
                "reputationScore", options.reputationScore == null ? null : (long) options.reputationScore,
                "credentialStatus", options.credentialStatus == null ? null
                        : read(options.credentialStatus, "credential_status"));
        return call("POST", options.postQuantum ? "/sign/hybrid" : "/sign", body);
    }

    /** Ask the sidecar to sign a piece of text. */
    public String signContent(String content) {
        return call("POST", "/sign/content", VouchCalls.request("content", content));
    }

    public String health() {
        return call("GET", "/health", null);
    }

    public String did() {
        return call("GET", "/did", null);
    }

    public String publicKeys() {
        return call("GET", "/pubkey", null);
    }

    private String call(String method, String path, Map<String, Object> body) {
        if (problem != null) throw new SidecarException(0, problem);
        String unreachable = "cannot reach the sidecar at " + url + ": ";
        Map<String, Object> at;
        try {
            at = AgentIdentity.coreRule(GuardNative.write(VouchCalls.request("fn", "sidecarRequest", "url", url,
                    "method", method, "path", path, "body", body, "token",
                    token == null || token.isEmpty() ? null : token, "savedToken", fromFile)));
        } catch (AgentIdentity.AgentIdentityException | IllegalArgumentException e) {
            throw new SidecarException(0, e.getMessage());
        }
        if (at.get("refusal") != null) throw new SidecarException(0, (String) at.get("refusal"));
        String host = (String) at.get("host");
        int port = ((Number) at.get("port")).intValue();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                (long) (Math.min(timeoutSeconds, 1e9) * 1000));
        try {
            InetAddress[] found;
            if (at.get("addresses") instanceof List) {
                found = parse((List<?>) at.get("addresses"));
            } else {
                found = network.addresses(host, deadline);
            }
            if (at.get("privateOnly") != null) {
                List<String> ips = new ArrayList<>();
                Arrays.stream(found).forEach(ip -> ips.add(ip.getHostAddress()));
                Map<String, Object> kept = AgentIdentity.coreRule(
                        GuardNative.write(VouchCalls.request("fn", "nearbyAddresses", "ips", ips, "host", host)));
                if (kept.get("refusal") != null) throw new SidecarException(0, (String) kept.get("refusal"));
                found = parse((List<?>) kept.get("ips"));
            }
            byte[] bytes = Base64.getDecoder().decode((String) at.get("bytesB64"));
            try {
                String text = network.exchange(found, port, host, Boolean.TRUE.equals(at.get("tls")), bytes,
                        "sidecar", deadline);
                try {
                    JsonReader.parseStrict(text);
                } catch (IllegalArgumentException e) {
                    throw new SidecarException(0, unreachable + "the answer cannot be read as JSON");
                }
                return text;
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } catch (VouchFetch.SafeFetchException e) {
            if (e.status < 400 || e.status >= 600) throw new SidecarException(0, unreachable + e.getMessage());
            String why = e.getMessage();
            if (e.status == 401 && token != null && !token.isEmpty() && !Boolean.TRUE.equals(at.get("tokenSent"))) {
                why += " (the token in ~/.vouch/sidecar-token is sent only to a sidecar on this machine: "
                        + "pass the token as token or VOUCH_SIDECAR_TOKEN)";
            }
            throw new SidecarException(e.status, why);
        } catch (IOException | AgentIdentity.AgentIdentityException e) {
            throw new SidecarException(0, unreachable + e.getMessage());
        }
    }

    // The addresses the core or the filter gave: numbers, so nothing is looked up.
    private static InetAddress[] parse(List<?> ips) throws IOException {
        InetAddress[] out = new InetAddress[ips.size()];
        for (int i = 0; i < out.length; i++) out[i] = InetAddress.getByName((String) ips.get(i));
        return out;
    }
}
