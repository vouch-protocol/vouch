package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Sealed envelopes and signed routes. Nothing here connects to anything: you
 * give a {@link TransportManager} the transports that do. Every method takes
 * the request's members, with the same names in every Vouch Protocol SDK.
 */
public final class VouchTransport {
    private VouchTransport() {}

    /** A failure of a transport. Any other exception from it is noted and the next one tried. */
    public static class TransportError extends RuntimeException {
        public TransportError(String message) {
            super(message);
        }
    }

    /** This transport cannot reach the peer: try the next one. */
    public static final class TransportUnavailable extends TransportError {
        public TransportUnavailable(String message) {
            super(message);
        }
    }

    /** The envelope no longer matches its seal: stop, send nothing. */
    public static final class PayloadIntegrityError extends TransportError {
        public PayloadIntegrityError(String message) {
            super(message);
        }
    }

    /**
     * One way to reach a peer. It is addressed by DID, never by place, and must
     * not change the wire text it is given.
     */
    public interface Transport {
        /** A short lower-case name, such as {@code http}. */
        String name();

        boolean canRoute(String did);

        /** Where to reach the DID, or null to try the next transport. */
        String resolve(String did) throws Exception;

        String send(String wire, String to) throws Exception;
    }

    /** What a dispatch did. */
    public static final class DeliveryResult {
        public final String transport;
        public final String locator;
        public final String envelopeId;
        public final String response;
        /** Every transport tried, in order. */
        public final List<String> attempts;

        DeliveryResult(String transport, String locator, String envelopeId, String response,
                List<String> attempts) {
            this.transport = transport;
            this.locator = locator;
            this.envelopeId = envelopeId;
            this.response = response;
            this.attempts = attempts;
        }
    }

    /** Sends an envelope by the first transport that reaches the peer. */
    public static final class TransportManager {
        private final List<Transport> transports;

        public TransportManager(List<? extends Transport> transports) {
            if (transports.isEmpty()) {
                throw new IllegalArgumentException("TransportManager requires at least one transport");
            }
            this.transports = new ArrayList<>(transports);
        }

        /** The seal is checked first: an altered envelope is never routed. */
        public DeliveryResult dispatch(String wire) {
            Map<String, Object> opened;
            try {
                opened = openEnvelope(wire);
            } catch (PayloadIntegrityError altered) {
                throw new PayloadIntegrityError(
                        "envelope cargo no longer matches the digest it was sealed with");
            }
            String did = (String) opened.get("to");
            List<String> attempts = new ArrayList<>();
            String last = null;
            for (Transport transport : transports) {
                try {
                    if (!transport.canRoute(did)) {
                        continue;
                    }
                    attempts.add(transport.name());
                    String to = transport.resolve(did);
                    if (to == null) {
                        continue;
                    }
                    String reply = transport.send(wire, to);
                    Object id = opened.get("envelopeId");
                    return new DeliveryResult(transport.name(), to, id == null ? "" : (String) id,
                            reply, attempts);
                } catch (PayloadIntegrityError fatal) {
                    throw fatal;
                } catch (TransportError failed) {
                    last = failed.getMessage();
                } catch (Exception failed) {
                    last = transport.name() + ": " + failed.getMessage();
                }
            }
            String tried = attempts.isEmpty() ? "none" : String.join(", ", attempts);
            throw new TransportError("no transport could deliver to " + did + " (tried: " + tried + ")"
                    + (last == null ? "" : ": " + last));
        }
    }

    private static Map<String, Object> run(
            String fn, Map<String, ?> members, boolean needsNow, Object... defaults) {
        return VouchRules.transport(VouchRules.request(fn, members, needsNow, defaults));
    }

    /**
     * Seal a credential ("from", "to", "payload" as JSON text, and as you like
     * "attestations" and "provenance"). The answer has the "wire" text to send.
     */
    public static Map<String, Object> buildEnvelope(Map<String, ?> members) {
        return run("envelopeSeal", members, true);
    }

    /** Read an envelope's wire text and check its seal. */
    public static Map<String, Object> openEnvelope(String wire) {
        Map<String, Object> answer = run("envelopeOpen", VouchRules.one("wire", wire), false);
        Object reason = answer.get("refused");
        if (reason != null) {
            if (Boolean.TRUE.equals(answer.get("altered"))) {
                throw new PayloadIntegrityError((String) reason);
            }
            throw new TransportError((String) reason);
        }
        return answer;
    }

    public static Map<String, Object> buildRouteRecord(Map<String, ?> members) {
        return run("routeBuild", members, true, "lastSeq", 0L);
    }

    public static Map<String, Object> finishRouteRecord(Map<String, ?> members) {
        return run("routeFinish", members, true);
    }

    public static Map<String, Object> verifyRouteRecord(Map<String, ?> members) {
        return run("routeVerify", members, true);
    }

    public static Map<String, Object> acceptRouteRecord(Map<String, ?> members) {
        return run("routeAccept", members, true, "highestSeq", null);
    }

    public static Map<String, Object> announceRoute(Map<String, ?> members) {
        return run("routeAnnounce", members, true, "held", null, "floor", null);
    }

    public static Map<String, Object> routeFloor(Map<String, ?> members) {
        return run("routeFloor", members, true);
    }

    public static String routeFingerprint(String did) {
        return (String) run("fingerprint", VouchRules.one("did", did), false).get("fingerprint");
    }

    /** The udna:// address of a DID's lane. A null facet means the default lane. */
    public static String udnaAddress(String did, String facet) {
        Map<String, Object> members = VouchRules.one("did", did);
        if (facet != null) {
            members.put("facet", facet);
        }
        return (String) run("address", members, false).get("address");
    }

    public static Map<String, Object> parseUdnaAddress(String address) {
        return run("address", VouchRules.one("address", address), false);
    }

    public static Map<String, Object> inboxUrl(String did) {
        return run("inbox", VouchRules.one("did", did), false);
    }
}
