package com.vouchprotocol.core;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Cross-device identity by per-device keys and delegation (the OSS path).
 *
 * The private key never travels. Each device mints its OWN key locally (see
 * {@link AgentIdentity#create}), and the user's root identity delegates scoped,
 * time-bound, revocable authority to that device's DID via
 * {@link #enrollDevice}. A device signs its own actions with its own key,
 * chained under the root grant, and {@link #verifyDelegatedChain} checks the
 * whole chain. Losing a device means revoking one delegation, not rotating
 * the whole identity, and no key is ever copied between devices.
 *
 * Mirrors {@code vouch.fleet} (Python), {@code fleet.ts} (TypeScript), and
 * {@code go-sidecar/signer/fleet.go} (Go).
 */
public final class VouchFleet {

    private static final int DEFAULT_VALID_SECONDS = 86400;
    private static final long DEFAULT_CLOCK_SKEW_SECONDS = 30;

    private VouchFleet() {}

    /**
     * Issue a delegation grant from the root agent to a device's DID. The
     * returned grant authorizes deviceDid to act within the given scope; the
     * device, holding its own key, signs its actions with this grant as the
     * parent of its own credential, chaining back to the root. The root never
     * sees or holds the device's key. The grant carries the Ed25519 proof and
     * the post-quantum proof.
     */
    public static String enrollDevice(AgentIdentity root, String deviceDid, String action, String target, String resource) {
        return enrollDevice(root, deviceDid, action, target, resource, DEFAULT_VALID_SECONDS);
    }

    public static String enrollDevice(AgentIdentity root, String deviceDid, String action, String target, String resource, int validSeconds) {
        return enrollDevice(root, deviceDid, action, target, resource, validSeconds, true);
    }

    /**
     * {@link #enrollDevice(AgentIdentity, String, String, String, String, int)},
     * with {@code postQuantum} false to sign the grant with the Ed25519 key
     * alone, as a root with no ML-DSA key must.
     */
    public static String enrollDevice(AgentIdentity root, String deviceDid, String action, String target, String resource,
            int validSeconds, boolean postQuantum) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String validFrom = AgentIdentity.iso(now);
        String validUntil = AgentIdentity.iso(now.plusSeconds(validSeconds));
        String credentialId = "urn:uuid:" + UUID.randomUUID();
        String unsigned = VouchCredentials.build(
                root.did(), action, target, resource, deviceDid, validFrom, validUntil, credentialId);
        return root.signBuilt(JsonReader.parse(unsigned), validFrom, postQuantum, "pass postQuantum false");
    }

    /** Reports whether an identifier (a device DID or a credential id) has been revoked. */
    public interface RevocationCheck {
        boolean isRevoked(String identifier);
    }

    /** The outcome of verifying a delegated device chain. */
    public static final class ChainResult {
        public final boolean ok;
        public final String reason;
        public final VouchCredentials.Credential leaf;
        public final String rootDid;
        /**
         * One fixed word for the refusal, such as {@code scope_exceeds_parent},
         * spelled the same in every language. Null when the chain was accepted,
         * or when the refusal has none. It can say more than {@link #reason}
         * does, so it is for your own code and your log. Read {@link #ok} to
         * decide.
         */
        public final String code;

        private ChainResult(
                boolean ok, String reason, VouchCredentials.Credential leaf, String rootDid, String code) {
            this.ok = ok;
            this.reason = reason;
            this.leaf = leaf;
            this.rootDid = rootDid;
            this.code = code;
        }

        private static ChainResult fail(String reason, VouchCredentials.Credential leaf, String code) {
            return new ChainResult(false, reason, leaf, null, code);
        }

        private static ChainResult ok(VouchCredentials.Credential leaf, String rootDid) {
            return new ChainResult(true, null, leaf, rootDid, null);
        }
    }

    /**
     * Verifies a delegation chain from a trusted root down to a leaf action.
     * credentials is ordered root-first: [rootGrant, ...intermediateGrants,
     * leafAction]. The check is the Rust core's, the same as the reference
     * {@code vouch.fleet.verify_delegated_chain}, with its refusal texts: every
     * credential is a JSON object; every credential is bound to the credential
     * before it (by its parentGrantDigest, or by the last link of the
     * delegationChain it embeds); every credential verifies (proof, window, and any embedded delegation chain,
     * which must start at a DID in trustedRoot), and its status when it carries
     * one; each step is authorized by the step before it (the child's issuer is
     * the parent's delegatee); no step is broader than the effective capability
     * above it on action, target, resource, rate or policy (omitted dimensions
     * are inherited); validity windows nest; and the leaf meets requireAction /
     * requireTarget / requireResource exactly. trustedRoot says who may issue
     * the first credential, under the name every Vouch Protocol SDK shares. It
     * maps an accepted root issuer DID to its base64 public key; the first
     * credential's issuer MUST appear there, and its keys resolve later issuers
     * before a did:key is decoded. An empty map trusts nobody. Each credential
     * needs its Ed25519 proof and its ML-DSA proof: a did:key names only its
     * Ed25519 key, so pin each ML-DSA key with the overload that takes
     * mldsaKeys. requirePostQuantum false there accepts the Ed25519 proof alone
     * from an issuer whose ML-DSA key is not pinned. revoked is asked about every
     * issuer, credential id and delegatee in the chain. Replay protection is
     * the caller's: mark the returned leaf in your replay store.
     */
    public static ChainResult verifyDelegatedChain(List<String> credentials, Map<String, String> trustedRoot) {
        return verifyDelegatedChain(credentials, trustedRoot, null, DEFAULT_CLOCK_SKEW_SECONDS, null, null, null);
    }

    public static ChainResult verifyDelegatedChain(
            List<String> credentials,
            Map<String, String> trustedRoot,
            RevocationCheck revoked,
            long clockSkewSeconds,
            String requireAction,
            String requireTarget,
            String requireResource) {
        return verifyDelegatedChain(credentials, trustedRoot, revoked, clockSkewSeconds,
                requireAction, requireTarget, requireResource, true, null);
    }

    /**
     * {@link #verifyDelegatedChain(List, Map, RevocationCheck, long, String, String, String)}
     * with the status check spelled out. A credential (or an embedded grant)
     * that carries credentialStatus is checked against statusListsJson, a JSON
     * object of statusListCredential URL to the list fetched from it; with no
     * lists (null) it is refused, as the reference refuses it offline.
     * checkStatus false skips the status check.
     */
    public static ChainResult verifyDelegatedChain(
            List<String> credentials,
            Map<String, String> trustedRoot,
            RevocationCheck revoked,
            long clockSkewSeconds,
            String requireAction,
            String requireTarget,
            String requireResource,
            boolean checkStatus,
            String statusListsJson) {
        return verifyDelegatedChain(credentials, trustedRoot, revoked, clockSkewSeconds, requireAction, requireTarget,
                requireResource, checkStatus, statusListsJson, null, true);
    }

    /**
     * {@link #verifyDelegatedChain(List, Map, RevocationCheck, long, String, String, String, boolean, String)}
     * with the post-quantum check spelled out. mldsaKeys maps a DID to its
     * ML-DSA public key (base64), as {@link AgentIdentity#mldsaPublicKeyB64()}
     * gives it. requirePostQuantum false accepts the Ed25519 proof alone from
     * an issuer whose ML-DSA key is not pinned; a proof set is still checked in
     * full.
     */
    public static ChainResult verifyDelegatedChain(
            List<String> credentials,
            Map<String, String> trustedRoot,
            RevocationCheck revoked,
            long clockSkewSeconds,
            String requireAction,
            String requireTarget,
            String requireResource,
            boolean checkStatus,
            String statusListsJson,
            Map<String, String> mldsaKeys,
            boolean requirePostQuantum) {
        if (credentials == null) {
            credentials = new ArrayList<>();
        }
        // The core takes revoked identifiers as a list: ask the callback about
        // every identifier the check looks at.
        List<String> revokedIds = new ArrayList<>();
        if (revoked != null) {
            for (String id : Vouch.fleetRevocationCandidates(credentials)) {
                if (revoked.isRevoked(id)) {
                    revokedIds.add(id);
                }
            }
        }
        StringBuilder options = new StringBuilder("{\"nowIso\":")
                .append(VouchCredentials.str(AgentIdentity.iso(Instant.now())))
                .append(",\"clockSkewSeconds\":").append(clockSkewSeconds)
                .append(",\"checkStatus\":").append(checkStatus)
                .append(",\"revoked\":[");
        for (int i = 0; i < revokedIds.size(); i++) {
            options.append(i > 0 ? "," : "").append(VouchCredentials.str(revokedIds.get(i)));
        }
        options.append(']');
        String[][] require = {
            {"requireAction", requireAction}, {"requireTarget", requireTarget}, {"requireResource", requireResource},
        };
        for (String[] r : require) {
            if (r[1] != null) {
                options.append(",\"").append(r[0]).append("\":").append(VouchCredentials.str(r[1]));
            }
        }
        if (statusListsJson != null) {
            options.append(",\"statusLists\":").append(VouchRobotics.objectPart(statusListsJson, "statusListsJson"));
        }
        options.append(",\"requirePostQuantum\":").append(requirePostQuantum);
        if (mldsaKeys != null && !mldsaKeys.isEmpty()) {
            Map<String, Object> pins = new java.util.LinkedHashMap<>();
            for (Map.Entry<String, String> pin : mldsaKeys.entrySet()) {
                pins.put(pin.getKey(), Multikey.encodeMldsaPublic(java.util.Base64.getDecoder().decode(pin.getValue())));
            }
            options.append(",\"mldsaKeys\":").append(GuardNative.write(pins));
        }
        options.append('}');

        Object verdict = JsonReader.parse(Vouch.verifyDelegatedChain(credentials, trustedRoot, options.toString()));
        VouchCredentials.Credential leaf = JsonReader.member(verdict, "leaf") != null
                ? new VouchCredentials.Credential(credentials.get(credentials.size() - 1))
                : null;
        if (Boolean.TRUE.equals(JsonReader.member(verdict, "ok"))) {
            return ChainResult.ok(leaf, JsonReader.string(verdict, "rootDid"));
        }
        return ChainResult.fail(JsonReader.string(verdict, "reason"), leaf, JsonReader.string(verdict, "code"));
    }

    /**
     * A small in-memory record of a root's enrolled and revoked devices. Pass
     * {@link #isRevoked} straight to {@link #verifyDelegatedChain}, or back
     * this with your own store (a database, a BitstringStatusList) by
     * implementing {@link RevocationCheck} yourself; this is only the
     * simplest default.
     */
    public static final class DeviceRegistry {
        private final Set<String> enrolled = new HashSet<>();
        private final Set<String> revoked = new HashSet<>();
        private final Map<String, String> grants = new HashMap<>();

        /** Records a device as enrolled (optionally keeping its grant). */
        public void enroll(String deviceDid, String grant) {
            enrolled.add(deviceDid);
            grants.put(deviceDid, grant);
            revoked.remove(deviceDid);
        }

        /** Revokes a device. Chains issued by or delegated to it stop verifying. */
        public void revoke(String deviceDid) {
            revoked.add(deviceDid);
        }

        public boolean isRevoked(String identifier) {
            return revoked.contains(identifier);
        }

        /** Enrolled devices that have not been revoked. */
        public List<String> activeDevices() {
            List<String> active = new ArrayList<>();
            for (String did : enrolled) {
                if (!revoked.contains(did)) {
                    active.add(did);
                }
            }
            return active;
        }
    }
}
