package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Runs the robotics issuer-binding vector ({@code test-vectors/robotics/binding_vector.json})
 * through the JVM wrapper for every kind the wrapper exposes as one call: the
 * threshold predicates (with a key map or a member set), the quorum, the chains,
 * and authority credentials signed by a freshly minted did:key with no key.
 */
class VouchRoboticsBindingTest {

    private static Map<String, Object> m(Object... kv) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            if (kv[i + 1] != null) out.put((String) kv[i], kv[i + 1]);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> run(Map<String, Object> c) {
        String now = (String) c.getOrDefault("now", "2026-01-01T00:02:00Z");
        Object trusted = c.get("trustedIssuers");
        switch ((String) c.get("kind")) {
            case "quarantine":
                // Through the facade the member list is also the member set,
                // so "no keys and no member set" cannot be expressed here; the
                // native ports run that case, and the edge vector covers the
                // facade's rule.
                if (((Map<String, Object>) c.get("keys")).isEmpty() && trusted == null) return null;
                return m("quarantined", Json.parse(VouchRobotics.isQuarantined(Json.write(m(
                    "credentials", c.get("credentials"), "publicKeys", c.get("keys"), "targetDid", c.get("targetDid"),
                    "threshold", c.get("threshold"), "members", c.get("members"), "window", c.get("window"),
                    "dedupeByKey", c.get("dedupeByKey"), "trustedIssuers", trusted, "now", now)), Classical.RULE)));
            case "perception_cross_check":
                return (Map<String, Object>) Json.parse(VouchRobotics.crossCheckPerception(Json.write(m(
                    "claims", c.get("claims"), "publicKeys", c.get("keys"), "tolerance", c.get("tolerance"),
                    "threshold", c.get("threshold"), "trustedIssuers", trusted, "now", now)), Classical.RULE));
            case "location": {
                String prm = Json.write(m("observations", c.get("observations"), "publicKeys", c.get("keys"),
                    "claimedPosition", c.get("claimedPosition"), "toleranceM", c.get("toleranceM"),
                    "threshold", c.get("threshold"), "targetDid", c.get("targetDid"), "trustedIssuers", trusted, "now", now));
                return m("confirmed", Json.parse(VouchRobotics.locationConfirmed(prm, Classical.RULE)),
                    "count", Json.parse(VouchRobotics.countConsistent(Json.write(m(
                        "observations", c.get("observations"), "publicKeys", c.get("keys"),
                        "claimedPosition", c.get("claimedPosition"), "toleranceM", c.get("toleranceM"),
                        "targetDid", c.get("targetDid"), "trustedIssuers", trusted, "now", now)), Classical.RULE)));
            }
            case "bundle_custody":
                return m("ok", Json.parse(VouchRobotics.bundleCustodyChainOk(Json.write(m(
                    "transfers", c.get("transfers"), "publicKeys", c.get("keys"), "bundleId", c.get("bundleId"),
                    "originator", c.get("originator"), "trustedIssuers", trusted, "now", now)), Classical.RULE)));
            case "physical_quorum":
                return (Map<String, Object>) Json.parse(VouchRobotics.verifyActionAuthorization(Json.write(m(
                    "approvals", c.get("approvals"), "actionId", c.get("actionId"), "robotDid", c.get("robotDid"),
                    "approverKeys", c.get("keys"), "threshold", c.get("threshold"),
                    "approverSet", c.get("approverSet"), "now", now)), Classical.RULE));
            case "handoff_chain":
                return (Map<String, Object>) Json.parse(VouchRobotics.verifyHandoffChain(Json.write(m(
                    "handoffs", c.get("handoffs"), "publicKeys", c.get("keys"), "taskId", c.get("taskId"),
                    "originActor", c.get("originActor"), "requireRelease", c.get("requireRelease"), "now", now)), Classical.RULE));
            case "ownership_chain":
                return (Map<String, Object>) Json.parse(VouchRobotics.verifyOwnershipChain(Json.write(m(
                    "transfers", c.get("transfers"), "publicKeys", c.get("keys"), "robotDid", c.get("robotDid"),
                    "originOwner", c.get("originOwner"), "custodyHead", c.get("custodyHead"),
                    "historyOnly", c.get("historyOnly"), "now", now)), Classical.RULE));
            case "authority":
                return authority(c, now, trusted);
            case "blackbox_head": {
                // The head is checked at the case's moment, not the host clock.
                Map.Entry<String, Object> key = ((Map<String, Object>) c.get("keys")).entrySet().iterator().next();
                String pub = java.util.Base64.getEncoder().encodeToString(
                    java.util.Base64.getUrlDecoder().decode((String) key.getValue()));
                Map<String, Object> r = (Map<String, Object>) Json.parse(VouchRobotics.verifyBlackboxHead(
                    Json.write(m("head", c.get("head"), "entries", c.get("entries"))), pub, key.getKey(), now, Classical.RULE));
                return m("ok", r.get("ok"));
            }
            default:
                return null;
        }
    }

    // An authority credential signed by a freshly minted did:key, checked with
    // an empty key: refused unless the trusted list names the issuer.
    private static Map<String, Object> authority(Map<String, Object> c, String now, Object trusted) {
        String cred = Json.write(c.get("credential"));
        String robot = (String) c.get("robotDid");
        String t = trusted == null ? null : Json.write(trusted);
        String out;
        switch ((String) c.get("fn")) {
            case "killswitch":
                out = VouchRobotics.verifyKillswitchCredential(cred, "", t, null, now, Classical.RULE);
                break;
            case "decommission":
                out = VouchRobotics.verifyDecommission(cred, "", t, null, now, Classical.RULE);
                break;
            case "access_grant":
                out = VouchRobotics.verifyAccessGrant(Json.write(m("grant", c.get("credential"),
                    "trustedOperators", trusted, "now", now)), "", Classical.RULE);
                break;
            case "lease":
                if (trusted != null) return null; // the wrapper call takes no trusted list
                out = VouchRobotics.verifyDelegationLease(cred, "", now, null, null, robot, Classical.RULE);
                break;
            case "conformance_attestation":
                if (trusted != null) return null;
                out = VouchRobotics.verifyConformanceAttestation(cred, "", null, Classical.RULE);
                break;
            default:
                return null; // physical_scope has no single-call wrapper here
        }
        return m("ok", !"null".equals(out));
    }

    @Test
    @SuppressWarnings("unchecked")
    void bindingVectorMatchesPython() throws Exception {
        Path p = Paths.get("").toAbsolutePath()
            .resolve(Paths.get("..", "..", "test-vectors", "robotics", "binding_vector.json")).normalize();
        Map<String, Object> doc = Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
        List<String> failures = new ArrayList<>();
        int ran = 0;
        for (Object o : (List<Object>) doc.get("cases")) {
            Map<String, Object> c = (Map<String, Object>) o;
            Map<String, Object> got;
            try {
                got = run(c);
            } catch (Exception e) {
                failures.add(c.get("name") + ": " + e);
                continue;
            }
            if (got == null) continue;
            ran++;
            for (Map.Entry<String, Object> e : ((Map<String, Object>) c.get("expect")).entrySet()) {
                Object g = got.get(e.getKey());
                if (!Json.write(e.getValue()).equals(Json.write(g))) {
                    failures.add(c.get("name") + ": " + e.getKey() + " = " + Json.write(g));
                }
            }
        }
        assertTrue(ran >= 45, "binding cases run: " + ran);
        assertTrue(failures.isEmpty(), failures.size() + " cases differ:\n" + String.join("\n", failures));
    }
}
