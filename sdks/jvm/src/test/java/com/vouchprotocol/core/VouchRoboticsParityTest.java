package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Runs the robotics parity vector ({@code test-vectors/robotics/parity_vector.json},
 * Python-signed, with the Python reference's verdicts) through the JVM wrapper:
 * ODD credentials and conformance, the in-domain check, human handover and its
 * acknowledgement, the PAD-120 validity witness, the verified snapshot freshness
 * gate, the signed status check, and the passport issuer.
 */
class VouchRoboticsParityTest {

    @SuppressWarnings("unchecked")
    private static List<Object> cases() throws Exception {
        Path module = Paths.get("").toAbsolutePath();
        Path p = module.resolve(Paths.get("..", "..", "test-vectors", "robotics", "parity_vector.json")).normalize();
        Map<String, Object> doc = Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
        return (List<Object>) doc.get("cases");
    }

    private static Map<String, Object> params(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> run(Map<String, Object> c) {
        String now = c.get("now") instanceof String ? (String) c.get("now") : "2026-01-01T00:02:00Z";
        String kind = (String) c.get("kind");
        Map<String, Object> got = new LinkedHashMap<>();
        switch (kind) {
            case "odd_credential":
                return Json.parseObject(VouchRobotics.verifyOddCredential(Json.write(params(
                    "credential", c.get("credential"), "publicKeys", c.get("keys"), "robotDid", c.get("robotDid"),
                    "trustedOperators", c.get("trustedOperators"), "now", now)), Classical.RULE));
            case "check_in_domain": {
                Map<String, Object> r = Json.parseObject(VouchRobotics.checkInDomain(Json.write(params(
                    "domain", c.get("domain"), "observed", c.get("observed")))));
                List<Object> codes = new ArrayList<>();
                for (Object x : (List<Object>) r.get("reasons")) codes.add(((String) x).split(":", 2)[0]);
                got.put("ok", r.get("ok"));
                got.put("codes", codes);
                return got;
            }
            case "odd_conformance": {
                Map<String, Object> r = Json.parseObject(VouchRobotics.verifyOddConformance(Json.write(params(
                    "credential", c.get("credential"), "publicKeys", c.get("keys"), "domain", c.get("domain"), "now", now)), Classical.RULE));
                got.put("ok", r.get("ok"));
                Object sub = r.get("subject");
                got.put("inDomain", sub instanceof Map ? ((Map<String, Object>) sub).get("inDomain") : null);
                return got;
            }
            case "human_handover":
                return Json.parseObject(VouchRobotics.verifyHumanHandover(Json.write(params(
                    "credential", c.get("credential"), "publicKeys", c.get("keys"), "scope", c.get("scope"), "now", now)), Classical.RULE));
            case "handover_ack":
                return Json.parseObject(VouchRobotics.verifyHandoverAck(Json.write(params(
                    "credential", c.get("credential"), "publicKeys", c.get("keys"), "handover", c.get("handover"), "now", now)), Classical.RULE));
            case "validity_witness":
                return Json.parseObject(VouchRobotics.verifyValidityWitness(Json.write(params(
                    "witness", c.get("witness"), "signedRoot", c.get("signedRoot"), "publicKeys", c.get("keys"),
                    "credentialId", c.get("credentialId"), "verifierEpoch", c.get("verifierEpoch"), "tier", c.get("tier"),
                    "maxEpochGap", c.get("maxEpochGap"), "seenEpoch", c.get("seenEpoch"), "now", "2026-01-01T00:02:00Z")), Classical.RULE));
            case "snapshot_freshness":
                return Json.parseObject(VouchRobotics.evaluateSnapshotFreshness(Json.write(params(
                    "tier", c.get("tier"), "credentialStatus", c.get("credentialStatus"), "snapshot", c.get("snapshot"),
                    "credentialIssuer", c.get("credentialIssuer"), "publicKeys", c.get("keys"), "now", now)), Classical.RULE));
            case "status_check": {
                Map<String, Object> p = params("credential", c.get("credential"), "statusList", c.get("statusList"), "now", now);
                if (c.get("keys") != null) p.put("publicKeys", c.get("keys"));
                try {
                    got.put("result", Json.parseObject(VouchRobotics.checkCredentialStatusSigned(Json.write(p), Classical.RULE)).get("result"));
                    got.put("error", false);
                } catch (RuntimeException e) {
                    got.put("result", null);
                    got.put("error", true);
                }
                return got;
            }
            case "pq_mldsa_map": {
                Map<String, Object> ed = (Map<String, Object>) c.get("edKeys");
                String did = ed.keySet().iterator().next();
                String edB64 = Base64.getEncoder().encodeToString(Base64.getUrlDecoder().decode((String) ed.get(did)));
                Object ml = c.get("mldsaKeys");
                String mlText = ml instanceof String ? (String) ml : Json.write(ml);
                String mlB64 = Base64.getEncoder().encodeToString(mlText.getBytes(StandardCharsets.UTF_8));
                got.put("ok", VouchRobotics.verifyRobotCredential(Json.write(c.get("credential")), edB64, mlB64, did));
                return got;
            }
            case "passport_issuer": {
                Map<String, Object> r = Json.parseObject(VouchRobotics.verifyPassportSummary(Json.write(params(
                    "passport", c.get("credential"), "publicKeys", c.get("keys"), "now", now)), Classical.RULE));
                got.put("ok", r.get("ok"));
                Object s = r.get("summary");
                got.put("issuer", s instanceof Map ? ((Map<String, Object>) s).get("issuer") : null);
                return got;
            }
            case "swarm_membership":
                return Json.parseObject(VouchRobotics.verifySwarmMembership(Json.write(params(
                    "credential", c.get("credential"), "publicKeys", c.get("keys"), "swarmId", c.get("swarmId"),
                    "coordinatorDid", c.get("coordinatorDid"), "now", now)), Classical.RULE));
            case "collective_action":
                return Json.parseObject(VouchRobotics.verifyCollectiveAction(Json.write(params(
                    "credential", c.get("credential"), "publicKeys", c.get("keys"), "memberships", c.get("memberships"), "now", now)), Classical.RULE));
            case "control_chain": {
                Map<String, Object> r = Json.parseObject(VouchRobotics.verifyControlChain(Json.write(params(
                    "handoffs", c.get("handoffs"), "publicKeys", c.get("keys"), "robotDid", c.get("robotDid"),
                    "originController", c.get("originController"), "now", now)), Classical.RULE));
                r.put("controllerAt", Json.parseObject(VouchRobotics.controllerAt(Json.write(params(
                    "handoffs", c.get("handoffs"), "at", "2026-01-01T00:00:10Z")))).get("controller"));
                r.put("continuous", Json.parseObject(VouchRobotics.checkControlContinuity(Json.write(params(
                    "handoffs", c.get("handoffs"))))).get("ok"));
                return r;
            }
            default:
                throw new IllegalStateException(kind);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void everyParityCaseMatchesPython() throws Exception {
        List<Object> all = cases();
        assertTrue(all.size() >= 60);
        List<String> bad = new ArrayList<>();
        for (Object o : all) {
            Map<String, Object> c = (Map<String, Object>) o;
            Map<String, Object> got = run(c);
            for (Map.Entry<String, Object> e : ((Map<String, Object>) c.get("expect")).entrySet()) {
                if (!Json.write(e.getValue()).equals(Json.write(got.get(e.getKey())))) {
                    bad.add(c.get("name") + ": " + e.getKey() + " = " + Json.write(got.get(e.getKey())));
                }
            }
        }
        assertEquals(List.of(), bad);
    }

    @Test
    void fullSurfaceEntryPointsMatchPython() {
        assertEquals("uu7jnZnVYqG02Itr8xA6oRgXRg1qHsG7kfqitrEi-jXo",
                VouchRobotics.configHash("{\"b\":1,\"a\":[2,\"x\"]}"));
        assertEquals("false",
                VouchRobotics.isPostQuantum("{\"proof\":{\"cryptosuite\":\"eddsa-jcs-2022\"}}"));
    }
}
