package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;

/** JUnit suite for {@link VouchFleet} (cross-device identity and delegation). */
class VouchFleetTest {

    // These cases check the chain itself, with the Ed25519 proof alone; the
    // post-quantum ones are in PqGapsTest.
    private static VouchFleet.ChainResult chain(List<String> credentials, Map<String, String> roots) {
        return chain(credentials, roots, null, 30, null, null, null);
    }

    private static VouchFleet.ChainResult chain(List<String> credentials, Map<String, String> roots,
            VouchFleet.RevocationCheck revoked, long skew, String action, String target, String resource) {
        return VouchFleet.verifyDelegatedChain(credentials, roots, revoked, skew, action, target, resource,
                true, null, null, false);
    }

    private static Map<String, String> trustedRoot(AgentIdentity root) {
        Map<String, String> roots = new HashMap<>();
        roots.put(root.did(), root.publicKeyB64());
        return roots;
    }

    @Test
    void enrollAndVerifyChain() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null); // did:key

        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices", 86400, false);
        String action = signDeviceAction(device, grant, "https://api.bank/invoices/42");

        VouchFleet.ChainResult result = chain(List.of(grant, action), trustedRoot(root));
        assertTrue(result.ok, result.reason);
        assertEquals(root.did(), result.rootDid);
        assertEquals(device.did(), result.leaf.issuer());
        assertEquals("https://api.bank/invoices/42", result.leaf.resource());
    }

    @Test
    void untrustedRootRejected() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices", 86400, false);
        String action = signDeviceAction(device, grant, "https://api.bank/invoices/42");

        VouchFleet.ChainResult result = chain(List.of(grant, action), new HashMap<>());
        assertFalse(result.ok);
    }

    @Test
    void wrongDeviceIssuerRejected() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        AgentIdentity impostor = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices", 86400, false);
        String action = signDeviceAction(impostor, grant, "https://api.bank/invoices/42");

        VouchFleet.ChainResult result = chain(List.of(grant, action), trustedRoot(root));
        assertFalse(result.ok);
    }

    @Test
    void tamperedActionRejected() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices", 86400, false);
        String action = signDeviceAction(device, grant, "https://api.bank/invoices/42")
                .replace("invoices/42", "invoices/evil");

        VouchFleet.ChainResult result = chain(List.of(grant, action), trustedRoot(root));
        assertFalse(result.ok);
    }

    @Test
    void leafIntentPolicy() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices", 86400, false);
        String action = signDeviceAction(device, grant, "https://api.bank/invoices/42");
        Map<String, String> roots = trustedRoot(root);

        VouchFleet.ChainResult ok = chain(
                List.of(grant, action), roots, null, 30, "charge", null, null);
        assertTrue(ok.ok, ok.reason);

        VouchFleet.ChainResult bad = chain(
                List.of(grant, action), roots, null, 30, "refund", null, null);
        assertFalse(bad.ok);
    }

    @Test
    void revokedDeviceRejected() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices", 86400, false);
        String action = signDeviceAction(device, grant, "https://api.bank/invoices/42");
        Map<String, String> roots = trustedRoot(root);

        VouchFleet.ChainResult before = chain(List.of(grant, action), roots);
        assertTrue(before.ok, before.reason);

        VouchFleet.ChainResult after = chain(
                List.of(grant, action), roots, id -> id.equals(device.did()), 30, null, null, null);
        assertFalse(after.ok);
    }

    @Test
    void deviceRegistryTracksRevocation() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices", 86400, false);
        String action = signDeviceAction(device, grant, "https://api.bank/invoices/42");
        Map<String, String> roots = trustedRoot(root);

        VouchFleet.DeviceRegistry registry = new VouchFleet.DeviceRegistry();
        registry.enroll(device.did(), grant);
        assertEquals(1, registry.activeDevices().size());

        VouchFleet.ChainResult before = chain(
                List.of(grant, action), roots, registry::isRevoked, 30, null, null, null);
        assertTrue(before.ok, before.reason);

        registry.revoke(device.did());
        assertEquals(0, registry.activeDevices().size());
        VouchFleet.ChainResult after = chain(
                List.of(grant, action), roots, registry::isRevoked, 30, null, null, null);
        assertFalse(after.ok);
    }

    @Test
    void didKeyLinkResolvesWithoutTrustMap() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "read", "t", "https://x/y", 86400, false);
        String action = signDeviceAction(device, grant, "https://x/y/z");

        // Only the root key is supplied; the device link (did:key) resolves offline.
        VouchFleet.ChainResult result = chain(List.of(grant, action), trustedRoot(root));
        assertTrue(result.ok, result.reason);
    }

    @Test
    @SuppressWarnings("unchecked")
    void subGrantsMustNameTheCredentialBeforeThem() throws Exception {
        // The shared fleet cases: credential 0 is a root grant, a later one with
        // a parentGrantDigest carries the digest of the one before, and a later
        // one with a delegationChain ends it at the one before. Binding fields
        // of the wrong shape are malformed.
        Map<String, Object> vec = Json.parseObject(
                Files.readString(Path.of("../../test-vectors/delegation-chain/flat.json")));
        List<Object> fleet = (List<Object>) vec.get("fleet");
        assertTrue(fleet.size() >= 12);
        for (Object o : fleet) {
            Map<String, Object> c = (Map<String, Object>) o;
            String name = (String) c.get("name");
            List<String> creds = new ArrayList<>();
            for (Object cred : (List<Object>) c.get("credentials")) {
                creds.add(Json.write(cred));
            }
            Map<String, String> roots = new HashMap<>();
            for (String did : ((Map<String, Object>) c.get("trustedRoots")).keySet()) {
                roots.put(did, AgentIdentity.publicKeyForIssuer(did));
            }
            // The shared chains carry the Ed25519 proof alone: the case says so.
            VouchFleet.ChainResult result = VouchFleet.verifyDelegatedChain(creds, roots, null, 30, null, null, null,
                    true, null, null, (Boolean) c.get("requirePostQuantum"));
            Object expected = c.get("expected");
            // A text that is not a JSON object is refused first, wherever it sits.
            for (int i = 0; i < creds.size(); i++) {
                for (String odd : new String[] {"null", "[]", "not json"}) {
                    List<String> bent = new ArrayList<>(creds);
                    bent.set(i, odd);
                    assertEquals("credential " + i + " is not a JSON object",
                            chain(bent, new HashMap<>()).reason, name);
                }
            }
            if (expected instanceof String) {
                long index = Math.round((Double) c.get("index"));
                assertFalse(result.ok, name);
                assertEquals("credential " + index + ": " + expected, result.reason, name);
                Map<String, Object> problem = (Map<String, Object>) Json.parse(Vouch.presentedChainProblem(creds));
                assertEquals(index, Math.round((Double) problem.get("index")), name);
                assertEquals(expected, problem.get("code"), name);
                // Refused from the fields alone: no root key is needed.
                assertEquals(result.reason, chain(creds, new HashMap<>()).reason, name);
            } else {
                // Bound chains, flat or with an older nested sub-grant, verify
                // end to end: each presented credential is checked with the
                // fleet's roots as the trusted starting points of its own chain.
                assertEquals("null", Vouch.presentedChainProblem(creds), name);
                assertTrue(result.ok, name + ": " + result.reason);
                assertTrue(roots.containsKey(result.rootDid), name);
                // The root's issuer is read as a string, the first of a list,
                // or an issuer object's id.
                Object rootIssuer = ((Map<String, Object>) Json.parse(creds.get(0))).get("issuer");
                if (rootIssuer instanceof List) {
                    rootIssuer = ((List<Object>) rootIssuer).get(0);
                } else if (rootIssuer instanceof Map) {
                    rootIssuer = ((Map<String, Object>) rootIssuer).get("id");
                }
                assertEquals(rootIssuer, result.rootDid, name);
                Map<String, Object> leaf = (Map<String, Object>) Json.parse(creds.get(creds.size() - 1));
                assertEquals(leaf.get("issuer"), result.leaf.issuer(), name);
                // Without the roots the root is not trusted.
                assertFalse(chain(creds, new HashMap<>()).ok, name);
            }
        }
    }

    /** A credential signed by who, with extra intent members (raw JSON) appended. */
    private static String signWith(AgentIdentity who, String action, String target, String resource,
            String delegatee, int validSeconds, String extraIntent) {
        Instant now = Instant.now();
        String validFrom = AgentIdentity.iso(now);
        String unsigned = VouchCredentials.build(who.did(), action, target, resource, delegatee,
                validFrom, AgentIdentity.iso(now.plusSeconds(validSeconds)), "urn:uuid:" + UUID.randomUUID());
        if (extraIntent != null) {
            unsigned = unsigned.substring(0, unsigned.length() - 3) + "," + extraIntent + "}}}";
        }
        return Vouch.attachProof(unsigned, who.seedB64(), who.did() + "#key-1", validFrom);
    }

    @Test
    void widerStepsAreRefusedWithTheReferenceText() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        AgentIdentity impostor = AgentIdentity.create(null);
        String rate = "\"rate\":{\"limit\":10,\"window\":\"PT1H\"}";
        String grant = signWith(root, "read", "calendar", "https://x/a", device.did(), 3600, rate);
        Map<String, String> roots = trustedRoot(root);
        String[][] cases = {
            {signWith(device, "write", "calendar", "https://x/a", null, 60, null),
                "link 0: action 'write' is not within the granted 'read'"},
            {signWith(device, "read", "mail", "https://x/a", null, 60, null),
                "link 0: target 'mail' is not within the granted 'calendar'"},
            {signWith(device, "read", "calendar", "https://x/b", null, 60, null),
                "link 0: resource 'https://x/b' is not within the granted 'https://x/a'"},
            {signWith(device, "read", "calendar", "https://x/a", null, 60, "\"rate\":{\"limit\":100,\"window\":\"PT1H\"}"),
                "link 0: rate {'limit': 100, 'window': 'PT1H'} is not within the granted {'limit': 10, 'window': 'PT1H'}"},
            {signWith(impostor, "read", "calendar", "https://x/a", null, 60, null),
                "link 0: child issuer '" + impostor.did() + "' is not the delegatee '" + device.did() + "' the parent authorized"},
            {signWith(device, "read", "calendar", "https://x/a", null, 7200, null),
                "link 0: child validity is outside the grant window"},
        };
        for (String[] c : cases) {
            VouchFleet.ChainResult r = chain(List.of(grant, c[0]), roots);
            assertFalse(r.ok, c[1]);
            assertEquals(c[1], r.reason);
        }
        String good = signWith(device, "read", "calendar", "https://x/a/1", null, 60, null);
        assertTrue(chain(List.of(grant, good), roots).ok);
        // A revoked device, asked through the callback.
        VouchFleet.ChainResult revoked = chain(
                List.of(grant, good), roots, id -> id.equals(device.did()), 30, null, null, null);
        assertEquals("credential 1 issuer '" + device.did() + "' is revoked", revoked.reason);
        // Leaf policy: the leaf comes back with the refusal.
        VouchFleet.ChainResult policy = chain(
                List.of(grant, good), roots, null, 30, "write", null, null);
        assertEquals("leaf intent.action != 'write'", policy.reason);
        assertEquals("https://x/a/1", policy.leaf.resource());
        // The root must be trusted, by its exact DID.
        assertEquals("root issuer 'did:web:root.example' is not in trusted_roots",
                chain(List.of(grant, good), new HashMap<>()).reason);
    }

    @Test
    void credentialFieldsComeFromTheParsedDocument() {
        // A credential whose key order puts its subject (and a nested issuer)
        // before its own issuer still reads its own fields.
        String json = "{\"credentialSubject\":{\"delegationChain\":[{\"issuer\":\"did:web:link\","
                + "\"intent\":{\"resource\":\"https://link\"}}],\"intent\":{\"action\":\"read\","
                + "\"resource\":\"https://own\"}},\"issuer\":\"did:web:own\",\"id\":\"urn:uuid:1\"}";
        VouchCredentials.Credential c = new VouchCredentials.Credential(json);
        assertEquals("did:web:own", c.issuer());
        assertEquals("https://own", c.resource());
        assertEquals("read", c.action());
        assertEquals("urn:uuid:1", c.id());
        assertEquals(null, c.delegatee());
        assertEquals("did:web:a", new VouchCredentials.Credential("{\"issuer\":{\"id\":\"did:web:a\"}}").issuer());
        assertEquals(null, new VouchCredentials.Credential("not json").issuer());
    }

    /** Signs a device action credential chained under grant, mirroring EnrollDevice's grant shape. */
    private static String signDeviceAction(AgentIdentity device, String grant, String resource) {
        VouchCredentials.Credential grantView = new VouchCredentials.Credential(grant);
        String action = grantView.action();
        String target = grantView.target();
        return device.sign(action, target, resource, new AgentIdentity.SignOptions().postQuantum(false));
    }
}
