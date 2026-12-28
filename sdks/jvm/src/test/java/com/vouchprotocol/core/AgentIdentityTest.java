package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** AgentIdentity: loading, verifying each other, refusals and fleets. */
class AgentIdentityTest {
    // Signs with the Ed25519 key alone.
    private static final AgentIdentity.SignOptions CLASSICAL = new AgentIdentity.SignOptions().postQuantum(false);

    @Test
    void factoriesGiveTheIdentityAskedFor() {
        AgentIdentity web = AgentIdentity.create("agent.example");
        assertEquals(AgentIdentity.class, web.getClass());
        assertEquals("did:web:agent.example", web.did());
        AgentIdentity key = AgentIdentity.create(null);
        assertEquals(AgentIdentity.class, key.getClass());
        assertTrue(key.did().startsWith("did:key:"), "no domain gives a did:key");
        AgentIdentity shortLived = AgentIdentity.create(null, 60);
        assertEquals(AgentIdentity.class, shortLived.getClass());
        AgentIdentity loaded = AgentIdentity.load(web.did(), web.seedB64(), web.publicKeyB64());
        assertEquals(AgentIdentity.class, loaded.getClass());
        assertEquals(web.did(), loaded.did());
        assertEquals(web.publicKeyB64(), loaded.publicKeyB64());
    }

    @Test
    void loadingGivesTheSameIdentity() {
        AgentIdentity first = AgentIdentity.create(null);
        AgentIdentity made = AgentIdentity.load(first.did(), first.seedB64(), first.publicKeyB64());
        // Loaded from the Ed25519 key alone, it holds no ML-DSA key: it signs
        // with the Ed25519 key once told to.
        assertNull(made.mldsaPublicKeyB64());
        AgentIdentity.AgentIdentityException refused = assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> made.sign("read", "reports-api", "reports/q3"));
        assertTrue(refused.getMessage().contains("postQuantum(false)"), refused.getMessage());
        String signedOne = first.sign("read", "reports-api", "reports/q3");
        String signedTwo = made.sign("read", "reports-api", "reports/q3", CLASSICAL);
        assertTrue(AgentIdentity.verifyWith(signedOne, made.publicKeyB64(), first.mldsaPublicKeyB64()));
        assertTrue(AgentIdentity.verifyWith(signedTwo, first.publicKeyB64()));
        assertTrue(first.verify(signedOne), "the same identity accepts its own credential");
        assertTrue(made.verify(signedTwo, StatusCheck.NO_LISTS, false).valid(), "the opt-out, no ML-DSA key known");
        assertFalse(first.verify(signedTwo, StatusCheck.NO_LISTS, false).valid(), "its own ML-DSA key is known");
    }

    @Test
    void twoIdentitiesVerifyEachOther() {
        AgentIdentity oneName = AgentIdentity.create("one.example");
        AgentIdentity otherName = AgentIdentity.create("other.example");
        String fromOne = oneName.sign("read", "t", "https://x/new");
        String fromOther = otherName.sign("read", "t", "https://x/old");
        assertFalse(otherName.verify(fromOne), "not trusted yet");
        assertFalse(oneName.verify(fromOther), "not trusted yet");
        otherName.trust(oneName.did(), oneName.publicKeyB64(), oneName.mldsaPublicKeyB64());
        oneName.trust(otherName.did(), otherName.publicKeyB64(), otherName.mldsaPublicKeyB64());
        assertTrue(otherName.verify(fromOne));
        assertTrue(oneName.verify(fromOther));
        assertFalse(otherName.verify(fromOne), "a short-lived credential is accepted once");
        assertFalse(oneName.verify(fromOther), "a short-lived credential is accepted once");
    }

    @Test
    void refusalsHold() {
        AgentIdentity checker = AgentIdentity.create(null);
        AgentIdentity issuer = AgentIdentity.create("b.example");
        AgentIdentity impostor = AgentIdentity.create("b.example");
        checker.trust(issuer.did(), issuer.publicKeyB64(), issuer.mldsaPublicKeyB64());
        assertFalse(checker.verify(impostor.sign("read", "t", "https://x/y")), "same DID, another key");
        String good = issuer.sign("read", "t", "https://x/y");
        assertFalse(checker.verify(good.replace("https://x/y", "https://x/z")), "tampered");
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> issuer.sign("read", "t", "https://x/old", -120),
                "a lifetime that has already ended");
        assertFalse(checker.verify("not json"));
        assertFalse(checker.verify("{}"));
        assertFalse(AgentIdentity.verifyWith(good, checker.publicKeyB64(), issuer.mldsaPublicKeyB64()), "wrong key");
        assertFalse(AgentIdentity.verifyWith(good, issuer.publicKeyB64(), checker.mldsaPublicKeyB64()), "wrong ML-DSA key");
        // A seed and a public key that do not belong together are refused at load.
        AgentIdentity other = AgentIdentity.create(null);
        assertThrows(
                AgentIdentity.AgentIdentityException.class,
                () -> AgentIdentity.load(issuer.did(), other.seedB64(), issuer.publicKeyB64()));
    }

    @Test
    void agentIdentityWorksWithVouchFleet() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices");
        // Every grant is made before the action, so the action's dates sit
        // inside each grant's dates even when the clock ticks over a second.
        AgentIdentity otherRoot = AgentIdentity.create("other-root.example");
        String otherGrant = VouchFleet.enrollDevice(otherRoot, device.did(), "charge", "api.bank", "https://api.bank/invoices");
        // A fleet chain is checked with the Ed25519 keys alone.
        String action = device.sign("charge", "api.bank", "https://api.bank/invoices/42", CLASSICAL);
        VouchFleet.ChainResult result = VouchFleet.verifyDelegatedChain(List.of(grant, action), roots(root));
        assertTrue(result.ok, result.reason);
        assertEquals(root.did(), result.rootDid);
        assertEquals(device.did(), result.leaf.issuer());

        // A second root enrolls the device, and the root enrolls a second device.
        assertTrue(VouchFleet.verifyDelegatedChain(List.of(otherGrant, action), roots(otherRoot)).ok);
        AgentIdentity otherDevice = AgentIdentity.create(null);
        String secondGrant = VouchFleet.enrollDevice(root, otherDevice.did(), "charge", "api.bank", "https://api.bank/invoices");
        String otherAction = otherDevice.sign("charge", "api.bank", "https://api.bank/invoices/7", CLASSICAL);
        assertTrue(VouchFleet.verifyDelegatedChain(List.of(secondGrant, otherAction), roots(root)).ok);

        // The chain is still refused when the root is not trusted, when another
        // device signs, or when the action is changed.
        assertFalse(VouchFleet.verifyDelegatedChain(List.of(grant, action), new HashMap<>()).ok);
        assertFalse(VouchFleet.verifyDelegatedChain(List.of(grant, otherAction), roots(root)).ok);
        String changed = action.replace("https://api.bank/invoices/42", "https://api.bank/invoices/43");
        assertFalse(VouchFleet.verifyDelegatedChain(List.of(grant, changed), roots(root)).ok);
    }

    private static Map<String, String> roots(AgentIdentity root) {
        Map<String, String> roots = new HashMap<>();
        roots.put(root.did(), root.publicKeyB64());
        return roots;
    }
}
