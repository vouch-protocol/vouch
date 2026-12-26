package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** AgentIdentity is the clearer name for VouchAgent, and works wherever it does. */
class AgentIdentityTest {

    @Test
    void factoriesReturnTheNewType() {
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
        // The old factories still give a plain VouchAgent.
        assertEquals(VouchAgent.class, VouchAgent.create(null).getClass());
        assertEquals(VouchAgent.class, VouchAgent.load(web.did(), web.seedB64(), web.publicKeyB64()).getClass());
        // An AgentIdentity is a VouchAgent.
        VouchAgent asOld = web;
        assertEquals(web.did(), asOld.did());
    }

    @Test
    void agentIdentityAddsNothing() {
        // It declares only its factories and holds no state of its own, and no
        // VouchAgent method can be overridden, so it signs and verifies exactly
        // as VouchAgent does.
        assertTrue(Modifier.isFinal(AgentIdentity.class.getModifiers()));
        assertEquals(VouchAgent.class, AgentIdentity.class.getSuperclass());
        assertEquals(0, AgentIdentity.class.getDeclaredFields().length);
        for (Method m : AgentIdentity.class.getDeclaredMethods()) {
            assertTrue(Modifier.isStatic(m.getModifiers()), m.getName() + " is a factory");
            assertEquals(AgentIdentity.class, m.getReturnType(), m.getName() + " returns an AgentIdentity");
        }
        for (Method m : VouchAgent.class.getDeclaredMethods()) {
            int mod = m.getModifiers();
            if (!Modifier.isStatic(mod) && !Modifier.isPrivate(mod) && !m.isSynthetic()) {
                assertTrue(Modifier.isFinal(mod), m.getName() + " can not be overridden");
            }
        }
    }

    @Test
    void theTwoNamesLoadTheSameIdentity() {
        VouchAgent old = VouchAgent.create(null);
        AgentIdentity made = AgentIdentity.load(old.did(), old.seedB64(), old.publicKeyB64());
        String signedOld = old.sign("read", "reports-api", "reports/q3");
        String signedNew = made.sign("read", "reports-api", "reports/q3");
        assertTrue(AgentIdentity.verifyWith(signedOld, made.publicKeyB64()));
        assertTrue(VouchAgent.verifyWith(signedNew, old.publicKeyB64()));
        assertTrue(made.verify(signedOld), "the same identity accepts its own credential");
        assertTrue(old.verify(signedNew), "the same identity accepts its own credential");
    }

    @Test
    void eachNameVerifiesWhatTheOtherSigned() {
        AgentIdentity newName = AgentIdentity.create("new.example");
        VouchAgent oldName = VouchAgent.create("old.example");
        String fromNew = newName.sign("read", "t", "https://x/new");
        String fromOld = oldName.sign("read", "t", "https://x/old");
        assertFalse(oldName.verify(fromNew), "not trusted yet");
        assertFalse(newName.verify(fromOld), "not trusted yet");
        oldName.trust(newName.did(), newName.publicKeyB64());
        newName.trust(oldName.did(), oldName.publicKeyB64());
        assertTrue(oldName.verify(fromNew));
        assertTrue(newName.verify(fromOld));
        assertFalse(oldName.verify(fromNew), "a short-lived credential is accepted once");
        assertFalse(newName.verify(fromOld), "a short-lived credential is accepted once");
    }

    @Test
    void refusalsHoldUnderTheNewName() {
        AgentIdentity checker = AgentIdentity.create(null);
        AgentIdentity issuer = AgentIdentity.create("b.example");
        AgentIdentity impostor = AgentIdentity.create("b.example");
        checker.trust(issuer.did(), issuer.publicKeyB64());
        assertFalse(checker.verify(impostor.sign("read", "t", "https://x/y")), "same DID, another key");
        String good = issuer.sign("read", "t", "https://x/y");
        assertFalse(checker.verify(good.replace("https://x/y", "https://x/z")), "tampered");
        assertFalse(checker.verify(issuer.sign("read", "t", "https://x/old", -120)), "expired");
        assertFalse(checker.verify("not json"));
        assertFalse(checker.verify("{}"));
        assertFalse(AgentIdentity.verifyWith(good, checker.publicKeyB64()), "wrong key");
        // A seed and a public key that do not belong together vouch for nothing.
        VouchAgent other = VouchAgent.create(null);
        AgentIdentity mismatched = AgentIdentity.load(issuer.did(), other.seedB64(), issuer.publicKeyB64());
        assertFalse(mismatched.verify(mismatched.sign("read", "t", "https://x/y")));
        assertFalse(checker.verify(mismatched.sign("read", "t", "https://x/y")));
    }

    @Test
    void agentIdentityWorksWithVouchFleet() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity device = AgentIdentity.create(null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "charge", "api.bank", "https://api.bank/invoices");
        // Every grant is made before the action, so the action's dates sit
        // inside each grant's dates even when the clock ticks over a second.
        VouchAgent oldRoot = VouchAgent.create("old-root.example");
        String oldGrant = VouchFleet.enrollDevice(oldRoot, device.did(), "charge", "api.bank", "https://api.bank/invoices");
        String action = device.sign("charge", "api.bank", "https://api.bank/invoices/42");
        VouchFleet.ChainResult result = VouchFleet.verifyDelegatedChain(List.of(grant, action), roots(root));
        assertTrue(result.ok, result.reason);
        assertEquals(root.did(), result.rootDid);
        assertEquals(device.did(), result.leaf.issuer());

        // An old-name root enrolls a new-name device, and the other way round.
        assertTrue(VouchFleet.verifyDelegatedChain(List.of(oldGrant, action), roots(oldRoot)).ok);
        VouchAgent oldDevice = VouchAgent.create(null);
        String newGrant = VouchFleet.enrollDevice(root, oldDevice.did(), "charge", "api.bank", "https://api.bank/invoices");
        String oldAction = oldDevice.sign("charge", "api.bank", "https://api.bank/invoices/7");
        assertTrue(VouchFleet.verifyDelegatedChain(List.of(newGrant, oldAction), roots(root)).ok);

        // The chain is still refused when the root is not trusted, when another
        // device signs, or when the action is changed.
        assertFalse(VouchFleet.verifyDelegatedChain(List.of(grant, action), new HashMap<>()).ok);
        assertFalse(VouchFleet.verifyDelegatedChain(List.of(grant, oldAction), roots(root)).ok);
        String changed = action.replace("https://api.bank/invoices/42", "https://api.bank/invoices/43");
        assertFalse(VouchFleet.verifyDelegatedChain(List.of(grant, changed), roots(root)).ok);
    }

    private static Map<String, String> roots(VouchAgent root) {
        Map<String, String> roots = new HashMap<>();
        roots.put(root.did(), root.publicKeyB64());
        return roots;
    }
}
