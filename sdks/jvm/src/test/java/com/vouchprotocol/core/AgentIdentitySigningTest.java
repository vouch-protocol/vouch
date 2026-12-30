package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Tests for the ergonomic DX layer (AgentIdentity, VouchCredentials). */
class AgentIdentitySigningTest {

    @Test
    void didWebMintSignVerify() {
        AgentIdentity agent = AgentIdentity.create("agent.example");
        assertEquals("did:web:agent.example", agent.did());
        String signed = agent.sign("read", "did:web:files", "https://files/x");
        assertTrue(agent.verify(signed), "agent should verify its own credential");

        VouchCredentials.Credential c = new VouchCredentials.Credential(signed);
        assertEquals("read", c.action());
        assertEquals("did:web:files", c.target());
        assertEquals("https://files/x", c.resource());
        assertEquals("did:web:agent.example", c.issuer());
    }

    @Test
    void didKeyWhenNoDomain() {
        AgentIdentity agent = AgentIdentity.create(null);
        assertTrue(agent.did().startsWith("did:key:"), "no domain should yield a did:key");
        String signed = agent.sign("write", "t", "r");
        assertTrue(agent.verify(signed));
    }

    @Test
    void didKeyResolutionAcrossIssuers() {
        AgentIdentity a = AgentIdentity.create(null); // did:key
        AgentIdentity b = AgentIdentity.create(null); // did:key
        String signedByB = b.sign("read", "t", "https://x/y");
        // A did:key carries its key, but carrying a key is not being trusted.
        assertFalse(a.verify(signedByB), "an unpinned did:key is refused");
        // The DID names only the Ed25519 key: the ML-DSA key is pinned too.
        a.trust(b.did(), b.publicKeyB64());
        assertFalse(a.verify(signedByB), "no ML-DSA key pinned");
        a.trust(b.did(), b.publicKeyB64(), b.mldsaPublicKeyB64());
        assertTrue(a.verify(signedByB), "a pinned did:key is accepted");
        assertFalse(a.verify(signedByB), "a short-lived credential is accepted once");
    }

    @Test
    void aCredentialThatEndsWhileItIsCheckedIsRefusedAndNotKept() throws InterruptedException {
        AgentIdentity agent = AgentIdentity.create(null);
        String signed = agent.sign("read", "t", "https://x/y");
        java.util.function.DoubleSupplier real = agent.markClock;
        // The mark reads a clock past the end: 300 s of life and 30 s of skew.
        agent.markClock = () -> java.time.Instant.now().getEpochSecond() + 400;
        assertFalse(agent.verify(signed), "a credential that ended at the mark is refused");
        agent.markClock = real;
        assertTrue(agent.verify(signed), "it was not kept as used");
        assertFalse(agent.verify(signed), "a short-lived credential is accepted once");
        // The mark clock reads the part of a second, as the other languages do.
        boolean part = false;
        for (int i = 0; i < 5 && !part; i++) {
            double t = real.getAsDouble();
            part = t != Math.floor(t);
            if (!part) {
                Thread.sleep(3);
            }
        }
        assertTrue(part, "the mark clock reads the part of a second");
    }

    @Test
    void verifyRefusesForgedTamperedAndExpired() {
        AgentIdentity a = AgentIdentity.create(null);
        AgentIdentity b = AgentIdentity.create("b.example");
        AgentIdentity mallory = AgentIdentity.create("b.example");
        a.trust(b.did(), b.publicKeyB64(), b.mldsaPublicKeyB64());
        assertFalse(a.verify(mallory.sign("read", "t", "https://x/y")), "same DID, another key");
        String good = b.sign("read", "t", "https://x/y");
        assertFalse(a.verify(good.replace("https://x/y", "https://x/z")), "tampered");
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> b.sign("read", "t", "https://x/old", -120),
                "a lifetime that has already ended");
        assertFalse(a.verify("not json"));
        assertFalse(a.verify("{}"));
        assertTrue(a.verify(b.sign("read", "t", "{\"valid\":true}")), "a value is only a value");
        assertThrows(IllegalArgumentException.class, () -> a.trust("", b.publicKeyB64()));
    }

    @Test
    void wrongKeyFails() {
        AgentIdentity a = AgentIdentity.create("a.example");
        AgentIdentity b = AgentIdentity.create("b.example");
        String signed = a.sign("read", "t", "https://x/y");
        // b is did:web (no resolution here); verifying a's credential with b's key fails.
        assertFalse(AgentIdentity.verifyWith(signed, b.publicKeyB64(), b.mldsaPublicKeyB64()));
    }

    @Test
    void loadRoundTrip() {
        AgentIdentity agent = AgentIdentity.create("agent.example");
        String signed = agent.sign("read", "t", "https://x/y");
        // Verifying with the agent's own keys (offline) still works; the proof set needs both.
        assertTrue(AgentIdentity.verifyWith(signed, agent.publicKeyB64(), agent.mldsaPublicKeyB64()));
        assertFalse(AgentIdentity.verifyWith(signed, agent.publicKeyB64()));
    }

    @Test
    void missingIntentFieldThrows() {
        assertThrows(
                AgentIdentity.AgentIdentityException.class,
                () -> VouchCredentials.build(
                        "did:web:a", "", "t", "https://x/y", "2026-01-01T00:00:00Z",
                        "2026-01-01T00:05:00Z", "urn:uuid:1"));
    }

    @Test
    void publicKeyForIssuerNullForNonDidKey() {
        assertEquals(null, AgentIdentity.publicKeyForIssuer("did:web:agent.example"));
    }
}
