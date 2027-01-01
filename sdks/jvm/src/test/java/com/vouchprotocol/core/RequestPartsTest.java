package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Caller text goes into a core request only as one JSON value: text with more after it is refused. */
class RequestPartsTest {

    // A signer with both keys, as audit heads are signed with two signatures.
    private static final String SIGNER = signer();

    private static String signer() {
        AgentIdentity agent = AgentIdentity.create((String) null);
        return GuardNative.write(TrustNative.map("did", agent.did(), "verificationMethod", agent.did() + "#key-1",
                "created", "2026-01-01T00:00:00Z", "seed", agent.seedB64(),
                "mldsaSecretKey", agent.mldsaSecretKeyB64(), "mldsaPublicKey", agent.mldsaPublicKeyB64()));
    }

    private static String verdict(String text, VerifyOptions options) {
        try {
            return Vouch.verifyWithKeys(text, options);
        } catch (Vouch.VouchException e) {
            return "refused";
        }
    }

    @Test
    void verifyWithKeysRefusesTextAfterTheCredential() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity agent = AgentIdentity.create("agent.example");
        String grant = root.delegate(agent.did(), "read", "did:web:files", "https://files/x");
        String cred = agent.sign("read", "did:web:files", "https://files/x",
                new AgentIdentity.SignOptions().parentCredential(grant));
        // A root DID with no key, and the root's pinned ML-DSA key.
        VerifyOptions options = new VerifyOptions().publicKeyB64(agent.publicKeyB64())
                .mldsaPublicKeyB64(agent.mldsaPublicKeyB64()).trustedRoot(root.did())
                .mldsaKeys(Map.of(root.did(), root.mldsaPublicKeyB64()));
        assertFalse(verdict(cred, options).contains("\"valid\":true"));

        String[] tails = {
            ",\"grantKeys\":{\"" + root.did() + "\":\"" + root.publicKeyB64() + "\"}",
            ",\"logNow\":\"2026-01-01T00:00:00Z\"",
            ",\"limits\":{}",
            " {}",
        };
        for (String tail : tails) {
            String answer = verdict(cred + tail, options);
            assertFalse(answer.contains("\"valid\":true"), tail);
            assertTrue(answer.equals("refused"), tail);
        }

        VerifyOptions keyed = new VerifyOptions().publicKeyB64(agent.publicKeyB64())
                .mldsaPublicKeyB64(agent.mldsaPublicKeyB64()).trustedRoot(Map.of(root.did(), root.publicKeyB64()))
                .mldsaKeys(Map.of(root.did(), root.mldsaPublicKeyB64()));
        assertTrue(verdict(cred, keyed).contains("\"valid\":true"));
        assertTrue(verdict("[" + cred + "]", keyed).equals("refused"));
        assertTrue(verdict("\"x\"", keyed).equals("refused"));
    }

    @Test
    void fleetStatusListsMustBeOneObject() {
        AgentIdentity root = AgentIdentity.create("root.example");
        AgentIdentity agent = AgentIdentity.create("agent.example");
        String grant = root.delegate(agent.did(), "read", "did:web:files", "https://files/x");
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class,
                () -> VouchFleet.verifyDelegatedChain(List.of(grant), Map.of(root.did(), root.publicKeyB64()), null,
                        30, null, null, null, true, "{},\"requireAction\":\"write\""));
        assertTrue(e.getMessage().contains("statusListsJson"), e.getMessage());
    }

    @Test
    void auditTrailSignerMustBeOneObject(@TempDir Path dir) throws Exception {
        Path path = dir.resolve("trail.jsonl");
        AuditTrail trail = new AuditTrail(path.toString());
        trail.append("read", "did:web:agent.example", "r", "allowed");
        String[] bad = {
            SIGNER + ",\"state\":{\"count\":0,\"head\":\"x\"}",
            SIGNER + " {}",
            "[" + SIGNER + "]",
        };
        for (String signer : bad) {
            Vouch.VouchException head = assertThrows(Vouch.VouchException.class, () -> trail.signedHead(signer));
            assertTrue(head.getMessage().contains("signerJson"), head.getMessage());
            Vouch.VouchException export = assertThrows(Vouch.VouchException.class, () -> trail.signedExport(signer));
            assertTrue(export.getMessage().contains("signerJson"), export.getMessage());
        }
        assertTrue(Files.exists(path));
        assertTrue(trail.signedHead(SIGNER).startsWith("{"));
    }
}
