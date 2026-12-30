package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * What is signed is the same on every computer, whatever its region: Thailand
 * and Saudi Arabia count the years another way and have digits of their own,
 * and Finland writes a number with a comma.
 */
class VouchLocaleTest {

    @ParameterizedTest
    @ValueSource(strings = {"th-TH-u-ca-buddhist-nu-thai", "ar-SA-u-ca-islamic-umalqura-nu-arab", "fi-FI", "tr-TR"})
    void aCredentialIsTheSameInEveryRegion(String region) {
        Locale before = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag(region));
            assertEquals("2026-12-04T13:05:09Z", AgentIdentity.iso(Instant.ofEpochSecond(1796389509L)));
            assertEquals("\"\\u0001\\u001f\\n\"", VouchCredentials.str("\u0001\u001f\n"));

            AgentIdentity root = AgentIdentity.create("root.example");
            AgentIdentity device = AgentIdentity.create(null);
            String signed = root.sign("read", "files", "https://files/x\u0001", 60);
            VouchCredentials.Credential view = new VouchCredentials.Credential(signed);
            long now = Instant.now().getEpochSecond();
            assertTrue(Math.abs(Instant.parse(view.validFrom()).getEpochSecond() - now) < 60, view.validFrom());
            assertTrue(Math.abs(Instant.parse(view.validUntil()).getEpochSecond() - 60 - now) < 60, view.validUntil());
            assertEquals("https://files/x\u0001", view.resource());
            assertTrue(AgentIdentity.verifyWith(signed, root.publicKeyB64(), root.mldsaPublicKeyB64()));
            device.trust(root.did(), root.publicKeyB64(), root.mldsaPublicKeyB64());
            assertTrue(device.verify(signed));
            assertThrows(AgentIdentity.AgentIdentityException.class, () -> root.sign("read", "files", "https://files/x", -120));

            String grant = VouchFleet.enrollDevice(root, device.did(), "read", "files", "https://files");
            String action = device.sign("read", "files", "https://files/x");
            VouchFleet.ChainResult result = VouchFleet.verifyDelegatedChain(
                    List.of(grant, action), Map.of(root.did(), root.publicKeyB64()), null, 30, null, null, null, true,
                    null, Map.of(root.did(), root.mldsaPublicKeyB64(), device.did(), device.mldsaPublicKeyB64()), true);
            assertTrue(result.ok, result.reason);
        } finally {
            Locale.setDefault(before);
        }
    }
}
