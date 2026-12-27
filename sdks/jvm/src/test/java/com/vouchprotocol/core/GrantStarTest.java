package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** delegate with a * in the resource, against test-vectors/grant-star. */
@SuppressWarnings("unchecked")
class GrantStarTest {

    @Test
    void delegateMatchesTheSharedVector() throws IOException {
        AgentIdentity agent = AgentIdentity.create((String) null);
        String to = AgentIdentity.create((String) null).did();
        int refused = 0;
        int granted = 0;
        for (Map<String, Object> one : GuardTest.list(GuardTest.vectors("grant-star/vector.json").get("cases"))) {
            String resource = (String) one.get("resource");
            Map<String, Object> expect = (Map<String, Object>) one.get("expect");
            if (expect.containsKey("error")) {
                RuntimeException thrown = assertThrows(RuntimeException.class,
                        () -> agent.delegate(to, "read", "files", resource), resource);
                // The C ABI puts the core's error kind, "json error: ", in front.
                assertTrue(thrown.getMessage().endsWith((String) expect.get("error")), thrown.getMessage());
                refused++;
            } else {
                assertEquals(Boolean.TRUE, expect.get("granted"), resource);
                Map<String, Object> grant = JsonReader.objectStrict(agent.delegate(to, "read", "files", resource));
                Map<String, Object> subject = (Map<String, Object>) grant.get("credentialSubject");
                Map<String, Object> intent = (Map<String, Object>) subject.get("intent");
                assertEquals(resource, intent.get("resource"));
                granted++;
            }
        }
        assertTrue(refused > 0 && granted > 0);
    }
}
