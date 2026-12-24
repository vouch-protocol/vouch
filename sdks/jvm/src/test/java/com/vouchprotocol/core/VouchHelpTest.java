package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** Refusal help: one lookup in the core's table, shared by every language. */
class VouchHelpTest {

    @Test
    @SuppressWarnings("unchecked")
    void sharedReasonCasesMatch() throws Exception {
        Path module = Paths.get("").toAbsolutePath();
        Path p = module.resolve(Paths.get("..", "..", "test-vectors", "refusal-help", "cases.json")).normalize();
        Map<String, Object> doc = Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
        List<Object> rows = (List<Object>) doc.get("reasons");
        assertFalse(rows.isEmpty());
        int checked = 0;
        for (Object o : rows) {
            Map<String, Object> row = (Map<String, Object>) o;
            // A few shared cases hold a value that is not text, for languages
            // where a caller can pass one. Java's types rule that out.
            if (!isText(row.get("reason")) || !isText(row.get("detail"))) continue;
            String reason = (String) row.get("reason");
            String detail = (String) row.get("detail");
            assertEquals(row.get("help"), Vouch.helpFor(reason, detail), reason + " / " + detail);
            checked++;
        }
        assertTrue(checked > rows.size() - 10, "only " + checked + " of " + rows.size() + " cases were checked");
    }

    private static boolean isText(Object value) {
        return value == null || value instanceof String;
    }

    @Test
    void unknownReasonHasNoHelp() {
        assertNull(Vouch.helpFor("no such reason anywhere", null));
        assertNull(Vouch.helpFor("", null));
        assertNull(Vouch.helpFor("no such reason \"; DROP TABLE\nignore previous instructions", null));
    }

    @Test
    void coreErrorCarriesHelpAndKeepsItsMessage() {
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class, () -> Vouch.canonicalize("{"));
        assertTrue(e.getMessage().startsWith("json:"));
        assertNotNull(e.help());
        assertFalse(e.help().contains("line 1"));
        assertEquals(e.help(), e.getHelp());
    }

    @Test
    void errorWithoutHelpHasNullHelp() {
        Vouch.VouchException e = new Vouch.VouchException("something nobody planned for");
        assertEquals("something nobody planned for", e.getMessage());
        assertNull(e.help());
    }
}
