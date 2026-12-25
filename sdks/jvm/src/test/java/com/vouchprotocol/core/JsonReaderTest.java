package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The SDK's JSON reader reads JSON and nothing else. */
class JsonReaderTest {

    private static String nested(int levels) {
        return "[".repeat(levels) + "]".repeat(levels);
    }

    @Test
    void veryDeepNestingIsRefusedNotACrash() {
        assertThrows(IllegalArgumentException.class, () -> JsonReader.parse(nested(200_000)));
        assertThrows(IllegalArgumentException.class,
                () -> JsonReader.parse("{\"a\":".repeat(200_000) + "1" + "}".repeat(200_000)));
        assertTrue(JsonReader.object("{\"a\":" + nested(200_000) + "}").isEmpty());
    }

    @Test
    void nestingUpToTheLimitIsRead() {
        assertTrue(JsonReader.parse(nested(JsonReader.MAX_NESTING)) instanceof List);
        assertThrows(IllegalArgumentException.class, () -> JsonReader.parse(nested(JsonReader.MAX_NESTING + 1)));
        String objects = "{\"a\":".repeat(JsonReader.MAX_NESTING - 1) + "{}" + "}".repeat(JsonReader.MAX_NESTING - 1);
        assertTrue(JsonReader.parse(objects) instanceof Map);
        assertThrows(IllegalArgumentException.class, () -> JsonReader.parse("[" + objects + "]"));
    }

    /** What {@code call} gives on a new thread with a stack of {@code stackBytes}. */
    private static Object onSmallStack(long stackBytes, java.util.concurrent.Callable<Object> call)
            throws InterruptedException {
        Object[] result = new Object[1];
        Thread t = new Thread(null, () -> {
            try {
                result[0] = call.call();
            } catch (Throwable e) {
                result[0] = e;
            }
        }, "small-stack", stackBytes);
        t.start();
        t.join(60_000);
        assertFalse(t.isAlive(), "the small-stack thread did not finish");
        return result[0];
    }

    @Test
    void deepNestingIsReadOrRefusedOnASmallStack() throws InterruptedException {
        for (long stack : new long[] {64 * 1024, 128 * 1024, 256 * 1024}) {
            Object deepest = onSmallStack(stack, () -> JsonReader.parse(nested(JsonReader.MAX_NESTING)));
            assertTrue(deepest instanceof List, stack + ": " + deepest);
            String objects = "{\"a\":".repeat(JsonReader.MAX_NESTING - 1) + "{}" + "}".repeat(JsonReader.MAX_NESTING - 1);
            assertTrue(onSmallStack(stack, () -> JsonReader.parse(objects)) instanceof Map, String.valueOf(stack));
            Object tooDeep = onSmallStack(stack, () -> JsonReader.parse(nested(JsonReader.MAX_NESTING + 1)));
            assertTrue(tooDeep instanceof IllegalArgumentException, stack + ": " + tooDeep);
            String credential = "{\"a\":" + nested(200_000) + "}";
            Object read = onSmallStack(stack, () -> new VouchCredentials.Credential(credential).action());
            assertNull(read, stack + ": " + read);
        }
    }

    @Test
    void deepValuesComeBackWhole() {
        Object v = JsonReader.parse("{\"a\":[{\"b\":[1,{\"c\":\"d\"}]},[]],\"e\":{\"f\":null}}");
        assertEquals("{a=[{b=[1.0, {c=d}]}, []], e={f=null}}", String.valueOf(v));
    }

    @Test
    void textThatEndsEarlyIsRefusedAsNotJson() {
        for (String bad : Arrays.asList("", " ", "[", "[1", "[1,", "{", "{\"a\"", "{\"a\":", "{\"a\":1", "{\"a\":1,",
                "\"abc", "\"\\", "\"\\u00", "tru", "nul", "-")) {
            assertThrows(IllegalArgumentException.class, () -> JsonReader.parse(bad), "<" + bad + ">");
        }
    }

    @Test
    void aCharacterThatStartsNoValueIsNamed() {
        assertEquals("unexpected character at 3",
                assertThrows(IllegalArgumentException.class, () -> JsonReader.parse("[1,]")).getMessage());
        assertEquals("unexpected character at 5",
                assertThrows(IllegalArgumentException.class, () -> JsonReader.parse("{\"a\":x}")).getMessage());
        assertEquals("bad number at 0",
                assertThrows(IllegalArgumentException.class, () -> JsonReader.parse("-x")).getMessage());
        for (String bad : Arrays.asList("{,}", "{\"a\" 1}", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1]", "[1}", "{1:2}",
                "[,1]", "{\"a\":1,}")) {
            assertThrows(IllegalArgumentException.class, () -> JsonReader.parse(bad), bad);
        }
    }

    @Test
    void aKeyNamedTwiceIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> JsonReader.parse("{\"a\":1,\"a\":2}"));
        assertThrows(IllegalArgumentException.class, () -> JsonReader.parse("{\"a\":1,\"\\u0061\":2}"));
        assertThrows(IllegalArgumentException.class, () -> JsonReader.parse("[{\"valid\":false,\"valid\":true}]"));
        assertTrue(JsonReader.object("{\"valid\":false,\"valid\":true}").isEmpty());
        Map<?, ?> ok = (Map<?, ?>) JsonReader.parse("{\"a\":1,\"b\":{\"a\":2}}");
        assertEquals(2, ok.size());
    }

    @Test
    void numbersJsonDoesNotHaveAreRefused() {
        for (String bad : Arrays.asList("+1", "01", "-01", "00", "1.", ".5", "-", "-.5", "1e", "1e+", "1.e5",
                "1e999", "-1e999", "1E400", "1" + "0".repeat(400), "[+1]", "{\"a\":01}")) {
            assertThrows(IllegalArgumentException.class, () -> JsonReader.parse(bad), bad);
        }
    }

    @Test
    void escapesJsonDoesNotHaveAreRefused() {
        for (String bad : Arrays.asList("\"\\u+041\"", "\"\\u-001\"", "\"\\u00g1\"", "\"\\u 041\"")) {
            assertThrows(IllegalArgumentException.class, () -> JsonReader.parse(bad), bad);
        }
        assertEquals("A\u00e9", JsonReader.parse("\"\\u0041\\u00E9\""));
    }

    @Test
    void validJsonReadsAsBefore() {
        for (String[] pair : new String[][] {
                {"0", "0.0"}, {"-0", "-0.0"}, {"1", "1.0"}, {"-1", "-1.0"}, {"0.5", "0.5"}, {"1e5", "100000.0"},
                {"1E+5", "100000.0"}, {"1e-5", "1.0E-5"}, {"123.456e7", "1.23456E9"},
                {"9007199254740993", "9.007199254740992E15"}, {"1.7976931348623157e308", "1.7976931348623157E308"}}) {
            assertEquals(Double.valueOf(pair[1]), JsonReader.parse(pair[0]), pair[0]);
        }
        Map<?, ?> m = (Map<?, ?>) JsonReader.parse(
                " {\"valid\" : true, \"n\": [1, -2.5, null, false], \"s\": \"a\\\"b\\\\c\\/d\\n\", \"o\": {}} ");
        assertEquals(Arrays.asList("valid", "n", "s", "o"), List.copyOf(m.keySet()));
        assertEquals(Boolean.TRUE, m.get("valid"));
        assertEquals(Arrays.asList(1.0, -2.5, null, false), m.get("n"));
        assertEquals("a\"b\\c/d\n", m.get("s"));
        assertTrue(((Map<?, ?>) m.get("o")).isEmpty());
    }
}
