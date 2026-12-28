package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** Every Java name in sdks/features.json is public in the SDK. */
class FeatureNamesTest {

    @Test
    @SuppressWarnings("unchecked")
    void everyNameInTheFeatureListExists() throws Exception {
        byte[] text = Files.readAllBytes(Paths.get("..", "features.json"));
        Map<String, Object> list = Json.parseObject(new String(text, StandardCharsets.UTF_8));
        int checked = 0;
        for (Object o : (List<Object>) list.get("features")) {
            Map<String, Object> row = (Map<String, Object>) o;
            Object cell = ((Map<String, Object>) row.get("names")).get("java");
            Object name = cell instanceof Map ? ((Map<String, Object>) cell).get("today") : cell;
            if (name == null) continue;
            assertTrue(exists((String) name), row.get("id") + ": " + name + " is not a public Java name");
            checked++;
        }
        assertTrue(checked > 0, "the list has no Java names");
    }

    @Test
    void aNameThatIsNotThereIsNoticed() {
        assertFalse(exists("GuardTwice"));
        assertFalse(exists("Vouch.guardTwice"));
    }

    /** "Type", "Type.Nested" or "Type.method", public all the way. */
    private static boolean exists(String name) {
        int dot = name.lastIndexOf('.');
        if (type(name) != null) return true;
        Class<?> owner = dot < 0 ? null : type(name.substring(0, dot));
        return owner != null
            && Arrays.stream(owner.getMethods()).anyMatch(m -> m.getName().equals(name.substring(dot + 1)));
    }

    private static Class<?> type(String name) {
        try {
            // false: only find it, so the native library is not needed.
            ClassLoader loader = FeatureNamesTest.class.getClassLoader();
            Class<?> found = Class.forName("com.vouchprotocol.core." + name.replace('.', '$'), false, loader);
            return Modifier.isPublic(found.getModifiers()) ? found : null;
        } catch (ClassNotFoundException e) {
            return null;
        }
    }
}
