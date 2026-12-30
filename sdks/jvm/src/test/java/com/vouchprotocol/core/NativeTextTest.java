package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/** Text goes to the core as UTF-8, whole, or not at all. */
class NativeTextTest {

    /** A zero character and more text after it. */
    private static final String TAIL = "\u0000,\"more\":true}";

    private static void refused(String what, Executable call) {
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class, call, what);
        assertTrue(e.getMessage().contains(what), e.getMessage());
    }

    @Test
    void verifyWithRefusesAZeroCharacter() {
        AgentIdentity agent = AgentIdentity.create("agent.example");
        String signed = agent.sign("read", "t", "https://x/y");
        String pub = agent.publicKeyB64();
        refused("zero character", () -> AgentIdentity.verifyWith(signed + TAIL, pub));
        refused("zero character", () -> AgentIdentity.verifyWith(signed, pub + TAIL));
        refused("zero character", () -> AgentIdentity.verifyWith(signed, pub, agent.mldsaPublicKeyB64() + TAIL));
        assertFalse(agent.verify(signed + TAIL));
        assertTrue(AgentIdentity.verifyWith(signed, pub, agent.mldsaPublicKeyB64()));
    }

    @Test
    void everyCallRefusesAZeroCharacter() {
        refused("zero character", () -> Vouch.canonicalize("{\"a\":1}" + TAIL));
        refused("zero character", () -> Vouch.verifyDecision("{}" + TAIL));
        refused("zero character", () -> VouchRobotics.configHash("{\"a\":1}" + TAIL));
        refused("zero character", () -> Vouch.canonicalize("\u0000"));
    }

    @Test
    void halfOfACharacterIsRefused() {
        refused("not valid Unicode", () -> Vouch.canonicalize("{\"a\":\"\uD800\"}"));
        refused("not valid Unicode", () -> Vouch.canonicalize("{\"a\":\"\uDC00x\"}"));
        refused("not valid Unicode", () -> VouchRobotics.configHash("{\"a\":\"x\uD83D\"}"));
        assertEquals("{\"a\":\"\uD83D\uDE00\"}", Vouch.canonicalize("{\"a\":\"\uD83D\uDE00\"}"));
    }

    /** Sends text both ways in a JVM whose own encoding is not UTF-8. */
    public static final class Latin1Probe {
        public static void main(String[] args) {
            String json = "{\"a\":\"caf\u00e9 \u20ac \uD83D\uDE00\"}";
            String escaped = "{\"a\":\"caf\\u00e9 \\u20ac \\ud83d\\ude00\"}";
            boolean same = json.equals(Vouch.canonicalize(json)) && json.equals(Vouch.canonicalize(escaped))
                    && VouchRobotics.configHash(json).equals(VouchRobotics.configHash(escaped));
            System.out.print(same ? "same" : "changed");
        }
    }

    @Test
    void textIsUtf8WhateverTheJvmDefault() throws Exception {
        String java = ProcessHandle.current().info().command().orElse("java");
        List<String> command = new ArrayList<>(Arrays.asList(java,
                "-Djna.encoding=ISO-8859-1", "-Dfile.encoding=ISO-8859-1",
                "-cp", System.getProperty("java.class.path")));
        String libraryPath = System.getProperty("jna.library.path");
        if (libraryPath != null) {
            command.add(1, "-Djna.library.path=" + libraryPath);
        }
        command.add(Latin1Probe.class.getName());
        // The output goes to a file, so waiting has a time limit: reading a
        // pipe to its end would wait for as long as the probe runs.
        Path output = Files.createTempFile("vouch-latin1-probe", ".txt");
        try {
            Process probe = new ProcessBuilder(command).redirectErrorStream(true)
                    .redirectOutput(output.toFile()).start();
            boolean finished = probe.waitFor(60, TimeUnit.SECONDS);
            if (!finished) {
                probe.destroyForcibly();
            }
            String out = new String(Files.readAllBytes(output), StandardCharsets.ISO_8859_1);
            assertTrue(finished, "the probe JVM did not finish in 60 seconds: " + out);
            assertEquals("same", out);
        } finally {
            Files.deleteIfExists(output);
        }
    }

    @Test
    void textComesBackAsUtf8WhateverTheJnaDefault() {
        String json = "{\"a\":\"caf\u00e9 \u20ac \uD83D\uDE00\"}";
        String before = System.getProperty("jna.encoding");
        System.setProperty("jna.encoding", "ISO-8859-1");
        try {
            assertEquals(json, Vouch.canonicalize(json));
        } finally {
            if (before == null) {
                System.clearProperty("jna.encoding");
            } else {
                System.setProperty("jna.encoding", before);
            }
        }
    }

    /** Every way JNA can open a native library or reach a function in it. */
    private static final List<String> NATIVE_ENTRY_POINTS = Arrays.asList("Native.load(", "Native.load<",
            "Native.loadLibrary(", "Native.register(", "NativeLibrary.getInstance(", "Function.getFunction(");

    @Test
    void everyLibraryLoadsThroughOnePlace() throws IOException {
        List<String> loaders;
        try (Stream<Path> files = Files.walk(Path.of("src/main"))) {
            loaders = files.filter(p -> p.toString().endsWith(".java") || p.toString().endsWith(".kt"))
                    .filter(p -> NATIVE_ENTRY_POINTS.stream().anyMatch(read(p)::contains))
                    .map(p -> p.getFileName().toString())
                    .sorted()
                    .collect(Collectors.toList());
        }
        // NativeText.java loads the C ABI with the checks on text. The
        // generated Kotlin bindings (vouch_core.kt) send text with its length,
        // so a zero character in it reaches the core whole. GuardNative.java
        // sends the guard's JSON as UTF-8 bytes it checks itself (no zero byte,
        // no half character; see guardTextIsCheckedToo). PolicyFile.java loads
        // the C library, to open the policy file, and sends the core nothing.
        assertEquals(Arrays.asList("GuardNative.java", "NativeText.java", "PolicyFile.java", "vouch_core.kt"), loaders);
    }

    /**
     * The type mapper in NativeText checks a String argument only. A native
     * call takes text as a String, numbers, and PointerByReference for what
     * the core gives back. Only vouch_string_free takes a Pointer in.
     */
    private static boolean allowed(Method m, Class<?> type) {
        if (type == String.class || type == PointerByReference.class) {
            return true;
        }
        if (type.isPrimitive() && type != char.class && type != void.class) {
            return true;
        }
        // The media call takes a picture or a sound as bytes and their length:
        // data, never text.
        if (m.getName().equals("vouch_media_bytes") && (type == byte[].class || type == VouchRules.Size.class)) {
            return true;
        }
        // The robot tools request can hold a seed, so VouchRules sends it in
        // its own checked buffer, which it wipes after the call.
        if (m.getName().equals("vouch_robot_tools_rules") && type == com.sun.jna.Memory.class) {
            return true;
        }
        return type == Pointer.class && m.getName().equals("vouch_string_free");
    }

    @Test
    void noNativeCallTakesTextAnyOtherWay() throws Exception {
        List<Class<?>> libs = new ArrayList<>();
        for (String name : classNames()) {
            // The generated Kotlin bindings (package uniffi) send text with its
            // length; everyLibraryLoadsThroughOnePlace keeps them apart.
            if (!name.startsWith("uniffi.")) {
                Class<?> c = Class.forName(name, false, Vouch.class.getClassLoader());
                // GuardNative.Lib takes checked bytes, and PolicyFile.C is the C
                // library: everyLibraryLoadsThroughOnePlace names both.
                if (c == GuardNative.Lib.class || c == PolicyFile.C.class) {
                    continue;
                }
                if (c.isInterface() && Library.class.isAssignableFrom(c)) {
                    libs.add(c);
                }
            }
        }
        assertTrue(libs.contains(Vouch.Lib.class) && libs.contains(VouchRobotics.Lib.class), libs.toString());
        List<String> other = new ArrayList<>();
        for (Class<?> lib : libs) {
            for (Method m : lib.getMethods()) {
                for (Class<?> type : m.getParameterTypes()) {
                    if (!allowed(m, type)) {
                        other.add(lib.getName() + "." + m.getName() + "(" + type.getSimpleName() + ")");
                    }
                }
            }
        }
        Collections.sort(other);
        assertEquals(Collections.emptyList(), other);
    }

    @Test
    void guardTextIsCheckedToo() {
        assertThrows(IllegalArgumentException.class, () -> GuardNative.utf8("{\"a\":\"x" + TAIL));
        assertThrows(IllegalArgumentException.class, () -> GuardNative.utf8("\ud800"));
        byte[] whole = GuardNative.utf8("{\"a\":\"\u00e9\"}");
        assertEquals(0, whole[whole.length - 1]);
    }

    @Test
    void theParameterRuleRefusesOtherKindsOfText() throws Exception {
        Method free = Vouch.Lib.class.getMethod("vouch_string_free", Pointer.class);
        Method canonicalize = Vouch.Lib.class.getMethod("vouch_canonicalize", String.class, PointerByReference.class);
        for (Class<?> type : Arrays.asList(byte[].class, String[].class, com.sun.jna.WString.class,
                com.sun.jna.Memory.class, java.nio.ByteBuffer.class, char[].class, char.class, Object.class,
                Pointer.class)) {
            assertFalse(allowed(canonicalize, type), type.getName());
        }
        assertTrue(allowed(free, Pointer.class));
        assertTrue(allowed(canonicalize, String.class));
        assertTrue(allowed(canonicalize, long.class));
        assertTrue(allowed(canonicalize, PointerByReference.class));
    }

    /** The names of every class built from src/main, from a folder or a jar. */
    private static List<String> classNames() throws Exception {
        URI where = Vouch.class.getProtectionDomain().getCodeSource().getLocation().toURI();
        Path root = Path.of(where);
        if (Files.isDirectory(root)) {
            return classNames(root);
        }
        try (FileSystem jar = FileSystems.newFileSystem(root, (ClassLoader) null)) {
            return classNames(jar.getPath("/"));
        }
    }

    private static List<String> classNames(Path root) throws IOException {
        try (Stream<Path> files = Files.walk(root)) {
            return files.filter(p -> p.toString().endsWith(".class"))
                    .map(p -> root.relativize(p).toString().replace('\\', '/'))
                    .filter(n -> !n.startsWith("META-INF/") && !n.endsWith("module-info.class"))
                    .map(n -> n.substring(0, n.length() - ".class".length()).replace('/', '.'))
                    .sorted()
                    .collect(Collectors.toList());
        }
    }

    private static String read(Path p) {
        try {
            return Files.readString(p);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
