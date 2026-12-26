package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.sun.jna.Platform;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Policies, rules in code, the files a server's owner writes, the replay store and the JSON in between. */
class PolicyTest {

    static final String GOOD = "{\"version\":1,\"target\":\"files\",\"trust\":{\"allowAnyIssuer\":true},"
            + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"read\",\"resource\":\"reports/**\"}]}]}";

    static Path file(Path dir, String name, String text, String mode) throws Exception {
        Path file = Files.write(dir.resolve(name), text.getBytes(StandardCharsets.UTF_8));
        if (!Platform.isWindows()) Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(mode));
        return file;
    }

    // -- strict JSON -------------------------------------------------------------

    @Test
    void strictJsonReadsWhatItWrites() {
        for (String text : Arrays.asList("{}", "[]", "null", "true", "false", "\"\"", "0", "-1", "9007199254740993",
                "18446744073709551615", "-9223372036854775808", "1.0", "0.1", "1.0E-5",
                "{\"a\":[1,2.5,{\"b\":null}],\"\":\"\\u0000\\n\\\"\\\\\u20ac\ud83d\ude00\"}")) {
            assertEquals(text, GuardNative.write(JsonReader.parseStrict(text)));
        }
        assertEquals("\u20ac\ud83d\ude00/", JsonReader.parseStrict(" \"\\u20AC\\ud83d\\uDE00\\/\" "));
        assertEquals(9007199254740993L, JsonReader.parseStrict("9007199254740993"));
        assertEquals(new BigInteger("18446744073709551615"), JsonReader.parseStrict("18446744073709551615"));
        assertEquals(1e300, JsonReader.parseStrict("1e300"));
    }

    @Test
    void strictJsonRefusesAnythingElse() {
        for (String text : Arrays.asList("", " ", "{", "}", "[", "[1", "[1,", "[1,]", "[,1]", "{\"a\"", "{\"a\":", "{\"a\":1",
                "{\"a\":1,", "{\"a\":1,}", "{a:1}", "{'a':1}", "{\"a\" 1}", "{1:1}", "nul", "nulls", "True", "tru", "NaN",
                "Infinity", "-Infinity", "-", "+1", "01", "-01", ".5", "1.", "1.e3", "1e", "1e+", "0x10", "1_0", "1 2", "1f",
                "1d", "1e400", "-1e400", "\u0661", "\"", "\"\\", "\"\\x\"", "\"\\u12\"", "\"\\u12", "\"\\u+123\"",
                "\"\\u\u0661\u0661\u0661\u0661\"", "\"a\nb\"", "\"\\ud800\"", "\"\\udc00\\ud800\"", "\"\ud800\"",
                "{\"a\":1,\"a\":1}", "{\"a\":1,\"\\u0061\":2}", "{\"x\":{\"a\":1,\"a\":2}}", "\ufeff{}", "{}\u0000", "{}{}",
                "{}//", "\u00a0{}", digits(JsonReader.MAX_DIGITS + 1), nested(JsonReader.MAX_DEPTH + 1), nested(1_000_000))) {
            try {
                Object read = JsonReader.parseStrict(text);
                fail("read " + (text.length() > 40 ? text.substring(0, 40) : text) + " as " + read);
            } catch (IllegalArgumentException expected) {
                // the one way it says no
            }
        }
        JsonReader.parseStrict(nested(JsonReader.MAX_DEPTH));
        JsonReader.parseStrict(digits(JsonReader.MAX_DIGITS));
        assertThrows(IllegalArgumentException.class, () -> JsonReader.objectStrict("[]"));
    }

    private static String digits(int count) {
        return String.join("", Collections.nCopies(count, "9"));
    }

    private static String nested(int levels) {
        return String.join("", Collections.nCopies(levels, "[")) + String.join("", Collections.nCopies(levels, "]"));
    }

    @Test
    void whatWasReadCannotBeChanged() {
        Map<String, Object> read = JsonReader.objectStrict("{\"a\":{\"b\":[1]}}");
        assertThrows(UnsupportedOperationException.class, () -> read.put("a", 1));
        assertThrows(UnsupportedOperationException.class, () -> GuardNative.object(read.get("a")).clear());
        assertThrows(UnsupportedOperationException.class, () -> ((List<?>) GuardNative.object(read.get("a")).get("b")).remove(0));
    }

    @Test
    void theWriterRefusesWhatJsonCannotHold() {
        Map<Object, Object> badKey = new HashMap<>();
        badKey.put(1, 1);
        List<Object> itself = new ArrayList<>();
        itself.add(itself);
        for (Object value : Arrays.asList(Double.NaN, Double.NEGATIVE_INFINITY, new Object(), 'c', new int[0], badKey, itself)) {
            assertThrows(IllegalArgumentException.class, () -> GuardNative.write(value));
        }
    }

    @Test
    void textGoesToTheLibraryAsUtf8() {
        assertArrayEquals(new byte[] {(byte) 0xe2, (byte) 0x82, (byte) 0xac, 0}, GuardNative.utf8("\u20ac"));
        assertThrows(IllegalArgumentException.class, () -> GuardNative.utf8("a\u0000b"));
        assertThrows(IllegalArgumentException.class, () -> GuardNative.utf8("a\ud800"));
        assertThrows(IllegalArgumentException.class, () -> GuardNative.utf8("\udc00a"));
    }

    // -- the policy file ------------------------------------------------------------

    @Test
    void aFileThatOnlyItsOwnerCanChangeIsRead(@TempDir Path dir) throws Exception {
        for (String mode : Arrays.asList("rw-------", "rw-r--r--", "r--r--r--")) {
            Path file = file(dir, "p " + mode + ".json", "{\"\u20ac\":1}", mode);
            FakeCore core = new FakeCore();
            Policy policy = Policy.load(file.toString(), core);
            assertEquals("files", policy.target());
            assertEquals(file.toString(), policy.source());
            Map<String, Object> asked = core.asked("load").get(0);
            assertEquals("{\"\u20ac\":1}", new String(Base64.getDecoder().decode((String) asked.get("textB64")),
                    StandardCharsets.UTF_8));
            assertEquals(file.toString(), asked.get("source"));
        }
    }

    @Test
    void aFileThatOthersCanChangeIsRefused(@TempDir Path dir) throws Exception {
        assumeTrue(!Platform.isWindows());
        Path file = file(dir, "it's.json", GOOD, "rw-rw-rw-");
        String message = assertThrows(PolicyException.class, () -> Policy.load(file)).getMessage();
        assertEquals(file + ": policy file can be changed by other users (to fix it, run: chmod go-w '"
                + dir + "/it'\"'\"'s.json')", message);
        // The same through a link.
        Path link = Files.createSymbolicLink(dir.resolve("link.json"), file);
        assertThrows(PolicyException.class, () -> Policy.load(link));
    }

    @Test
    void whoCanChangeAFile(@TempDir Path dir) throws Exception {
        Path passwd = file(dir, "passwd", "root:x:0:0::/:/bin/sh\nann:x:1000:1000::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\n"
                + "eve:x:1002:2000::/:/bin/sh\nbroken\n", "rw-r--r--");
        Path group = file(dir, "group", "root:x:0:\nann:x:1000:\nbob:x:1001:bob,eve\nteam:x:2000:\nmine:x:3000:ann\n", "rw-r--r--");
        int me = 1000;
        assertFalse(PolicyFile.othersCanWrite(1000, 1000, 0100644, me, passwd, group));
        assertFalse(PolicyFile.othersCanWrite(0, 0, 0100644, me, passwd, group));
        assertFalse(PolicyFile.othersCanWrite(1000, 1000, 0100664, me, passwd, group), "ann's own group");
        assertTrue(PolicyFile.othersCanWrite(1001, 1001, 0100600, me, passwd, group), "bob owns it");
        assertTrue(PolicyFile.othersCanWrite(1000, 1000, 0100602, me, passwd, group), "everybody can write");
        assertTrue(PolicyFile.othersCanWrite(1001, 1001, 0100660, 1001, passwd, group), "eve is in bob's group");
        assertTrue(PolicyFile.othersCanWrite(1000, 2000, 0100660, me, passwd, group), "eve's first group");
        assertTrue(PolicyFile.othersCanWrite(1000, 3000, 0100660, me, passwd, group), "not ann's first group");
        assertTrue(PolicyFile.othersCanWrite(1003, 1003, 0100660, 1003, passwd, group), "nobody knows this user");
        assertTrue(PolicyFile.othersCanWrite(1000, 1000, 0100660, me, dir.resolve("none"), group));
        assertTrue(PolicyFile.othersCanWrite(1000, 1000, 0100660, me, passwd, dir.resolve("none")));
        assertTrue(PolicyFile.othersCanWrite(1000, 1000, 0100660, me, passwd, passwd), "no such group");
    }

    @Test
    void whatIsNoPlainFileIsRefused(@TempDir Path dir) throws Exception {
        assertEquals(dir + ": cannot read the policy file (not a regular file)",
                assertThrows(PolicyException.class, () -> Policy.load(dir)).getMessage());
        assertTrue(assertThrows(PolicyException.class, () -> Policy.load(dir.resolve("none.json"))).getMessage()
                .contains("there is no such file. To make it: "));
        assertTrue(assertThrows(PolicyException.class, () -> Policy.load("p.YAML")).getMessage().contains("JSON only"));
        char[] big = new char[PolicyFile.MAX_BYTES + 1];
        Arrays.fill(big, ' ');
        Path large = file(dir, "large.json", new String(big), "rw-------");
        assertEquals(large + ": policy file is larger than 1 MiB",
                assertThrows(PolicyException.class, () -> Policy.load(large)).getMessage());
        assertEquals(PolicyFile.MAX_BYTES, PolicyFile.read(
                file(dir, "full.json", new String(big, 1, PolicyFile.MAX_BYTES), "rw-------").toString(), "policy file").length);
        assumeTrue(!Platform.isWindows());
        assertThrows(PolicyException.class, () -> Policy.load("/dev/zero"));
        Path pipe = dir.resolve("pipe.json");
        assertEquals(0, new ProcessBuilder("mkfifo", pipe.toString()).start().waitFor());
        assertThrows(PolicyException.class, () -> Policy.load(pipe));
        Path closed = file(dir, "closed.json", GOOD, "---------");
        assumeTrue(!Files.isReadable(closed));
        assertEquals(closed + ": cannot read the policy file (PermissionError)",
                assertThrows(PolicyException.class, () -> Policy.load(closed)).getMessage());
    }

    @Test
    void whereThePolicyIsLookedFor() {
        assertEquals("/a/b.json", PolicyFile.find(name -> name.equals("VOUCH_POLICY") ? " /a/b.json " : null));
        assertEquals(PolicyFile.NO_POLICY,
                assertThrows(PolicyException.class, () -> PolicyFile.find(name -> "  ")).getMessage());
    }

    @Test
    void anAnswerThatIsNoPolicyIsAnError() {
        for (Object load : Arrays.asList("", "[]", "null", "{}", "{\"policy\":null,\"text\":\"{}\"}",
                "{\"policy\":{},\"text\":null}", "{\"policy\":{},\"text\":\"{}\",\"errors\":null}",
                "{\"policy\":{},\"text\":\"{}\",\"errors\":{}}", new UnsatisfiedLinkError(), new Vouch.VouchException("no"),
                new NoClassDefFoundError())) {
            FakeCore core = new FakeCore();
            core.load = load;
            assertThrows(PolicyException.class, () -> Policy.fromJson("{}", core), String.valueOf(load));
        }
        FakeCore core = new FakeCore();
        core.load = "{\"policy\":null,\"errors\":[\"a: /version: must be 1\",\"a: /rules: must be a list\"]}";
        PolicyException e = assertThrows(PolicyException.class, () -> Policy.fromJson("{}", core));
        assertEquals(Arrays.asList("a: /version: must be 1", "a: /rules: must be a list"), e.errors());
        assertEquals("a: /version: must be 1\na: /rules: must be a list", e.getMessage());
        assertThrows(PolicyException.class, () -> Policy.fromJson("\"\ud800\"", new FakeCore()));
    }

    @Test
    void theRulesAloneSayNoWhenAnythingIsWrong() {
        FakeCore core = new FakeCore();
        Policy policy = Policy.fromJson("{}", core);
        core.load = "{\"allow\":true,\"reason\":\"allowed\",\"ruleId\":\"r\",\"tier\":\"sensitive\"}";
        assertTrue(policy.checkRules("did:key:zA", "read", "files", "x", null).allow());
        for (Object answer : Arrays.asList("", "[]", "{}", "{\"allow\":\"true\"}", "{\"allow\":1}", "{\"allow\":null}",
                new UnsatisfiedLinkError(), new IllegalStateException())) {
            core.load = answer;
            assertFalse(policy.checkRules("did:key:zA", "read", "files", "x", null).allow());
        }
    }

    // -- the revoked list ----------------------------------------------------------------

    @Test
    void theRevokedListIsReadForEachCall(@TempDir Path dir) throws Exception {
        Path file = file(dir, "vouch-policy.json", "{}", "rw-------");
        FakeCore core = FakeCore.with(FakeCore.done(FakeCore.NO));
        Guard gate = new Guard(Policy.load(file.toString(), core), GuardTest.quiet());
        Path list = dir.resolve("vouch-revoked.json");
        assertNull(listed(gate, core), "there is none, and there has been none");
        file(dir, "vouch-revoked.json", "{\"version\":1,\"revoked\":[]}", "rw-------");
        assertEquals("{\"version\":1,\"revoked\":[]}", listed(gate, core));
        Files.delete(list);
        assertEquals("", listed(gate, core), "it is gone");
        file(dir, "vouch-revoked.json", "{}", "rw-rw-rw-");
        assertEquals("", listed(gate, core), "others can change it");
        Files.write(list, new byte[] {(byte) 0xff});
        Files.setPosixFilePermissions(list, PosixFilePermissions.fromString("rw-------"));
        assertEquals("", listed(gate, core), "it is not text");
        Files.delete(list);
        assertThrows(PolicyException.class, () -> new Guard(Policy.load(file.toString(), core), GuardTest.quiet()));
    }

    private static Object listed(Guard gate, FakeCore core) {
        gate.check("{}", GuardTest.READ);
        List<Map<String, Object>> asked = core.asked("step");
        return asked.get(asked.size() - 1).get("revokedList");
    }

    @Test
    void aListThatThePolicyNamesMustBeThere(@TempDir Path dir) throws Exception {
        Path file = file(dir, "vouch-policy.json", "{}", "rw-------");
        FakeCore core = FakeCore.with(FakeCore.done(FakeCore.NO));
        core.load = FakeCore.POLICY.replace("\"checks\":{}", "\"checks\":{\"revokedList\":\"mine.json\"}");
        assertTrue(assertThrows(PolicyException.class, () -> new Guard(Policy.load(file.toString(), core), GuardTest.quiet()))
                .getMessage().startsWith(dir.toRealPath() + "/mine.json: the revoked list is not there"));
        file(dir, "mine.json", "{\"version\":1,\"revoked\":[{\"did\":\"did:key:zA\"}]}", "rw-------");
        file(dir, "vouch-revoked.json", "{\"version\":1,\"revoked\":[{\"did\":\"did:key:zA\"},{\"grant\":\"uB\"}]}", "rw-------");
        RevokedList list = new RevokedList(file, "mine.json");
        String said = list.stillThere(list.read());
        assertTrue(said.contains("stops one agent or grant that this server lets in"), said);
        assertNull(new RevokedList(file, null).stillThere("{}"));
        assertNull(new RevokedList(null, null).read());
    }

    @Test
    void aPolicyThroughALinkUsesTheListBesideTheRealFile(@TempDir Path dir) throws Exception {
        assumeTrue(!Platform.isWindows());
        Path real = Files.createDirectory(dir.resolve("real"));
        file(real, "vouch-policy.json", "{}", "rw-------");
        file(real, "vouch-revoked.json", "here", "rw-------");
        Path link = Files.createSymbolicLink(dir.resolve("vouch-policy.json"), real.resolve("vouch-policy.json"));
        assertEquals("here", new RevokedList(link, null).read());
    }

    @Test
    void aPathIsReadAsTheSystemReadsIt(@TempDir Path dir) throws Exception {
        assumeTrue(!Platform.isWindows());
        // By its text, current/../shared is dir/shared. By the link, it is releases/shared.
        Path release = Files.createDirectories(dir.resolve("releases/one"));
        Files.createSymbolicLink(dir.resolve("current"), release);
        for (String folder : Arrays.asList("releases/shared", "shared")) {
            Path shared = Files.createDirectory(dir.resolve(folder));
            file(shared, "vouch-policy.json", folder, "rw-------");
            file(shared, "vouch-revoked.json", "list of " + folder, "rw-------");
        }
        String path = dir + "/current/../shared/vouch-policy.json";
        FakeCore core = FakeCore.with(FakeCore.done(FakeCore.NO));
        Guard gate = new Guard(Policy.load(path, core), GuardTest.quiet());
        assertEquals("releases/shared", new String(Base64.getDecoder().decode((String) core.asked("load").get(0).get("textB64")),
                StandardCharsets.UTF_8));
        assertEquals(path, core.asked("load").get(0).get("source"));
        assertEquals("list of releases/shared", core.asked("start").get(0).get("revokedList"));
        assertEquals("list of releases/shared", listed(gate, core));
        assertEquals(dir.toRealPath().resolve("releases/shared/vouch-revoked.json"), new RevokedList(Path.of(path), null).path());
    }

    @Test
    void anAgentRevokedBesideTheRealFileIsRefusedThroughAnyPath(@TempDir Path dir) throws Exception {
        assumeTrue(!Platform.isWindows());
        AgentIdentity agent = AgentIdentity.create(null);
        String policy = new Rules().target("files").issuers(agent.did()).allow("read", "reports/**").toJson();
        // By its text, current/../shared is dir/shared: the same policy, and nobody is revoked there.
        Files.createSymbolicLink(dir.resolve("current"), Files.createDirectories(dir.resolve("releases/one")));
        for (String folder : Arrays.asList("releases/shared", "shared")) {
            file(Files.createDirectory(dir.resolve(folder)), "vouch-policy.json", policy, "rw-------");
        }
        file(dir.resolve("releases/shared"), "vouch-revoked.json",
                "{\"version\":1,\"revoked\":[{\"did\":\"" + agent.did() + "\"}]}", "rw-------");
        Guard.Options quiet = new Guard.Options().replayStore(new MemoryReplayStore()).log((line, d) -> { });
        String path = dir + "/current/../shared/vouch-policy.json";
        for (Policy loaded : Arrays.asList(Policy.load(path), Policy.load(Path.of(path)),
                Policy.load(dir.resolve("releases/shared/vouch-policy.json")))) {
            Decision d = new Guard(loaded, quiet).check(agent.sign("read", "files", "reports/q3"), GuardTest.READ);
            assertFalse(d.allowed());
            assertEquals(GuardReason.REVOKED, d.reason());
        }
        Policy other = Policy.load(dir.resolve("shared/vouch-policy.json"));
        assertTrue(new Guard(other, quiet).check(agent.sign("read", "files", "reports/q3"), GuardTest.READ).allowed());
    }

    @Test
    void aFileThatIsMountedByItselfIsFound(@TempDir Path dir) throws Exception {
        assumeTrue(!Platform.isWindows());
        Path folder = Files.createDirectory(dir.resolve("my policy")).toRealPath();
        Path file = file(folder, "vouch-policy.json", "{}", "rw-------");
        String line = "36 35 98:0 /mnt1 " + folder.toString().replace(" ", "\\040") + "%s rw,noatime - ext3 /dev/root rw\n";
        RevokedList list = new RevokedList(file, null);
        assertEquals(file, list.mountedAlone(file(dir, "alone", String.format(line, "/vouch-policy.json"), "rw-------")));
        assertNull(list.mountedAlone(file(dir, "folder", String.format(line, ""), "rw-------")));
        assertNull(list.mountedAlone(dir.resolve("none")));
        assertNull(new RevokedList(null, null).mountedAlone(dir.resolve("alone")));
    }

    // -- the replay store --------------------------------------------------------------------

    private static final Instant T = Instant.parse("2026-12-01T10:00:00Z");

    @Test
    void aKeyIsGoodOnceUntilItExpires() {
        MemoryReplayStore store = new MemoryReplayStore();
        assertTrue(store.checkAndMark("a", T.plusSeconds(10), T));
        assertFalse(store.checkAndMark("a", T.plusSeconds(10), T));
        assertFalse(store.checkAndMark("a", T.plusSeconds(10), T.plusSeconds(10)), "it is still good at its expiry");
        assertTrue(store.checkAndMark("a", T.plusSeconds(20), T.plusSeconds(11)));
        assertEquals(1, store.size());
    }

    @Test
    void aFullStoreForgetsNothingThatIsStillGood() {
        MemoryReplayStore store = new MemoryReplayStore(2);
        assertTrue(store.checkAndMark("a", T.plusSeconds(10), T));
        assertTrue(store.checkAndMark("b", T.plusSeconds(20), T));
        assertThrows(IllegalStateException.class, () -> store.checkAndMark("c", T.plusSeconds(30), T));
        assertFalse(store.checkAndMark("a", T.plusSeconds(10), T));
        assertTrue(store.checkAndMark("c", T.plusSeconds(30), T.plusSeconds(11)));
        assertFalse(store.checkAndMark("b", T.plusSeconds(20), T.plusSeconds(11)));
        assertEquals(2, store.size());
    }

    @Test
    void aClockThatGoesBackGivesNoSecondYes() {
        MemoryReplayStore store = new MemoryReplayStore();
        assertTrue(store.checkAndMark("a", T.plusSeconds(10), T));
        assertTrue(store.checkAndMark("b", T.plusSeconds(60), T.plusSeconds(11)), "this drops a");
        assertThrows(IllegalStateException.class, () -> store.checkAndMark("a", T.plusSeconds(10), T.plusSeconds(9)));
        assertThrows(IllegalStateException.class, () -> store.checkAndMark("a", T.plusSeconds(10), T.minusSeconds(3600)));
        assertTrue(store.checkAndMark("c", T.plusSeconds(12), T.plusSeconds(9)), "this one cannot have been dropped");
    }

    @Test
    void aStoreRefusesNonsense() {
        MemoryReplayStore store = new MemoryReplayStore();
        assertThrows(IllegalArgumentException.class, () -> store.checkAndMark(null, T, T));
        assertThrows(IllegalArgumentException.class, () -> store.checkAndMark("", T, T));
        assertThrows(IllegalArgumentException.class, () -> store.checkAndMark("a", null, T));
        assertThrows(IllegalArgumentException.class, () -> store.checkAndMark("a", T, null));
        assertThrows(IllegalArgumentException.class, () -> new MemoryReplayStore(0));
    }

    private static Instant seconds(Object value) {
        return Instant.EPOCH.plusMillis(Math.round(((Number) value).doubleValue() * 1000));
    }

    @Test
    void theStoreOfTheSharedVectors() throws Exception {
        Map<String, Object> vectors = GuardTest.vectors("replay-store/cases.json");
        assertEquals(((Number) vectors.get("defaultEntries")).intValue(), MemoryReplayStore.DEFAULT_CAPACITY);
        for (Map<String, Object> c : GuardTest.list(vectors.get("cases"))) {
            if (c.containsKey("languages") && !GuardNative.texts(c.get("languages")).contains("java")) continue;
            MemoryReplayStore store = new MemoryReplayStore(((Number) c.get("entries")).intValue());
            for (Map<String, Object> step : GuardTest.list(c.get("steps"))) {
                String says;
                try {
                    says = store.checkAndMark((String) step.get("key"), seconds(step.get("expiresAt")), seconds(step.get("now")))
                            ? "first" : "used";
                } catch (RuntimeException e) {
                    says = "error";
                }
                assertEquals(step.get("says"), says, c.get("name") + ": " + step);
            }
        }
        for (Map<String, Object> c : GuardTest.list(vectors.get("together"))) {
            MemoryReplayStore store = new MemoryReplayStore(((Number) c.get("entries")).intValue());
            int keys = ((Number) c.get("keys")).intValue();
            AtomicInteger next = new AtomicInteger();
            Map<String, AtomicInteger> says = new ConcurrentHashMap<>();
            GuardTest.from100Threads(() -> {
                String said;
                try {
                    said = store.checkAndMark("key " + next.getAndIncrement() % keys, seconds(c.get("expiresAt")), seconds(c.get("now")))
                            ? "first" : "used";
                } catch (IllegalStateException e) {
                    said = "error";
                }
                says.computeIfAbsent(said, k -> new AtomicInteger()).incrementAndGet();
                return true;
            });
            GuardNative.object(c.get("says")).forEach((said, count) -> assertEquals(((Number) count).intValue(),
                    says.getOrDefault(said, new AtomicInteger()).get(), c.get("name") + ": " + said));
        }
    }

    @Test
    void thePoliciesOfTheSharedVectors() throws Exception {
        Map<String, Object> vectors = GuardTest.vectors("policy-rules/effective.json");
        for (Map<String, Object> c : GuardTest.list(vectors.get("cases"))) {
            Map<String, Object> request = new HashMap<>();
            request.put("textB64", Base64.getEncoder().encodeToString(((String) c.get("policy")).getBytes(StandardCharsets.UTF_8)));
            Policy policy = Policy.read(request, "<vector>", null, GuardNative.CORE, (String) c.get("replayStoreEnv"));
            assertEquals(GuardTest.plain(c.get("effective")), GuardTest.plain(JsonReader.parseStrict(policy.toJson())),
                    (String) c.get("name"));
        }
    }

    // -- rules in code --------------------------------------------------------------------------

    @Test
    void rulesWriteAPolicyDocument() {
        AgentIdentity boss = AgentIdentity.create(null);
        Rules none = new Rules().target("crm").trustedRoot(boss.did());
        Rules rules = none.allow("read_customer", "customers/**")
                .allow("send_email", "mail/**", new Rules.Allow().tier("sensitive").id("mail").did(boss.did()));
        assertEquals("{\"version\":1,\"rules\":[],\"target\":\"crm\",\"trust\":{\"roots\":[\"" + boss.did() + "\"]}}", none.toJson());
        Policy policy = rules.policy();
        assertEquals("crm", policy.target());
        assertEquals("<rules>", policy.source());
        List<String> chain = Collections.singletonList(boss.did());
        assertTrue(policy.checkRules(boss.did(), "read_customer", "crm", "customers/7", chain).allow());
        assertFalse(policy.checkRules(boss.did(), "read_customer", "crm", "salaries/7", chain).allow());
        assertFalse(none.policy().checkRules(boss.did(), "read_customer", "crm", "customers/7", chain).allow());
        assertEquals("sensitive", policy.checkRules(boss.did(), "send_email", "crm", "mail/7", chain).tier());
        // The same rules, once more, from the text they give.
        assertTrue(Policy.fromJson(rules.toJson()).checkRules(boss.did(), "read_customer", "crm", "customers/7", chain).allow());
        assertThrows(PolicyException.class, () -> none.allow("read_customer", null));
        assertThrows(PolicyException.class, () -> none.allow("read_customer", ""));
        assertThrows(PolicyException.class, () -> none.allow("read_customer", "x", new Rules.Allow().tier("low")));
        assertThrows(PolicyException.class, () -> none.section("nonsense", Collections.emptyMap()));
        assertThrows(PolicyException.class, () -> new Rules().trustedRoot("not a DID"));
        assertThrows(PolicyException.class, () -> new Guard(new Rules().target("crm").allow("read", "**")), "nobody is trusted");
        assertThrows(PolicyException.class, () -> new Guard(none), "nothing is allowed");
    }

    @Test
    void rulesAreWrittenOnceAndNeverChanged() {
        Rules rules = new Rules(new FakeCore());
        Rules rooted = rules.trustedRoot("did:key:zA");
        assertEquals("{\"version\":1,\"rules\":[]}", rules.toJson());
        assertEquals("{\"version\":1,\"rules\":[],\"trust\":{\"roots\":[\"did:key:zA\"]}}", rooted.toJson());
        assertEquals(rooted.toJson(), rules.trustedRoots("did:key:zA").toJson());
        assertEquals("{\"version\":1,\"rules\":[],\"trust\":{\"roots\":[]}}", rules.trustedRoot(Collections.emptyList()).toJson());
        String twice = "<rules>: name the trusted root once, as trustedRoot or trustedRoots, not both";
        assertEquals(twice, assertThrows(PolicyException.class, () -> rooted.trustedRoots("did:key:zB")).getMessage());
        assertEquals(twice, assertThrows(PolicyException.class,
                () -> rooted.section("trust", Collections.singletonMap("roots", Collections.emptyList()))).getMessage());
        assertEquals("{\"version\":1,\"rules\":[],\"trust\":{\"roots\":[\"did:key:zA\"],\"allowAnyIssuer\":true}}",
                rooted.section("trust", Collections.singletonMap("allowAnyIssuer", true)).toJson());
        assertThrows(PolicyException.class, () -> rules.section("rules", Collections.emptyMap()));
        assertThrows(PolicyException.class, () -> rules.section("version", Collections.emptyMap()));
        assertThrows(PolicyException.class, () -> rules.target("a").target("b"));
        assertThrows(PolicyException.class, () -> rules.issuers("did:key:zA").issuers("did:key:zB"));
        assertThrows(PolicyException.class, () -> rules.target("\ud800"));
        assertThrows(PolicyException.class, () -> rules.section("checks", Collections.singletonMap("a", new Object())));
        // What was handed in can change later. The rules do not.
        Map<String, Object> checks = new HashMap<>();
        checks.put("chain", "required");
        Rules held = rules.section("checks", checks);
        checks.put("chain", "optional");
        assertTrue(held.toJson().contains("required"));
    }

    @Test
    void aRuleGoesToTheCoreAsItIsWritten() {
        FakeCore core = new FakeCore();
        core.load = "{\"document\":{\"version\":1,\"rules\":[1]}}";
        Rules made = new Rules(core).allow("read", "reports/**",
                new Rules.Allow().did("did:key:zA").target("t").tier("critical").id("r").except("reports/private/**"));
        assertEquals("{\"version\":1,\"rules\":[1]}", made.toJson());
        Map<String, Object> asked = core.asked("allow").get(0);
        assertEquals("did:key:zA", asked.get("did"));
        assertEquals("{\"action\":\"read\",\"target\":\"t\",\"resource\":\"reports/**\",\"tier\":\"critical\",\"id\":\"r\","
                + "\"except\":[\"reports/private/**\"]}", GuardNative.write(asked.get("entry")));
        for (Object answer : Arrays.asList("{}", "{\"document\":[]}", "{\"errors\":[\"<rules>: no\"]}", "{\"errors\":1}",
                new UnsatisfiedLinkError())) {
            core.load = answer;
            assertThrows(PolicyException.class, () -> new Rules(core).allow("read", "reports/**"));
        }
    }

    @Test
    void aMissingListIsNoFile(@TempDir Path dir) {
        assertThrows(NoSuchFileException.class, () -> PolicyFile.read(dir.resolve("none").toString(), "revoked list"));
    }
}
