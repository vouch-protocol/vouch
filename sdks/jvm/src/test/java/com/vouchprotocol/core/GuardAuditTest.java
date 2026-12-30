package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Audit by default (new in 4.5.0): a guard records each decision before its answer goes back, with the real core. */
class GuardAuditTest {

    private static final String TRAIL = "vouch-audit.jsonl";
    private static final boolean ROOT = "root".equals(System.getProperty("user.name"));

    private final AgentIdentity agent = AgentIdentity.create(null);
    private final List<LogRecord> said = Collections.synchronizedList(new ArrayList<>());
    private final Logger audit = Logger.getLogger("vouch.audit");
    private final Handler listener = new Handler() {
        @Override
        public void publish(LogRecord record) {
            said.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };

    @TempDir
    Path temp;

    private int folders;

    @BeforeEach
    void listen() {
        audit.addHandler(listener);
    }

    @AfterEach
    void stopListening() {
        audit.removeHandler(listener);
    }

    private Path folder() throws Exception {
        Path dir = Files.createDirectory(temp.resolve("case" + folders++));
        return dir.toRealPath();
    }

    private static Set<PosixFilePermission> mode(int bits) {
        Set<PosixFilePermission> out = EnumSet.noneOf(PosixFilePermission.class);
        PosixFilePermission[] all = PosixFilePermission.values(); // OWNER_READ ... OTHERS_EXECUTE
        for (int i = 0; i < 9; i++) {
            if ((bits & (1 << (8 - i))) != 0) out.add(all[i]);
        }
        return out;
    }

    private static Path write(Path dir, String name, String text, int bits) throws Exception {
        Path file = dir.resolve(name);
        Files.write(file, text.getBytes(StandardCharsets.UTF_8));
        Files.setPosixFilePermissions(file, mode(bits));
        return file;
    }

    private static String read(Path file) throws Exception {
        return new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
    }

    private String policyText(String audit) {
        return "{\"version\": 1, \"target\": \"crm\", \"trust\": {\"keys\": " + PinnedKeys.text(agent) + ", \"issuers\": [\"" + agent.did() + "\"]}, " + audit
                + "\"rules\": [{\"did\": \"" + agent.did() + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"},"
                + " {\"action\": \"pay\", \"resource\": \"**\"}]}]}";
    }

    /** A policy file in a folder of its own. */
    private Path policyIn(Path dir, String audit) throws Exception {
        return write(dir, "vouch-policy.json", policyText(audit), 0600);
    }

    private static Guard.Options options() {
        return new Guard.Options().replayStore(new MemoryReplayStore()).log((line, d) -> { });
    }

    private static Guard guardOf(Path policy) {
        return new Guard(Policy.load(policy.toString()), options());
    }

    private static Guard guardOf(Path policy, Audit audit) {
        return new Guard(Policy.load(policy.toString()), options().audit(audit));
    }

    private static final Call SEVEN = new Call("read", "customers/7");

    private String signed() {
        return agent.sign("read", "crm", "customers/7");
    }

    private static List<Map<String, Object>> entries(Path trail) throws Exception {
        List<Map<String, Object>> out = new ArrayList<>();
        for (String line : read(trail).split("\n")) {
            if (!line.isEmpty()) out.add(JsonReader.objectStrict(line));
        }
        return out;
    }

    // The proofValue of each proof in a credential's proof set.
    @SuppressWarnings("unchecked")
    private static List<String> proofValues(String credential) {
        List<String> out = new java.util.ArrayList<>();
        for (Object proof : (List<Object>) JsonReader.objectStrict(credential).get("proof")) {
            out.add((String) ((Map<String, Object>) proof).get("proofValue"));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> member(Map<String, Object> map, String name) {
        return (Map<String, Object>) map.get(name);
    }

    /** How many entries the core's trail reader counts. It checks every line and the chain, and throws for a broken trail. */
    private static long verified(Path trail) {
        Map<String, Object> opened = JsonReader.objectStrict(AccountabilityCore.trail("open",
                GuardNative.write(Collections.singletonMap("path", trail.toString()))));
        return ((Number) member(opened, "state").get("count")).longValue();
    }

    private List<String> said(Level level) {
        synchronized (said) {
            return said.stream().filter(r -> r.getLevel() == level).map(LogRecord::getMessage).collect(Collectors.toList());
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> vector(String part) throws Exception {
        Map<String, Object> vector = JsonReader.objectStrict(read(Paths.get("../../test-vectors/guard-audit/vector.json")));
        return (List<Map<String, Object>>) vector.get(part);
    }

    @Test
    void everyDecisionIsRecordedNextToThePolicyByDefault() throws Exception {
        Path dir = folder();
        Guard gate = guardOf(policyIn(dir, ""));
        Path trail = dir.resolve(TRAIL);
        assertEquals(trail.toString(), gate.auditPath());
        assertEquals(List.of("Vouch Protocol records every decision in " + trail + ". To change it, set \"audit\" in the "
                + "policy file. To read it: vouch history <DID>."), said(Level.INFO));

        assertTrue(gate.check(signed(), SEVEN).allowed());
        assertEquals(GuardReason.NO_CREDENTIAL, gate.check(null, SEVEN).reason());
        List<Map<String, Object>> entries = entries(trail);
        assertEquals(List.of("allowed", "denied"), entries.stream().map(e -> e.get("decision")).collect(Collectors.toList()));
        assertEquals(agent.did(), entries.get(0).get("actor"));
        assertEquals("customers/7", entries.get(0).get("resource"));
        assertTrue(((String) member(entries.get(0), "metadata").get("policyId")).startsWith("sha256:"));
        assertEquals(GuardReason.NO_CREDENTIAL, member(entries.get(1), "metadata").get("reason"));
        assertEquals(2, verified(trail));
        assertEquals(mode(0600), Files.getPosixFilePermissions(trail));
    }

    @Test
    void rulesWrittenInCodeRecordInTheWorkingDirectory() {
        Guard gate = new Guard(Policy.fromJson(policyText("")), options());
        assertEquals(Paths.get("").toAbsolutePath().resolve(TRAIL).toString(), gate.auditPath());
    }

    @Test
    void aDefaultPlaceThatCannotBeWrittenWarnsAndKeepsServing() throws Exception {
        if (ROOT) return; // root may write anywhere
        Path dir = folder();
        Path policy = policyIn(dir, "");
        Files.setPosixFilePermissions(dir, mode(0500));
        Decision decision;
        try {
            decision = guardOf(policy).check(signed(), SEVEN);
        } finally {
            Files.setPosixFilePermissions(dir, mode(0700));
        }
        assertTrue(decision.allowed());
        List<String> warned = said(Level.WARNING);
        assertEquals(1, warned.size(), warned.toString());
        assertTrue(warned.get(0).startsWith("Vouch Protocol cannot record decisions in " + dir.resolve(TRAIL) + " ("), warned.get(0));
        assertTrue(warned.get(0).contains("\"audit\": {\"file\": \"...\"}") && warned.get(0).contains("\"audit\": false"));
        assertFalse(Files.exists(dir.resolve(TRAIL)));
    }

    @Test
    void aNamedFileThatCannotBeWrittenStopsTheStart() throws Exception {
        if (ROOT) return;
        Path dir = folder();
        Path policy = policyIn(dir, "");
        Path locked = Files.createDirectory(dir.resolve("locked"));
        Files.setPosixFilePermissions(locked, mode(0500));
        try {
            PolicyException e = assertThrows(PolicyException.class,
                    () -> guardOf(policy, Audit.file(locked.resolve("audit.jsonl").toString())));
            assertTrue(e.getMessage().contains("cannot record decisions in"), e.getMessage());
            Path named = policyIn(folder(), "\"audit\": {\"file\": \"" + locked.resolve("audit.jsonl") + "\"}, ");
            e = assertThrows(PolicyException.class, () -> guardOf(named));
            assertTrue(e.getMessage().contains("cannot record decisions in"), e.getMessage());
            // A name that is not whole is read from the policy's folder.
            e = assertThrows(PolicyException.class, () -> guardOf(policy, Audit.file("locked/audit.jsonl").required()));
            assertTrue(e.getMessage().contains(locked.resolve("audit.jsonl").toString()), e.getMessage());
        } finally {
            Files.setPosixFilePermissions(locked, mode(0700));
        }
    }

    @Test
    void requiredRefusesACallWhoseEntryIsNotWrittenAndWorksAgainOnceItCanBe() throws Exception {
        if (ROOT) return;
        Path dir = folder();
        Path policy = policyIn(dir, "\"audit\": {\"required\": true}, ");
        Files.setPosixFilePermissions(dir, mode(0500));
        List<String> logged = Collections.synchronizedList(new ArrayList<>());
        Guard gate;
        Decision refused;
        try {
            gate = new Guard(Policy.load(policy.toString()), options().log((line, d) -> logged.add(line)));
            refused = gate.check(signed(), SEVEN);
            // One line only: the refusal, not the decision before it.
            assertEquals(List.of("DENY   -  -  -  audit not written [audit_not_written]"), List.copyOf(logged));
            Guard same = gate;
            assertThrows(RefusedException.class, () -> same.run(signed(), SEVEN, () -> 1));
        } finally {
            Files.setPosixFilePermissions(dir, mode(0700));
        }
        assertFalse(refused.allowed());
        assertEquals(GuardReason.AUDIT_NOT_WRITTEN, refused.reason());
        assertNull(refused.detail());
        assertNull(refused.code());
        assertEquals("audit_not_written", refused.note());
        assertTrue(refused.help().contains("audit trail"), refused.help());

        assertTrue(gate.check(signed(), SEVEN).allowed());
        assertEquals(List.of("allowed"), entries(dir.resolve(TRAIL)).stream().map(e -> e.get("decision")).collect(Collectors.toList()));

        // The same in code: Audit.defaultPlace().required().
        Path other = folder();
        Path second = policyIn(other, "");
        Files.setPosixFilePermissions(other, mode(0500));
        try {
            assertEquals(GuardReason.AUDIT_NOT_WRITTEN,
                    guardOf(second, Audit.defaultPlace().required()).check(signed(), SEVEN).reason());
        } finally {
            Files.setPosixFilePermissions(other, mode(0700));
        }
    }

    @Test
    void aClockThatFailsIsAnEntryNotWritten() throws Exception {
        Path dir = folder();
        Clock broken = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                throw new IllegalStateException("no clock");
            }
        };
        Guard gate = new Guard(Policy.load(policyIn(dir, "").toString()),
                options().clock(broken).audit(Audit.defaultPlace().required()));
        assertEquals(GuardReason.AUDIT_NOT_WRITTEN, gate.check(null, SEVEN).reason());
    }

    @Test
    void anEntryNeverHoldsTheArgumentsOrTheCredential() throws Exception {
        Path dir = folder();
        Guard gate = guardOf(policyIn(dir, ""));
        String credential = signed();
        List<String> proofs = proofValues(credential);
        assertEquals(2, proofs.size());
        assertTrue(gate.check(credential, SEVEN).allowed());

        String paid = agent.sign("pay", "crm", "{\"card\":\"4111-1111-1111-1111\"}");
        String params = "{\"name\":\"pay\",\"arguments\":{\"card\":\"4111-1111-1111-1111\"},"
                + "\"_meta\":{\"com.vouch-protocol/credential\":" + GuardNative.write(paid) + "}}";
        gate.checkToolCall(params);
        gate.checkToolCall(params); // used once already: a refusal

        String text = read(dir.resolve(TRAIL));
        assertFalse(text.contains("4111-1111-1111-1111"), text);
        for (String proof : proofs) assertFalse(text.contains(proof), text);
        for (String proof : proofValues(paid)) assertFalse(text.contains(proof), text);
        List<Map<String, Object>> entries = entries(dir.resolve(TRAIL));
        assertEquals(3, entries.size());
        assertEquals("pay", entries.get(1).get("action"));
        assertFalse(entries.get(1).containsKey("resource"));
        assertFalse(entries.get(2).containsKey("resource"));
    }

    @Test
    void aToolCallWithATemplateShowsTheResourceItMade() throws Exception {
        Path dir = folder();
        Guard gate = guardOf(policyIn(dir, ""));
        String params = "{\"name\":\"read\",\"arguments\":{\"id\":7},"
                + "\"_meta\":{\"com.vouch-protocol/credential\":" + GuardNative.write(signed()) + "}}";
        assertTrue(gate.checkToolCall(params, "customers/{id}").allowed());
        List<Map<String, Object>> entries = entries(dir.resolve(TRAIL));
        assertEquals(1, entries.size());
        assertEquals("customers/7", entries.get(0).get("resource"));
        assertEquals("allowed", entries.get(0).get("decision"));
    }

    @Test
    void aPlantedLinkIsNeverFollowed() throws Exception {
        Path dir = folder();
        Path policy = policyIn(dir, "");
        Path elsewhere = write(dir, "elsewhere.jsonl", "", 0600);
        Files.createSymbolicLink(dir.resolve(TRAIL), elsewhere);

        assertTrue(guardOf(policy).check(signed(), SEVEN).allowed());
        assertTrue(said(Level.WARNING).stream().anyMatch(t -> t.contains("symbolic link")), said.toString());
        PolicyException e = assertThrows(PolicyException.class, () -> guardOf(policy, Audit.file(dir.resolve(TRAIL).toString())));
        assertTrue(e.getMessage().contains("symbolic link"), e.getMessage());
        assertEquals(GuardReason.AUDIT_NOT_WRITTEN, guardOf(policy, Audit.defaultPlace().required()).check(signed(), SEVEN).reason());
        assertEquals("", read(elsewhere));
    }

    @Test
    void aPlantedFileOthersCanWriteOrABrokenTrailIsRefusedWhenNamed() throws Exception {
        Path dir = folder();
        Path policy = policyIn(dir, "");
        Path shared = write(dir, "shared.jsonl", "", 0660);
        PolicyException e = assertThrows(PolicyException.class, () -> guardOf(policy, Audit.file(shared.toString())));
        assertTrue(e.getMessage().contains("other users"), e.getMessage());

        Path broken = write(dir, "broken.jsonl", "{\"not\": \"a trail\"}\n", 0600);
        e = assertThrows(PolicyException.class, () -> guardOf(policy, Audit.file(broken.toString())));
        assertTrue(e.getMessage().contains("cannot record decisions in"), e.getMessage());
        assertEquals("{\"not\": \"a trail\"}\n", read(broken));
    }

    @Test
    void auditOffInCodeOrInThePolicyWritesNothing() throws Exception {
        Path dir = folder();
        Guard off = guardOf(policyIn(dir, ""), Audit.off());
        assertNull(off.auditPath());
        assertTrue(off.check(signed(), SEVEN).allowed());
        off.check(null, SEVEN);

        Path other = folder();
        Guard offInPolicy = guardOf(policyIn(other, "\"audit\": false, "));
        assertNull(offInPolicy.auditPath());
        offInPolicy.check(null, SEVEN);

        assertFalse(Files.exists(dir.resolve(TRAIL)));
        assertFalse(Files.exists(other.resolve(TRAIL)));
        assertTrue(said.isEmpty(), said.toString());
    }

    @Test
    void theCodeWinsOverThePolicy() throws Exception {
        Path dir = folder();
        Path policy = policyIn(dir, "\"audit\": false, ");
        Guard gate = guardOf(policy, Audit.file("logs/audit.jsonl"));
        Path trail = dir.resolve("logs").resolve("audit.jsonl");
        assertEquals(trail.toString(), gate.auditPath());
        gate.check(null, SEVEN);
        assertEquals(1, entries(trail).size());
        assertEquals(mode(0700), Files.getPosixFilePermissions(dir.resolve("logs")));
        assertThrows(NullPointerException.class, () -> Audit.file(null));
        assertThrows(PolicyException.class, () -> guardOf(policy, Audit.file("")));
        assertThrows(PolicyException.class, () -> guardOf(policy, Audit.file("a\nb")));
    }

    @Test
    void twoGuardsOnManyThreadsLoseNothing() throws Exception {
        Path dir = folder();
        Path policy = policyIn(dir, "");
        Guard[] guards = {guardOf(policy), guardOf(policy)};
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int seed = 0; seed < 4; seed++) {
                int s = seed;
                done.add(pool.submit(() -> {
                    for (int n = 0; n < 25; n++) guards[s % 2].check(null, new Call("read", "customers/" + s + "/" + n));
                }));
            }
            for (Future<?> one : done) one.get();
        } finally {
            pool.shutdown();
        }
        Path trail = dir.resolve(TRAIL);
        List<String> got = entries(trail).stream().map(e -> (String) e.get("resource")).sorted().collect(Collectors.toList());
        List<String> wanted = new ArrayList<>();
        for (int s = 0; s < 4; s++) for (int n = 0; n < 25; n++) wanted.add("customers/" + s + "/" + n);
        Collections.sort(wanted);
        assertEquals(wanted, got);
        assertEquals(100, verified(trail));
    }

    @Test
    void theEntriesOfTheSharedVector() throws Exception {
        List<Map<String, Object>> cases = vector("entries");
        assertTrue(cases.size() > 3);
        for (Map<String, Object> c : cases) {
            String name = (String) c.get("name");
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "entry");
            for (String key : List.of("now", "policyId", "call", "decision")) request.put(key, c.get(key));
            Map<String, Object> got = JsonReader.objectStrict(GuardNative.guardAudit(GuardNative.write(request)));
            assertEquals(c.get("entry"), got.get("entry"), name);
            Path trail = folder().resolve("trail.jsonl");
            request.put("fn", "record");
            request.put("path", trail.toString());
            Map<String, Object> written = JsonReader.objectStrict(GuardNative.guardAudit(GuardNative.write(request)));
            assertEquals(Boolean.TRUE, written.get("written"), name);
            assertEquals(c.get("line") + "\n", read(trail), name);
        }
    }

    @Test
    void thePlacesOfTheSharedVector() throws Exception {
        List<Map<String, Object>> cases = vector("places");
        assertTrue(cases.size() > 3);
        for (Map<String, Object> c : cases) {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "place");
            for (String key : List.of("policy", "policyFile", "folder", "given")) request.put(key, c.get(key));
            Map<String, Object> got = JsonReader.objectStrict(GuardNative.guardAudit(GuardNative.write(request)));
            for (String member : List.of("path", "required", "named", "policyId")) {
                assertEquals(c.get(member), got.get(member), c.get("name") + ": " + member);
            }
        }
    }
}
