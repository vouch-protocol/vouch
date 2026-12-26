package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Guard.revoke, unrevoke and revoked, and the script calls in Revoking (new in 4.5.0), with the real core. */
class GuardRevokeTest {

    private static final String IN_MEMORY = "This guard's policy is in memory, so it has no revoked list. Give the "
            + "policy as a file, or name a list with checks.revokedList.";

    private final AgentIdentity agent = AgentIdentity.create(null);

    @TempDir
    Path temp;

    private int folders;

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

    private static Path write(Path dir, String name, String text) throws Exception {
        return write(dir, name, text, 0600);
    }

    private static String read(Path file) throws Exception {
        return Files.exists(file) ? new String(Files.readAllBytes(file), StandardCharsets.UTF_8) : null;
    }

    private String policyText(String checks) {
        return "{\n  \"version\": 1,\n  \"target\": \"crm\",\n  \"trust\": {\"issuers\": [\"" + agent.did() + "\"]},\n"
                + checks + "  \"rules\": [{\"did\": \"" + agent.did()
                + "\", \"allow\": [{\"action\": \"read\", \"resource\": \"customers/**\"}]}]\n}\n";
    }

    private static Guard guardOf(Path policy) {
        return new Guard(Policy.load(policy.toString()),
                new Guard.Options().replayStore(new MemoryReplayStore()).log((line, d) -> { }));
    }

    private static final Call SEVEN = new Call("read", "customers/7");

    private String signed() {
        return agent.sign("read", "crm", "customers/7");
    }

    private static Map<String, Object> vector() throws Exception {
        return JsonReader.objectStrict(new String(Files.readAllBytes(Path.of("../../test-vectors/revoked-list-edit/vector.json")),
                StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> cases(Map<String, Object> vector) {
        return (List<Map<String, Object>>) vector.get("cases");
    }

    private static Map<String, String> entryOf(Object value) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> member : ((Map<?, ?>) value).entrySet()) {
            Object field = member.getValue();
            if (field instanceof String) out.put((String) member.getKey(), (String) field);
            else if (field != null) out.put((String) member.getKey(), GuardNative.write(field));
        }
        return out;
    }

    @Test
    void theSharedVectorWritesTheSameBytes() throws Exception {
        Map<String, Object> vector = vector();
        List<Map<String, Object>> cases = cases(vector);
        assertTrue(cases.size() >= 15);
        for (Map<String, Object> c : cases) {
            String name = (String) c.get("name");
            Path dir = folder();
            Path policy = write(dir, "vouch-policy.json", (String) c.get("policy"));
            Path list = dir.resolve("vouch-revoked.json");
            Object link = c.get("listLink");
            if ("nowhere".equals(link)) {
                Files.createSymbolicLink(list, dir.resolve("gone.json"));
            } else if ("file".equals(link)) {
                write(dir, "real-list.json", (String) c.get("list"));
                Files.createSymbolicLink(list, Path.of("real-list.json"));
            } else if (c.get("list") instanceof String) {
                Object listMode = c.get("listMode");
                int bits = listMode instanceof String ? Integer.parseInt((String) listMode, 8) : 0600;
                write(dir, "vouch-revoked.json", (String) c.get("list"), bits);
            }
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", Boolean.TRUE.equals(c.get("undo")) ? "unrevoke" : "revoke");
            request.put("policy", policy.toString());
            request.put("what", c.get("what"));
            request.put("new", c.get("new"));
            request.put("now", vector.get("now"));
            Map<String, Object> answer = JsonReader.objectStrict(GuardNative.revokedListFile(GuardNative.write(request)));
            @SuppressWarnings("unchecked")
            Map<String, Object> expect = (Map<String, Object>) c.get("expect");
            Object error = expect.get("error");
            if (error instanceof String) {
                String words = "gone".equals(error) ? "is not there"
                        : "link".equals(error) ? "leads nowhere" : "can be changed by other users";
                assertTrue(String.valueOf(answer.get("error")).contains(words), name + ": " + answer);
            } else {
                assertNull(answer.get("error"), name + ": " + answer);
                assertEquals(expect.get("changed"), answer.get("changed"), name);
                assertEquals(entryOf(c.get("entry")), entryOf(answer.get("entry")), name);
            }
            assertEquals(expect.get("list"), read(list), name + ": the list's bytes");
            assertEquals(expect.get("policy"), read(policy), name + ": the policy's bytes");
        }
    }

    @Test
    void aGuardStopsAnAgentFromItsNextCallAndLetsItInAgain() throws Exception {
        Path dir = folder();
        Path policy = write(dir, "vouch-policy.json", policyText(""));
        Guard gate = guardOf(policy);
        assertTrue(gate.check(signed(), SEVEN).allowed());

        RevokeResult done = gate.revoke(agent.did());
        assertTrue(done.changed());
        assertEquals(agent.did(), done.stopped());
        assertEquals("guard.unrevoke(\"" + agent.did() + "\")", done.undo());
        assertTrue(done.message().startsWith("Revoked: " + agent.did()), done.message());
        assertEquals(dir.resolve("vouch-revoked.json").toString(), done.path());
        assertEquals(agent.did(), done.entry().get("did"));
        assertThrows(UnsupportedOperationException.class, () -> done.entry().put("did", "x"));
        assertEquals(GuardReason.REVOKED, gate.check(signed(), SEVEN).reason());
        assertEquals(GuardReason.REVOKED, guardOf(policy).check(signed(), SEVEN).reason()); // as in a second process
        List<Map<String, String>> listed = gate.revoked();
        assertEquals(1, listed.size());
        assertEquals(agent.did(), listed.get(0).get("did"));
        assertTrue(read(policy).contains("\"revokedList\""));

        assertTrue(gate.unrevoke(agent.did()).changed());
        assertTrue(gate.check(signed(), SEVEN).allowed());
        assertFalse(gate.unrevoke(agent.did()).changed());
        assertTrue(gate.revoked().isEmpty());

        // A script with no guard.
        RevokeResult script = Revoking.revoke(agent.did(), policy.toString());
        assertTrue(script.undo().startsWith("Revoking.unrevoke(\"" + agent.did() + "\", "), script.undo());
        assertEquals(1, Revoking.revoked(policy.toString()).size());
        assertTrue(Revoking.unrevoke(agent.did(), policy.toString()).changed());
        assertTrue(assertThrows(PolicyException.class, () -> Revoking.revoke(agent.did(), " ")).getMessage()
                .contains("give the policy file"));
    }

    @Test
    void aGrantGivenAsItsJsonTextIsSentAsJson() throws Exception {
        Map<String, Object> grant = null;
        for (Map<String, Object> c : cases(vector())) {
            if ("add a grant".equals(c.get("name"))) grant = c;
        }
        Guard gate = guardOf(write(folder(), "vouch-policy.json", policyText("")));
        RevokeResult done = gate.revoke("\n " + GuardNative.write(grant.get("what")));
        assertEquals(entryOf(grant.get("entry")).get("grant"), done.entry().get("grant"));
        assertTrue(done.stopped().contains("the grant"), done.stopped());
        assertTrue(assertThrows(PolicyException.class, () -> gate.revoke("{\"issuer\": ")).getMessage().contains("not JSON"));
    }

    @Test
    void aPolicyInMemoryHasNoList() {
        Guard gate = new Guard(new Rules().target("crm").issuers(agent.did()).allow("read", "customers/**"));
        assertEquals(IN_MEMORY, assertThrows(PolicyException.class, () -> gate.revoke(agent.did())).getMessage());
        assertEquals(IN_MEMORY, assertThrows(PolicyException.class, () -> gate.unrevoke(agent.did())).getMessage());
        assertEquals(IN_MEMORY, assertThrows(PolicyException.class, gate::revoked).getMessage());
    }

    @Test
    void whatIsNoAgentOrGrantChangesNothing() throws Exception {
        Path dir = folder();
        Guard gate = guardOf(write(dir, "vouch-policy.json", policyText("")));
        assertTrue(assertThrows(PolicyException.class, () -> gate.revoke("did:key:zNotAKey")).getMessage()
                .contains("is not a whole did:key"));
        assertTrue(assertThrows(PolicyException.class, () -> gate.revoke("")).getMessage()
                .contains("not a DID or a domain name"));
        Path notes = write(dir, "notes.json", "{\"hello\": 1}");
        String problem = assertThrows(PolicyException.class, () -> gate.revoke(notes.toString())).getMessage();
        assertTrue(problem.endsWith("notes.json holds no grant"), problem);
        assertFalse(Files.exists(dir.resolve("vouch-revoked.json")));
        assertFalse(gate.unrevoke("did:web:never.example").changed());
    }

    @Test
    void aListThatIsALinkLeadingNowhereIsRefused() throws Exception {
        Path dir = folder();
        Path policy = write(dir, "vouch-policy.json", policyText(""));
        Files.createSymbolicLink(dir.resolve("vouch-revoked.json"), dir.resolve("gone.json"));
        assertTrue(assertThrows(PolicyException.class, () -> Revoking.revoke(agent.did(), policy.toString())).getMessage()
                .contains("leads nowhere"));
    }

    @Test
    void aPolicyWithNoListYetNamesItNow() throws Exception {
        Path dir = folder();
        Path policy = write(dir, "vouch-policy.json", policyText("  \"checks\": {\"chain\": \"optional\"},\n"));
        assertTrue(Revoking.revoke(agent.did(), policy.toString()).changed());
        String text = read(policy);
        assertTrue(text.contains("\"revokedList\": \"vouch-revoked.json\"") && text.contains("\"chain\": \"optional\""), text);
        assertTrue(Files.exists(dir.resolve("vouch-revoked.json")));
    }

    @Test
    void twoWritersAtOnceLoseNoEntry() throws Exception {
        Path dir = folder();
        Path policy = write(dir, "vouch-policy.json", policyText(""));
        write(dir, "vouch-revoked.json", "{\n  \"version\": 1,\n  \"revoked\": []\n}\n");
        Guard gate = guardOf(policy);
        ExecutorService pool = Executors.newFixedThreadPool(12);
        List<Future<Boolean>> changed = new ArrayList<>();
        for (int n = 0; n < 12; n++) {
            String did = "did:web:agent" + n + ".example";
            changed.add(pool.submit(() -> gate.revoke(did).changed()));
        }
        for (Future<Boolean> each : changed) assertTrue(each.get());
        pool.shutdown();
        String text = read(dir.resolve("vouch-revoked.json"));
        for (int n = 0; n < 12; n++) assertTrue(text.contains("did:web:agent" + n + ".example"), "agent" + n + " is lost");
        assertEquals(12, gate.revoked().size());
    }

    @Test
    void aFolderThisUserCannotChange() throws Exception {
        if (new com.sun.security.auth.module.UnixSystem().getUid() == 0) {
            return; // root may write anywhere
        }
        Path dir = folder();
        Path policy = write(dir, "vouch-policy.json", policyText(""));
        String list = "{\n  \"version\": 1,\n  \"revoked\": [\n    {\"did\": \"" + agent.did()
                + "\", \"at\": \"2026-12-20T08:00:00Z\"}\n  ]\n}\n";
        write(dir, "vouch-revoked.json", list);
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("r-xr-xr-x"));
        String problem;
        try {
            problem = assertThrows(PolicyException.class, () -> Revoking.unrevoke(agent.did(), policy.toString())).getMessage();
        } finally {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        }
        assertEquals("cannot change " + dir + ": Permission denied", problem);
        assertEquals(list, read(dir.resolve("vouch-revoked.json")));
    }
}
