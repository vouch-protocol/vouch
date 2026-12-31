package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/** AgentIdentity: the saved identity, a key held elsewhere, spending, delegating and checking. */
class AgentIdentityParityTest {
    private interface Signing extends Library {
        Pointer vouch_ed25519_sign(String seedB64, String messageB64, PointerByReference err);
    }

    private static void refused(org.junit.jupiter.api.function.Executable call) {
        assertThrows(AgentIdentity.AgentIdentityException.class, call);
    }

    // The identity signs post-quantum, and the proofs verify against its own keys.
    private static void signsPostQuantum(AgentIdentity agent) {
        String credential = agent.sign("read", "files", "a", new AgentIdentity.SignOptions().postQuantum(true));
        assertTrue(agent.verifyWithOptions(credential,
                new AgentIdentity.AgentVerifyOptions().requirePostQuantum(true)).valid());
    }

    // A file the Python reference saved opens here and signs post-quantum.
    private static void aPythonFileOpens(Path folder, Map<String, String> env) throws IOException {
        Path root = Path.of("").toAbsolutePath();
        while (!Files.isDirectory(root.resolve("test-vectors"))) root = root.getParent();
        Map<String, Object> vector = JsonReader.object(
                Files.readString(root.resolve("test-vectors/saved-identity/vector.json")));
        Object scenario = null;
        for (Object one : (java.util.List<?>) vector.get("scenarios")) {
            if ("one saved identity, with its post-quantum key".equals(JsonReader.string(one, "name"))) scenario = one;
        }
        Object file = ((java.util.List<?>) JsonReader.member(scenario, "files")).get(0);
        Path path = folder.resolve(JsonReader.string(file, "path").substring(".vouch/".length()));
        Files.createDirectories(path.getParent());
        Files.writeString(path, JsonReader.string(file, "text"));
        Files.setPosixFilePermissions(path, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        env.put("VOUCH_DIR", folder.toString());
        AgentIdentity theirs = AgentIdentity.load();
        assertEquals(JsonReader.string(JsonReader.member(scenario, "expect"), "did"), theirs.did());
        signsPostQuantum(theirs);
    }

    @Test
    void theSavedIdentityOpensAgain() throws IOException {
        Path folder = Files.createTempDirectory("vouch-jvm-");
        Map<String, String> env = new HashMap<>();
        env.put("VOUCH_DIR", folder.toString());
        Function<Void, Map<String, String>> before = AgentIdentity.environmentSource;
        AgentIdentity.environmentSource = none -> env;
        try {
            refused(() -> AgentIdentity.load());
            AgentIdentity me = AgentIdentity.create((String) null);
            me.save("pass");
            refused(() -> AgentIdentity.load());
            env.put("VOUCH_KEY_PASSPHRASE", "wrong");
            refused(() -> AgentIdentity.load());
            env.put("VOUCH_KEY_PASSPHRASE", "pass");
            AgentIdentity again = AgentIdentity.load();
            assertEquals(me.did(), again.did());
            assertEquals(me.publicKeyB64(), again.publicKeyB64());
            assertTrue(me.verifyWithOptions(again.sign("read", "files", "a"),
                    new AgentIdentity.AgentVerifyOptions()).valid());
            assertEquals(me.did(), AgentIdentity.load().did());
            signsPostQuantum(me);
            signsPostQuantum(again);
            refused(() -> AgentIdentity.load("did:web:other.example"));
            AgentIdentity.create((String) null).save("pass");
            refused(() -> AgentIdentity.load());
            assertEquals(me.did(), AgentIdentity.load(me.did()).did());
            env.remove("VOUCH_KEY_PASSPHRASE");
            aPythonFileOpens(folder.resolve("python"), env);
        } finally {
            AgentIdentity.environmentSource = before;
            try (var files = Files.walk(folder)) {
                files.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }

    // With no passphrase the lock goes to the OS vault, here the stand-in
    // secret-tool of test-vectors/fake-vault, and the identity opens again with
    // nothing to type. With no vault and no passphrase nothing is saved.
    @Test
    void withNoPassphraseTheLockGoesToTheVault() throws IOException {
        if (System.getProperty("os.name").startsWith("Windows")) return; // DPAPI is tested in the core
        Path root = Path.of("").toAbsolutePath();
        while (!Files.isDirectory(root.resolve("test-vectors"))) root = root.getParent();
        Path folder = Files.createTempDirectory("vouch-jvm-vault-");
        Path tools = Files.createDirectories(folder.resolve("tools"));
        for (String tool : new String[] {"secret-tool", "systemd-creds"}) {
            Path to = tools.resolve(tool);
            Files.copy(root.resolve("test-vectors/fake-vault").resolve(tool), to);
            to.toFile().setExecutable(true, true);
        }
        Map<String, String> env = new HashMap<>();
        env.put("VOUCH_DIR", folder.resolve("vouch").toString());
        env.put("PATH", tools + java.io.File.pathSeparator + System.getenv("PATH"));
        env.put("VOUCH_VAULT", "secret-service");
        env.put("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent-test-bus");
        Function<Void, Map<String, String>> before = AgentIdentity.environmentSource;
        AgentIdentity.environmentSource = none -> env;
        try {
            AgentIdentity me = AgentIdentity.create((String) null);
            assertTrue(me.save(null).contains("locked by the Secret Service"));
            try (var kept = Files.list(tools.resolve("store"))) {
                assertEquals(1, kept.count());
            }
            assertEquals(me.did(), AgentIdentity.load().did());
            env.put("VOUCH_VAULT", "none");
            AgentIdentity.AgentIdentityException refused = assertThrows(AgentIdentity.AgentIdentityException.class,
                    () -> AgentIdentity.create((String) null).save(null, folder.resolve("other").toString()));
            assertTrue(refused.getMessage().contains("--no-passphrase"), refused.getMessage());
        } finally {
            AgentIdentity.environmentSource = before;
            try (var files = Files.walk(folder)) {
                files.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }

    @Test
    void aKeyHeldElsewhereSignsAndAWrongOneIsRefused() {
        Map<String, Object> pair = JsonReader.object(Vouch.generateEd25519());
        String seed = (String) pair.get("seed_b64");
        String did = (String) pair.get("did_key");
        String multikey = did.substring(8);
        Signing core = NativeText.load(Signing.class);
        Function<byte[], byte[]> sign = input -> Base64.getDecoder().decode(NativeText.read(
                core.vouch_ed25519_sign(seed, Base64.getEncoder().encodeToString(input), new PointerByReference())));

        AgentIdentity held = AgentIdentity.fromBackend(did, multikey, sign);
        // A key held elsewhere signs with the Ed25519 key alone, once told to.
        AgentIdentity.SignOptions classical = new AgentIdentity.SignOptions().postQuantum(false);
        assertTrue(held.verify(held.sign("read", "files", "a", classical), StatusCheck.NO_LISTS, false).valid());
        refused(() -> held.save(null));
        refused(() -> held.sign("read", "files", "a"));
        refused(() -> held.sign("read", "files", "a", new AgentIdentity.SignOptions().postQuantum(true)));
        refused(() -> held.delegate(AgentIdentity.create((String) null).did(), "read", "files", "reports"));
        assertFalse(held.delegate(AgentIdentity.create((String) null).did(), "read", "files", "reports",
                new AgentIdentity.DelegateOptions().postQuantum(false)).isEmpty());

        String other = AgentIdentity.create((String) null).did().substring(8);
        refused(() -> AgentIdentity.fromBackend("did:web:a.example", other, sign).sign("read", "files", "a", classical));
        refused(() -> AgentIdentity.fromBackend(did, multikey, input -> {
            throw new IllegalStateException("down");
        }).sign("read", "files", "a", classical));
        refused(() -> AgentIdentity.fromBackend(did, "nonsense", sign));
        refused(() -> AgentIdentity.fromBackend(did, multikey, input -> new byte[64]).sign("read", "files", "a", classical));
    }

    @Test
    void theShapeIsCheckedWithNoSignature() {
        String signed = AgentIdentity.create((String) null).sign("read", "files", "a");
        assertTrue(AgentIdentity.checkStructureOnly(signed, "a").valid());
        assertFalse(AgentIdentity.checkStructureOnly(signed, "b").valid());
        for (String bad : new String[] {"not json", "[]", "{}", "{\"a\":1,\"a\":2}", signed + "{}"}) {
            assertFalse(AgentIdentity.checkStructureOnly(bad).valid(), bad);
        }
    }

    @Test
    void aChainIsCheckedFromTheRootYouName() {
        AgentIdentity boss = AgentIdentity.create((String) null);
        AgentIdentity helper = AgentIdentity.create((String) null);
        AgentIdentity checker = AgentIdentity.create((String) null);
        // A DID names only the Ed25519 key: the checker pins each ML-DSA key.
        checker.trust(boss.did(), boss.publicKeyB64(), boss.mldsaPublicKeyB64());
        checker.trust(helper.did(), helper.publicKeyB64(), helper.mldsaPublicKeyB64());
        String grant = boss.delegate(helper.did(), "pay", "bank", "accounts/7",
                new AgentIdentity.DelegateOptions().maxSpend(50));
        refused(() -> helper.sign("pay", "bank", "accounts/7",
                new AgentIdentity.SignOptions().parentCredential(grant).amount(80)));
        AgentIdentity.SignOptions pay = new AgentIdentity.SignOptions().parentCredential(grant).amount(20);
        String credential = helper.sign("pay", "bank", "accounts/7", pay);
        refused(() -> helper.sign("pay", "bank", "accounts/8", pay));
        refused(() -> helper.sign("pay", "bank", "accounts/7",
                new AgentIdentity.SignOptions().parentCredential("not json").amount(1)));

        assertFalse(checker.verifyWithOptions(credential,
                new AgentIdentity.AgentVerifyOptions().trustedRoot(checker.did())).valid());
        AgentIdentity.AgentVerifyOptions from = new AgentIdentity.AgentVerifyOptions().trustedRoot(boss.did());
        assertFalse(checker.verifyWithOptions(credential.replace("accounts/7", "accounts/8"), from).valid());
        assertTrue(checker.verifyWithOptions(credential, from).valid());
        assertEquals("this credential was already used", checker.verifyWithOptions(credential, from).reason());
        // A chain signed with the Ed25519 keys alone is refused, by default and
        // under the opt-out too, as the checker knows both ML-DSA keys.
        String classicalGrant = boss.delegate(helper.did(), "pay", "bank", "accounts/7",
                new AgentIdentity.DelegateOptions().maxSpend(50).postQuantum(false));
        AgentIdentity.SignOptions classicalPay = new AgentIdentity.SignOptions().parentCredential(classicalGrant)
                .amount(20).postQuantum(false);
        assertFalse(checker.verifyWithOptions(helper.sign("pay", "bank", "accounts/7", classicalPay),
                new AgentIdentity.AgentVerifyOptions().trustedRoot(boss.did())).valid());
        assertFalse(checker.verifyWithOptions(helper.sign("pay", "bank", "accounts/7", classicalPay),
                new AgentIdentity.AgentVerifyOptions().trustedRoot(boss.did()).requirePostQuantum(false)).valid());
        assertFalse(checker.verifyWithOptions("not json", from).valid());
    }
}
