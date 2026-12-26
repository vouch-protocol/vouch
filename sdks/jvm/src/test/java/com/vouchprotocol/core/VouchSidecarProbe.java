package com.vouchprotocol.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Run by VouchNetVectorsTest in a process whose HOME is the folder given:
 * test-vectors/sidecar-client and sidecar-token-hosts, and the saved token
 * file.
 */
@SuppressWarnings("unchecked")
public final class VouchSidecarProbe {
    private VouchSidecarProbe() {}

    private static final List<String> WRONG = new ArrayList<>();
    private static Path folder;
    private static Path file;

    public static void main(String[] args) throws Exception {
        Path home = Path.of(args[0]);
        folder = home.resolve(".vouch");
        file = folder.resolve("sidecar-token");
        try (VouchWire wire = new VouchWire(home)) {
            Map<String, Object> vector = GuardTest.vectors("sidecar-client/requests.json");
            byte[] answer = Base64.getDecoder().decode((String) vector.get("answer"));
            requests(wire, (List<Map<String, Object>>) vector.get("cases"), answer);
            hosts(wire, (List<Map<String, Object>>) GuardTest.vectors("sidecar-token-hosts/vector.json").get("cases"),
                    answer);
            savedFile(wire, answer);
        }
        if (!WRONG.isEmpty()) {
            WRONG.forEach(System.out::println);
            System.exit(1);
        }
        System.out.println("sidecar cases passed");
    }

    private static void save(byte[] content, String mode) throws IOException {
        Files.createDirectories(folder);
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        Files.deleteIfExists(file);
        Files.write(file, content);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(mode));
    }

    private static void save(String token) throws IOException {
        save((token + "\n").getBytes(StandardCharsets.UTF_8), "rw-------");
    }

    private static SidecarClient client(VouchWire wire, String url, String token, String... found) {
        return new SidecarClient(url, token, 5, wire.network(found));
    }

    // Null when this API cannot make the case's request.
    private static Runnable call(SidecarClient client, Map<String, Object> one) {
        Map<String, Object> body = (Map<String, Object>) one.get("body");
        String path = (String) one.get("path");
        if (path.equals("/health")) return client::health;
        if (path.equals("/did")) return client::did;
        if (path.equals("/pubkey")) return client::publicKeys;
        if (path.equals("/sign/content")) return () -> client.signContent((String) body.get("content"));
        if (body.get("intent") == null) return null;
        SidecarClient.SignOptions options = new SidecarClient.SignOptions().postQuantum(path.equals("/sign/hybrid"));
        if (body.get("validSeconds") != null) options.validSeconds(((Number) body.get("validSeconds")).intValue());
        if (body.get("reputationScore") != null) {
            options.reputationScore(((Number) body.get("reputationScore")).intValue());
        }
        if (body.get("parentCredential") != null) {
            options.parentCredential(GuardNative.write(body.get("parentCredential")));
        }
        if (body.get("credentialStatus") != null) {
            options.credentialStatus(GuardNative.write(body.get("credentialStatus")));
        }
        return () -> client.sign(GuardNative.write(body.get("intent")), options);
    }

    private static String said(Runnable call) {
        try {
            call.run();
            return null;
        } catch (SidecarClient.SidecarException e) {
            return e.reason;
        }
    }

    // The head byte for byte, the body as the same JSON.
    private static boolean sameRequest(String sent, String expected) {
        int a = sent.indexOf("\r\n\r\n") + 4;
        int b = expected.indexOf("\r\n\r\n") + 4;
        if (!sent.substring(0, a).equals(expected.substring(0, b))) return false;
        String body = sent.substring(a);
        String want = expected.substring(b);
        if (want.isEmpty() || body.isEmpty()) return want.equals(body);
        return Objects.equals(JsonReader.parseStrict(body), JsonReader.parseStrict(want));
    }

    private static void requests(VouchWire wire, List<Map<String, Object>> cases, byte[] answer) throws IOException {
        for (Map<String, Object> one : cases) {
            String name = (String) one.get("name");
            Map<String, Object> expect = (Map<String, Object>) one.get("expect");
            boolean saved = Boolean.TRUE.equals(one.get("tokenSaved"));
            String token = (String) one.get("token");
            if (saved) save(token);
            wire.answer(answer);
            Runnable call = call(client(wire, (String) one.get("url"), saved ? null : token == null ? "" : token,
                    "8.8.8.8", "10.0.0.5"), one);
            if (call == null) continue;
            String said = said(call);
            Files.deleteIfExists(file);
            if (expect.get("refusal") != null) {
                if (!expect.get("refusal").equals(said) || !wire.dialed.isEmpty()) WRONG.add(name + ": " + said);
                continue;
            }
            if (Boolean.TRUE.equals(one.get("mayRefuse")) && said != null) continue;
            if (said != null || wire.requests.size() != 1) {
                WRONG.add(name + ": " + said);
                continue;
            }
            String want = new String(Base64.getDecoder().decode((String) expect.get("bytesB64")),
                    StandardCharsets.UTF_8);
            if (!sameRequest(wire.requests.get(0), want)) WRONG.add(name + ": sent " + wire.requests.get(0));
            if (wire.ports.get(0) != ((Number) expect.get("port")).intValue()) WRONG.add(name + ": " + wire.ports);
            if (expect.get("privateOnly") != null && !wire.dialed.get(0).equals("10.0.0.5")) {
                WRONG.add(name + ": dialed " + wire.dialed);
            }
        }
    }

    // Whether the request that went out held the token. Nothing sent is no.
    private static boolean carries(VouchWire wire, byte[] answer, String url, String token) {
        wire.answer(answer);
        said(client(wire, url, token, "10.0.0.5")::health);
        return wire.requests.stream().anyMatch(r -> r.contains("Bearer t0k3n"));
    }

    private static void hosts(VouchWire wire, List<Map<String, Object>> cases, byte[] answer) throws IOException {
        for (Map<String, Object> one : cases) {
            String url = (String) one.get("url");
            String secure = "https" + url.substring("http".length());
            boolean nearby = (Boolean) one.get("nearby");
            boolean here = (Boolean) one.get("thisMachine");
            if (carries(wire, answer, url, "t0k3n") != nearby) WRONG.add(url + ": a given token");
            // A Java certificate cannot name a host with an underscore.
            if (nearby && !url.contains("_") && !carries(wire, answer, secure, "t0k3n")) {
                WRONG.add(secure + ": a given token");
            }
            save("t0k3n");
            if (carries(wire, answer, url, null) != here) WRONG.add(url + ": the saved token");
            if (carries(wire, answer, secure, null) != here) WRONG.add(secure + ": the saved token");
            Files.delete(file);
        }
    }

    // What is sent for the saved file as it is now, or the refusal.
    private static String health(VouchWire wire, byte[] answer) {
        wire.answer(answer);
        String said = said(client(wire, "http://127.0.0.1:8877", null)::health);
        return said != null ? said : wire.requests.get(0);
    }

    private static void savedFile(VouchWire wire, byte[] answer) throws Exception {
        save("saved-one");
        if (!health(wire, answer).contains("Authorization: Bearer saved-one")) WRONG.add("0600 is not sent");

        for (String mode : new String[] {"rw-r--r--", "rw-rw----", "rw-----w-"}) {
            save("saved-one\n".getBytes(StandardCharsets.UTF_8), mode);
            String said = health(wire, answer);
            if (!said.startsWith("~/.vouch/sidecar-token is not used: ") || !wire.dialed.isEmpty()) {
                WRONG.add(mode + " is used: " + said);
            }
        }

        // Cannot be opened, missing, empty, not text, a folder: the request goes with no token.
        save("saved-one\n".getBytes(StandardCharsets.UTF_8), "---------");
        noToken(wire, answer, "a file that cannot be opened");
        Files.delete(file);
        noToken(wire, answer, "no file");
        save(new byte[0], "rw-------");
        noToken(wire, answer, "an empty file");
        save(new byte[] {(byte) 0xff, (byte) 0xfe}, "rw-------");
        noToken(wire, answer, "a file that is not text");
        Files.delete(file);
        Files.createDirectory(file);
        noToken(wire, answer, "a folder");
    }

    private static void noToken(VouchWire wire, byte[] answer, String what) {
        String said = health(wire, answer);
        if (!said.startsWith("GET /health") || said.contains("Authorization")) WRONG.add(what + ": " + said);
    }
}
