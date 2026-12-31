package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VouchCallsTest {

    // The Ed25519 key inside a did:key.
    private static String publicKey(String did) {
        BigInteger value = BigInteger.ZERO;
        for (char c : did.substring("did:key:z".length()).toCharArray()) {
            value = value.multiply(BigInteger.valueOf(58)).add(BigInteger.valueOf(
                    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".indexOf(c)));
        }
        byte[] all = value.toByteArray();
        return Base64.getEncoder().encodeToString(Arrays.copyOfRange(all, all.length - 32, all.length));
    }

    @SuppressWarnings("unchecked")
    private static McpSession session(List<Object>[] pages, List<McpSession.ToolRequest> sent,
            Function<Integer, String> answers, boolean rounds) {
        McpSession session = new McpSession(cursor -> {
            int at = cursor == null ? 0 : Integer.parseInt(cursor);
            List<Object> tools = new ArrayList<>();
            for (Object one : (List<Object>) pages[0].get(at)) {
                if (one instanceof Map && ((Map<String, Object>) one).containsKey("manyTools")) {
                    int many = ((Number) ((Map<String, Object>) one).get("manyTools")).intValue();
                    for (int i = 0; i < many; i++) {
                        tools.add(JsonReader.parseStrict("{\"name\":\"t" + i + "\",\"inputSchema\":{\"type\":\"object\"},"
                                + "\"_meta\":{\"com.vouch-protocol/intent\":{\"arguments\":\"all\"}}}"));
                    }
                } else {
                    tools.add(one);
                }
            }
            Map<String, Object> page = new LinkedHashMap<>();
            page.put("tools", tools);
            if (at + 1 < pages[0].size()) page.put("nextCursor", Integer.toString(at + 1));
            return GuardNative.write(page);
        }, request -> {
            sent.add(request);
            return answers.apply(sent.size());
        });
        return rounds ? session.answerInput(asked -> "{\"q\":{\"action\":\"accept\"}}") : session;
    }

    // Equal as values: 1e21 and 1e+21 are one number.
    private static boolean same(Object a, Object b) {
        if (a instanceof Number && b instanceof Number) {
            return new BigDecimal(a.toString()).compareTo(new BigDecimal(b.toString())) == 0;
        }
        if (a instanceof Map && b instanceof Map) {
            Map<?, ?> x = (Map<?, ?>) a;
            Map<?, ?> y = (Map<?, ?>) b;
            return x.keySet().equals(y.keySet()) && x.keySet().stream().allMatch(k -> same(x.get(k), y.get(k)));
        }
        if (a instanceof List && b instanceof List) {
            List<?> x = (List<?>) a;
            List<?> y = (List<?>) b;
            if (x.size() != y.size()) return false;
            for (int i = 0; i < x.size(); i++) if (!same(x.get(i), y.get(i))) return false;
            return true;
        }
        return java.util.Objects.equals(a, b);
    }

    // The same calls sent as Python, with the same intent, and nothing sent where
    // Python sends nothing. A grant in the file was made at the file's own time,
    // so those cases are checked only where Python refuses.
    @SuppressWarnings("unchecked")
    @Test
    void callMatchesTheSharedVectors() throws IOException {
        Map<String, Object> vector = GuardTest.vectors("mcp-call/vector.json");
        String did = (String) vector.get("agent");
        AgentIdentity agent = AgentIdentity.load(did, (String) vector.get("agentSeed"), publicKey(did));
        int ran = 0;
        for (Object c : (List<Object>) vector.get("cases")) {
            Map<String, Object> one = (Map<String, Object>) c;
            String name = (String) one.get("name");
            List<Object>[] pages = new List[1];
            List<McpSession.ToolRequest> sent = new ArrayList<>();
            McpSession session = session(pages, sent, n -> "{}", false);
            for (Object each : (List<Object>) one.get("calls")) {
                Map<String, Object> call = (Map<String, Object>) each;
                pages[0] = (List<Object>) call.get("pages");
                Map<String, Object> expect = (Map<String, Object>) call.get("expect");
                boolean refused = expect.get("refusal") != null || expect.get("mistake") != null;
                if (call.get("argumentsText") != null || !(call.get("tool") instanceof String)) continue;
                Object parent = call.get("parentCredential");
                if (parent != null && !refused) continue;
                String arguments = call.get("arguments") == null ? "{}" : GuardNative.write(call.get("arguments"));
                int before = sent.size();
                ran++;
                try {
                    // The shared agent holds the Ed25519 key alone.
                    agent.call(session, (String) call.get("tool"), arguments, (String) call.get("target"),
                            parent == null ? null : GuardNative.write(parent), false);
                } catch (CallNotSentException | IllegalArgumentException e) {
                    assertTrue(refused, name + ": " + e.getMessage());
                    assertEquals(before, sent.size(), name);
                    continue;
                }
                assertFalse(refused, name + ": sent, and Python refuses");
                McpSession.ToolRequest last = sent.get(sent.size() - 1);
                Map<String, Object> meta = JsonReader.objectStrict(last.meta);
                Map<String, Object> credential = (Map<String, Object>) meta.get("com.vouch-protocol/credential");
                Map<String, Object> intent = (Map<String, Object>) ((Map<String, Object>) credential
                        .get("credentialSubject")).get("intent");
                for (Map.Entry<String, Object> want : ((Map<String, Object>) expect.get("sign")).entrySet()) {
                    if (!want.getKey().equals("validSeconds")) {
                        assertTrue(same(want.getValue(), intent.get(want.getKey())), name + ": " + want.getKey());
                    }
                }
                if (expect.get("arguments") != null) {
                    assertTrue(same(expect.get("arguments"), JsonReader.parseStrict(last.arguments)), name);
                }
            }
        }
        assertTrue(ran > 100, "only " + ran + " calls ran");
    }

    private static final String PAGES = "[[{\"name\":\"read\",\"inputSchema\":{\"type\":\"object\",\"properties\":"
            + "{\"id\":{\"type\":\"string\"}}},\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers/{id}\"}}}]]";

    @SuppressWarnings("unchecked")
    @Test
    void callSignsEachRoundAndStopsOutsideTheGrant() {
        AgentIdentity boss = AgentIdentity.create((String) null);
        AgentIdentity agent = AgentIdentity.create((String) null);
        String grant = boss.delegate(agent.did(), "read", "crm", "customers");
        List<Object>[] pages = new List[] {(List<Object>) JsonReader.parseStrict(PAGES)};
        List<McpSession.ToolRequest> sent = new ArrayList<>();
        McpSession session = session(pages, sent, n -> n < 3
                ? "{\"resultType\":\"input_required\",\"inputRequests\":{\"q\":{}},\"requestState\":\"s" + n + "\"}" : "{}", true);
        agent.call(session, "read", "{\"id\":\"7\"}", null, grant);
        assertEquals(3, sent.size());
        assertNotEquals(sent.get(0).meta, sent.get(1).meta);
        assertEquals("s2", sent.get(2).requestState);
        sent.clear();
        assertThrows(CallNotSentException.class, () -> agent.call(session, "read", "{\"id\":\"../7\"}", null, grant));
        assertThrows(CallNotSentException.class, () -> agent.call(session, "read", "[1]", "crm", null));
        assertThrows(CallNotSentException.class, () -> agent.call(session, "read", "{\"id\":\"1\",\"id\":\"2\"}", "crm", null));
        assertTrue(sent.isEmpty());
        McpSession asking = session(pages, sent, n -> "{\"resultType\":\"input_required\",\"requestState\":\"s\"}", true);
        assertThrows(CallNotSentException.class, () -> agent.call(asking, "read", "{\"id\":\"7\"}", "crm", null));
        assertEquals(2, sent.size());
    }

    @SuppressWarnings("unchecked")
    @Test
    void signToolsRunsOnlyWhatIsSigned() {
        AgentIdentity agent = AgentIdentity.create((String) null);
        List<String> ran = new ArrayList<>();
        Map<String, BiFunction<String, String, String>> tools = new LinkedHashMap<>();
        tools.put("pay", (arguments, credential) -> {
            ran.add(credential);
            return arguments;
        });
        Function<String, String> pay = VouchTools.signTools(agent, tools, new VouchTools.SignToolsOptions()
                .target("billing").resource("invoices/{invoice}").amount("cost")).get("pay");
        pay.apply("{\"invoice\":\"42\",\"cost\":10}");
        Map<String, Object> intent = (Map<String, Object>) ((Map<String, Object>) JsonReader.objectStrict(ran.get(0))
                .get("credentialSubject")).get("intent");
        assertEquals("invoices/42", intent.get("resource"));
        assertTrue(same(10L, intent.get("amount")));
        for (String bad : new String[] {"{\"invoice\":\"42\"}", "{\"invoice\":\"42\",\"cost\":-1}", "{\"cost\":1}",
                "{\"invoice\":\"*\",\"cost\":1}", "nonsense"}) {
            assertThrows(SigningRefusedException.class, () -> pay.apply(bad), bad);
        }
        assertEquals(1, ran.size());
    }

    // What Python's sign_tools signs (test-vectors/sign-tools).
    @SuppressWarnings("unchecked")
    @Test
    void signToolsMatchesThePythonVector() throws IOException {
        AgentIdentity agent = AgentIdentity.create((String) null);
        for (Object each : (List<Object>) GuardTest.vectors("sign-tools/vector.json").get("cases")) {
            Map<String, Object> one = (Map<String, Object>) each;
            String name = (String) one.get("name");
            String tool = (String) one.get("tool");
            List<String> signed = new ArrayList<>();
            Map<String, BiFunction<String, String, String>> tools = new LinkedHashMap<>();
            tools.put(tool, (arguments, credential) -> {
                signed.add(credential);
                return arguments;
            });
            Function<String, String> run = VouchTools.signTools(agent, tools, new VouchTools.SignToolsOptions()
                    .target((String) one.get("target")).resource((String) one.get("resource"))
                    .amount((String) one.get("amount"))).get(tool);
            Map<String, Object> expect = (Map<String, Object>) one.get("expect");
            String arguments = GuardNative.write(one.get("arguments"));
            if (expect.containsKey("refused")) {
                assertThrows(SigningRefusedException.class, () -> run.apply(arguments), name);
                continue;
            }
            run.apply(arguments);
            Map<String, Object> intent = (Map<String, Object>) ((Map<String, Object>) JsonReader
                    .objectStrict(signed.get(0)).get("credentialSubject")).get("intent");
            for (String key : new String[] {"action", "target", "resource", "amount"}) {
                assertTrue(same(expect.get(key), intent.get(key)),
                        name + ": " + key + " is " + intent.get(key) + ", Python signs " + expect.get(key));
            }
        }
    }

    // A small server that records each request and answers with what it is told.
    private static final class Server implements AutoCloseable {
        final ServerSocket listener;
        final List<String> requests = new java.util.concurrent.CopyOnWriteArrayList<>();

        Server(ServerSocket listener, Function<String, String> answer) {
            this.listener = listener;
            Thread thread = new Thread(() -> {
                while (!listener.isClosed()) {
                    try (Socket client = listener.accept()) {
                        client.setSoTimeout(5000);
                        InputStream in = client.getInputStream();
                        ByteArrayOutputStream got = new ByteArrayOutputStream();
                        byte[] buffer = new byte[65536];
                        int read;
                        while ((read = in.read(buffer)) > 0) {
                            got.write(buffer, 0, read);
                            String text = got.toString(StandardCharsets.UTF_8);
                            int head = text.indexOf("\r\n\r\n");
                            if (head < 0) continue;
                            Matcher length = Pattern.compile("(?i)content-length: (\\d+)").matcher(text);
                            if (!length.find() || text.length() - head - 4 >= Integer.parseInt(length.group(1))) break;
                        }
                        requests.add(got.toString(StandardCharsets.UTF_8));
                        client.getOutputStream().write(answer.apply(requests.get(requests.size() - 1))
                                .getBytes(StandardCharsets.UTF_8));
                        client.getOutputStream().flush();
                    } catch (IOException ignored) {
                        // The client went away, or the server is closing.
                    }
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return listener.getLocalPort();
        }

        String last() {
            return requests.get(requests.size() - 1);
        }

        @Override
        public void close() throws IOException {
            listener.close();
        }
    }

    private static String http(String status, String body, String more) {
        return "HTTP/1.1 " + status + "\r\nContent-Length: " + body.getBytes(StandardCharsets.UTF_8).length + "\r\n"
                + more + "Connection: close\r\n\r\n" + body;
    }

    private static VouchFetch.VouchNetwork at(int port, List<String> dialed, String... found) {
        return new VouchFetch.VouchNetwork().resolve(host -> {
            InetAddress[] out = new InetAddress[found.length];
            for (int i = 0; i < out.length; i++) out[i] = InetAddress.getByName(found[i]);
            return out;
        }).connect((address, ignored, timeout) -> {
            dialed.add(address.getHostAddress());
            return new Socket(InetAddress.getLoopbackAddress(), port);
        });
    }

    @Test
    void sidecarClientKeepsTheTokenNearby() throws IOException {
        try (Server server = new Server(new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")), request ->
                request.startsWith("GET /did") ? http("403 Forbidden", "no grant", "")
                        : request.startsWith("GET /pubkey") ? http("302 Found", "", "Location: /health\r\n")
                        : request.startsWith("POST /sign/content") ? http("200 OK", "not json", "")
                        : http("200 OK", "{\"ok\":true}", ""))) {
            SidecarClient client = new SidecarClient("http://127.0.0.1:" + server.port(), "t0k3n", 5, null);
            client.sign("{\"action\":\"a\"}", new SidecarClient.SignOptions().validSeconds(5).postQuantum(true));
            assertTrue(server.last().startsWith("POST /sign/hybrid"));
            assertTrue(server.last().contains("Authorization: Bearer t0k3n"));
            assertEquals(403, assertThrows(SidecarClient.SidecarException.class, client::did).status);
            assertEquals(0, assertThrows(SidecarClient.SidecarException.class, client::publicKeys).status);
            assertEquals(0, assertThrows(SidecarClient.SidecarException.class, () -> client.signContent("x")).status);
            for (String url : new String[] {"http://sidecar.example:8877", "http://8.8.8.8", "http://user:pw@127.0.0.1:1",
                    "http://127.1:8877"}) {
                assertThrows(SidecarClient.SidecarException.class,
                        () -> new SidecarClient(url, "t0k3n", 5, null).health(), url);
            }
            // A one-word name gets the token only at its private addresses.
            List<String> dialed = new ArrayList<>();
            int count = server.requests.size();
            SidecarClient publicOnly = new SidecarClient("http://vouch-sidecar", "t0k3n", 5,
                    at(server.port(), dialed, "8.8.8.8", "::ffff:8.8.8.8"));
            assertTrue(assertThrows(SidecarClient.SidecarException.class, publicOnly::health).getMessage()
                    .contains("private network"));
            assertTrue(dialed.isEmpty());
            assertEquals(count, server.requests.size());
            new SidecarClient("http://vouch-sidecar", "t0k3n", 5, at(server.port(), dialed, "8.8.8.8", "10.0.0.5")).health();
            assertEquals(List.of("10.0.0.5"), dialed);
        }
    }

    @Test
    void safeFetchRefusesWhatItShould(@TempDir Path dir) throws Exception {
        File store = dir.resolve("key.p12").toFile();
        Process made = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", store.getPath(), "-storetype", "PKCS12", "-storepass", "changeit",
                "-alias", "a", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=status.example",
                "-ext", "SAN=dns:status.example", "-validity", "1").inheritIO().start();
        assertEquals(0, made.waitFor());
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.toPath())) {
            keys.load(in, "changeit".toCharArray());
        }
        KeyManagerFactory own = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        own.init(keys, "changeit".toCharArray());
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(keys);
        SSLContext serving = SSLContext.getInstance("TLS");
        serving.init(own.getKeyManagers(), null, null);
        SSLContext trusting = SSLContext.getInstance("TLS");
        trusting.init(null, trust.getTrustManagers(), null);
        ServerSocket listener = serving.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        try (Server server = new Server(listener, request ->
                request.startsWith("GET /moved") ? http("302 Found", "", "Location: https://status.example/list\r\n")
                        : request.startsWith("GET /big") ? http("200 OK", "{\"a\":\"" + "x".repeat(6 << 20) + "\"}", "")
                        : request.startsWith("GET /twice") ? http("200 OK", "[1]", "")
                        : http("200 OK", "{\"id\":\"list\"}", ""))) {
            List<String> dialed = new ArrayList<>();
            VouchFetch.VouchNetwork good = at(server.port(), dialed, "93.184.216.34");
            good.tls = trusting.getSocketFactory();
            assertTrue(VouchFetch.safeFetchJson("https://status.example/list", good).contains("list"));
            for (String path : new String[] {"/moved", "/big", "/twice"}) {
                assertThrows(VouchFetch.SafeFetchException.class,
                        () -> VouchFetch.safeFetchJson("https://status.example" + path, good), path);
            }
            // The certificate is checked for the host of the address.
            assertThrows(VouchFetch.SafeFetchException.class,
                    () -> VouchFetch.safeFetchJson("https://other.example/list", good));
            dialed.clear();
            for (String[] ips : new String[][] {{"127.0.0.1"}, {"93.184.216.34", "10.0.0.1"},
                    {"::ffff:169.254.169.254"}, {}}) {
                assertThrows(VouchFetch.SafeFetchException.class,
                        () -> VouchFetch.safeFetchJson("https://status.example/list", at(server.port(), dialed, ips)));
            }
            for (String url : new String[] {"http://status.example/list", "https://127.0.0.1/list",
                    "https://localhost/x", "https://a@status.example/"}) {
                assertThrows(VouchFetch.SafeFetchException.class, () -> VouchFetch.safeFetchJson(url, good), url);
            }
            assertThrows(VouchFetch.SafeFetchException.class, () -> VouchFetch.safeFetchDidDocument(
                    "did:web:status.example", List.of("else.example"), good));
            assertTrue(dialed.isEmpty());
        }
    }
}
