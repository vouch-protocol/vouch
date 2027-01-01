package com.vouchprotocol.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/**
 * A server on this machine that stands for every address: it keeps what was
 * sent and answers with {@code reply}, over TLS when TLS is offered.
 */
final class VouchWire implements AutoCloseable {
    volatile byte[] reply = new byte[0];
    final List<String> requests = new CopyOnWriteArrayList<>();
    final List<String> dialed = new CopyOnWriteArrayList<>();
    final List<Integer> ports = new CopyOnWriteArrayList<>();
    final List<Boolean> secured = new CopyOnWriteArrayList<>();

    // Every host and address the vectors use over https.
    private static final String[] NAMES = {"example.com", "status.example", "xn--exmple-cua.com", "localhost",
            "sidecar.example", "partner.example", "agent.example", "empty.agent.example", "vouch-sidecar", "sidecar", "notlocalhost", "kube",
            "a".repeat(63)};
    private static final String[] ADDRESSES = {"127.0.0.1", "::1", "93.184.215.14", "2606:4700:4700::1111",
            "10.0.0.5", "10.255.255.255", "172.16.0.1", "172.31.255.255", "172.18.0.2", "192.168.1.20",
            "169.254.10.1", "fc00::1", "fd12:3456:789a::1", "fd00::5", "fe80::1", "febf:ffff::1",
            "127.255.255.254", "127.0.10.200", "127.5.6.7"};

    private final ServerSocket listener;
    private final SSLContext serving = SSLContext.getInstance("TLS");
    private final SSLContext trusting = SSLContext.getInstance("TLS");

    VouchWire(Path dir) throws Exception {
        StringBuilder san = new StringBuilder("SAN=");
        for (String name : NAMES) san.append("dns:").append(name).append(',');
        for (String address : ADDRESSES) san.append("ip:").append(address).append(',');
        san.setLength(san.length() - 1);
        File store = dir.resolve("wire.p12").toFile();
        Process made = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keystore", store.getPath(), "-storetype", "PKCS12", "-storepass", "changeit",
                "-alias", "a", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=wire",
                "-ext", san.toString(), "-validity", "1").inheritIO().start();
        if (made.waitFor() != 0) throw new IOException("keytool failed");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.toPath())) {
            keys.load(in, "changeit".toCharArray());
        }
        KeyManagerFactory own = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        own.init(keys, "changeit".toCharArray());
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(keys);
        serving.init(own.getKeyManagers(), null, null);
        trusting.init(null, trust.getTrustManagers(), null);
        listener = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread thread = new Thread(this::serve);
        thread.setDaemon(true);
        thread.start();
    }

    private void serve() {
        while (!listener.isClosed()) {
            try (Socket client = listener.accept()) {
                client.setSoTimeout(5000);
                int first = client.getInputStream().read();
                if (first < 0) continue;
                Socket stream = client;
                InputStream in;
                if (first == 0x16) {
                    SSLSocket secure = (SSLSocket) serving.getSocketFactory()
                            .createSocket(client, new ByteArrayInputStream(new byte[] {(byte) first}), true);
                    stream = secure;
                    in = secure.getInputStream();
                } else {
                    PushbackInputStream back = new PushbackInputStream(client.getInputStream());
                    back.unread(first);
                    in = back;
                }
                ByteArrayOutputStream got = new ByteArrayOutputStream();
                byte[] buffer = new byte[65536];
                int read;
                while ((read = in.read(buffer)) > 0) {
                    got.write(buffer, 0, read);
                    String text = got.toString(StandardCharsets.ISO_8859_1);
                    int head = text.indexOf("\r\n\r\n");
                    if (head < 0) continue;
                    Matcher length = Pattern.compile("Content-Length: (\\d+)").matcher(text);
                    if (!length.find() || text.length() - head - 4 >= Integer.parseInt(length.group(1))) break;
                }
                requests.add(got.toString(StandardCharsets.UTF_8));
                stream.getOutputStream().write(reply);
                stream.getOutputStream().flush();
                stream.close();
            } catch (IOException ignored) {
                // The client went away, or the wire is closing.
            }
        }
    }

    void answer(byte[] next) {
        reply = next;
        requests.clear();
        dialed.clear();
        ports.clear();
        secured.clear();
    }

    static byte[] ok(byte[] body) {
        byte[] head = ("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(head);
        out.writeBytes(body);
        return out.toByteArray();
    }

    VouchFetch.VouchNetwork network(String... found) {
        VouchFetch.VouchNetwork network = new VouchFetch.VouchNetwork().resolve(host -> {
            if (host.contains("%")) throw new IOException("no such name");
            List<InetAddress> out = new ArrayList<>();
            for (String ip : found) out.add(InetAddress.getByName(ip));
            return out.toArray(new InetAddress[0]);
        }).connect((address, port, timeout) -> {
            dialed.add(address.getHostAddress());
            ports.add(port);
            return new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
        });
        network.tls = trusting.getSocketFactory();
        return network;
    }

    @Override
    public void close() throws IOException {
        listener.close();
    }
}
