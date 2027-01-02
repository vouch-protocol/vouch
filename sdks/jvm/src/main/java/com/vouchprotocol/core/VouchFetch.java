package com.vouchprotocol.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Gets DID documents, did:webvh logs and status lists from the web safely:
 * https only, public addresses only, one look-up whose addresses are all
 * checked, no proxy, no redirect, one deadline and a size limit.
 */
public final class VouchFetch {
    private VouchFetch() {}

    /** A fetch the rules refuse, or one that failed. */
    public static final class SafeFetchException extends RuntimeException {
        /** The HTTP status, when the server answered with one that is refused; else 0. */
        public final int status;
        /** The server answered, and it is no document or log. */
        final boolean unusable;

        SafeFetchException(String message, int status, boolean unusable) {
            super(message);
            this.status = status;
            this.unusable = unusable;
        }

        SafeFetchException(String message, int status) {
            this(message, status, false);
        }

        SafeFetchException(String message) {
            this(message, 0);
        }
    }

    /** Looks a name up. */
    public interface Resolver {
        InetAddress[] resolve(String host) throws IOException;
    }

    /** Opens a connection to an address that has passed the checks. */
    public interface Connector {
        Socket connect(InetAddress address, int port, int timeoutMillis) throws IOException;
    }

    /**
     * How names are looked up and connections are made. Left as it is, it uses
     * the system's. Certificates are always checked for the host of the address.
     */
    public static final class VouchNetwork {
        private Resolver resolver = InetAddress::getAllByName;
        private Connector connector = (address, port, timeout) -> {
            // Proxy.NO_PROXY: a proxy named for this process is not used.
            Socket socket = new Socket(java.net.Proxy.NO_PROXY);
            try {
                socket.connect(new InetSocketAddress(address, port), timeout);
            } catch (IOException e) {
                socket.close();
                throw e;
            }
            return socket;
        };
        // Tests use a factory that trusts their own certificate.
        SSLSocketFactory tls;

        public VouchNetwork resolve(Resolver value) {
            resolver = value;
            return this;
        }

        public VouchNetwork connect(Connector value) {
            connector = value;
            return this;
        }

        InetAddress[] addresses(String host, long deadline) throws IOException {
            CompletableFuture<InetAddress[]> found = new CompletableFuture<>();
            Thread lookup = new Thread(() -> {
                try {
                    found.complete(resolver.resolve(host));
                } catch (Throwable e) {
                    found.completeExceptionally(e);
                }
            });
            lookup.setDaemon(true);
            lookup.start();
            try {
                return found.get(left(deadline), TimeUnit.MILLISECONDS);
            } catch (TimeoutException e) {
                throw new IOException("it did not answer in time");
            } catch (ExecutionException e) {
                throw new IOException("the host could not be resolved: " + e.getCause().getMessage());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }

        // One request to the first address that answers, and its answer.
        String exchange(InetAddress[] addresses, int port, String host, boolean secure, byte[] request,
                String kind, long deadline) throws IOException {
            IOException last = new IOException("no address was found");
            for (InetAddress address : addresses) {
                Socket plain;
                try {
                    plain = connector.connect(address, port, (int) Math.min(left(deadline), Integer.MAX_VALUE));
                } catch (IOException e) {
                    last = e;
                    continue;
                }
                // Java has no time limit for a write, so the socket is closed when the time is up.
                ScheduledFuture<?> watch = TIMER.schedule(() -> close(plain), left(deadline), TimeUnit.MILLISECONDS);
                try {
                    Socket socket = plain;
                    if (secure) {
                        SSLSocketFactory factory = tls != null ? tls : (SSLSocketFactory) SSLSocketFactory.getDefault();
                        SSLSocket wrapped = (SSLSocket) factory.createSocket(plain, host, port, true);
                        SSLParameters parameters = wrapped.getSSLParameters();
                        parameters.setEndpointIdentificationAlgorithm("HTTPS");
                        wrapped.setSSLParameters(parameters);
                        wrapped.setSoTimeout((int) left(deadline));
                        wrapped.startHandshake();
                        socket = wrapped;
                    }
                    socket.getOutputStream().write(request);
                    socket.getOutputStream().flush();
                    return read(socket, kind, deadline);
                } catch (IOException e) {
                    if (System.nanoTime() >= deadline) throw new IOException("it did not answer in time");
                    throw e;
                } finally {
                    watch.cancel(false);
                    close(plain);
                }
            }
            throw last;
        }
    }

    private static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(run -> {
        Thread thread = new Thread(run, "vouch-fetch-deadline");
        thread.setDaemon(true);
        return thread;
    });

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // Already closed.
        }
    }

    static long left(long deadline) throws IOException {
        long millis = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (millis <= 0) throw new IOException("it did not answer in time");
        return millis;
    }

    // The core reads the answer as it comes.
    private static String read(Socket socket, String kind, long deadline) throws IOException {
        InputStream in = socket.getInputStream();
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        byte[] buffer = new byte[64 * 1024];
        long needed = 0;
        while (true) {
            socket.setSoTimeout((int) Math.min(left(deadline), Integer.MAX_VALUE));
            int count = in.read(buffer);
            boolean ended = count < 0;
            // A connection shut at the deadline can read as a clean end.
            if (ended) left(deadline);
            if (!ended) got.write(buffer, 0, count);
            if (!ended && got.size() < needed) continue;
            Map<String, Object> answer = AgentIdentity.coreRule(GuardNative.write(VouchCalls.request("fn", "httpAnswer",
                    "kind", kind, "bytesB64", Base64.getEncoder().encodeToString(got.toByteArray()), "ended", ended)));
            if (answer.get("refusal") != null) {
                Number status = (Number) answer.get("status");
                throw new SafeFetchException((String) answer.get("refusal"), status == null ? 0 : status.intValue(),
                        answer.get("unusable") != null);
            }
            if (answer.get("text") != null) return (String) answer.get("text");
            if (ended) throw new IOException("the answer ended early");
            Number more = (Number) answer.get("more");
            needed = got.size() + Math.min(more == null ? 0 : more.longValue(), 8L << 20);
        }
    }

    /** A JSON object at an https address, such as a status list: at most 5 MiB. */
    public static String safeFetchJson(String url, VouchNetwork network) {
        return fetch(VouchCalls.request("fn", "fetchUrl", "kind", "statusList", "url", url), "statusList", network);
    }

    /** {@link #safeFetchJson(String, VouchNetwork)} on the system's network. */
    public static String safeFetchJson(String url) {
        return safeFetchJson(url, null);
    }

    /** The DID document of a did:web DID. hosts, when not empty, are the only hosts it may come from. */
    public static String safeFetchDidDocument(String did, List<String> hosts, VouchNetwork network) {
        return fetch(VouchCalls.request("fn", "fetchUrl", "kind", "document", "did", did, "hosts",
                hosts == null ? new ArrayList<>() : hosts), "document", network);
    }

    /** The log of a did:webvh DID. Verify it before you use it. */
    public static String safeFetchDidLog(String did, List<String> hosts, VouchNetwork network) {
        return fetch(VouchCalls.request("fn", "fetchUrl", "kind", "log", "did", did, "hosts",
                hosts == null ? new ArrayList<>() : hosts), "log", network);
    }

    private static String fetch(Map<String, Object> request, String kind, VouchNetwork given) {
        VouchNetwork network = given == null ? new VouchNetwork() : given;
        try {
            Map<String, Object> at = AgentIdentity.coreRule(GuardNative.write(request));
            if (at.get("refusal") != null) throw new SafeFetchException((String) at.get("refusal"));
            String host = (String) at.get("host");
            int port = ((Number) at.get("port")).intValue();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(((Number) at.get("seconds")).longValue());
            InetAddress[] found = host.matches("[0-9.]+") || host.contains(":")
                    ? new InetAddress[] {InetAddress.getByName(host)}
                    : network.addresses(host, deadline);
            List<String> ips = new ArrayList<>();
            Arrays.stream(found).forEach(ip -> ips.add(ip.getHostAddress()));
            Map<String, Object> allowed = AgentIdentity.coreRule(
                    GuardNative.write(VouchCalls.request("fn", "addresses", "ips", ips)));
            if (allowed.get("refusal") != null) throw new SafeFetchException((String) allowed.get("refusal"));
            return network.exchange(found, port, host, true,
                    Base64.getDecoder().decode((String) at.get("request")), kind, deadline);
        } catch (IOException | AgentIdentity.AgentIdentityException e) {
            throw new SafeFetchException(e.getMessage());
        }
    }
}
