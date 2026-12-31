package com.vouchprotocol.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * One HTTP request, as your server received it (new in 5.1.0).
 *
 * <pre>
 * HttpCall call = new HttpCall("POST", "https", rawPathAndQuery)
 *         .header("Host", host)
 *         .header("Vouch-Credential", credential)
 *         .body(max -&gt; in.readNBytes(max + 1));
 * </pre>
 */
public final class HttpCall {
    /** Reads the request body. */
    public interface Body {
        /**
         * @param max the most bytes wanted
         * @return at most {@code max} bytes, plus one more when there is more, an empty array when the request has
         *         no body, or null when something read the body before the guard: the request is then refused
         * @throws IOException when the body cannot be read: the request is then refused
         */
        byte[] read(int max) throws IOException;
    }

    final String method;
    final String scheme;
    final String target;
    final List<List<String>> headers = new ArrayList<>();
    String routePath;
    String serverHost;
    int serverPort;
    Body body;
    List<byte[]> peerCertificate;

    /**
     * @param method {@code GET}, {@code POST} and so on
     * @param scheme {@code http} or {@code https}
     * @param target the path and query as the client sent them, such as {@code /items?page=2}. In a servlet, take the
     *               path from {@code getRequestURI()}, which holds the context path, and never from
     *               {@code getPathInfo()}
     */
    public HttpCall(String method, String scheme, String target) {
        this.method = Objects.requireNonNull(method, "method");
        this.scheme = Objects.requireNonNull(scheme, "scheme");
        this.target = Objects.requireNonNull(target, "target");
    }

    /** Adds one header line. Call it once for each line, in order. */
    public HttpCall header(String name, String value) {
        List<String> line = new ArrayList<>(2);
        line.add(Objects.requireNonNull(name, "name"));
        line.add(Objects.requireNonNull(value, "value"));
        headers.add(line);
        return this;
    }

    /**
     * The path your router matched, decoded, when it may differ from the target. It must be the end of the target's
     * path, or the request is refused.
     */
    public HttpCall routePath(String path) {
        routePath = path;
        return this;
    }

    /** Your server's own host and port, for a request with no Host header. */
    public HttpCall server(String host, int port) {
        serverHost = host;
        serverPort = port;
        return this;
    }

    /**
     * How to read the body. Give an empty array when the request has none. Without a reader, a request that needs
     * its body or says it has one is refused. Give a reader for every method: over HTTP/2 a GET can have a body that
     * its headers do not mention, and the guard cannot see it.
     */
    public HttpCall body(Body reader) {
        body = reader;
        return this;
    }

    /**
     * The client certificate your TLS layer verified, in DER, leaf first. A guard with
     * {@link Guard.Options#peerCertificate} reads the caller's workload from it, and from nothing else.
     */
    public HttpCall peerCertificate(List<byte[]> chain) {
        peerCertificate = chain == null ? null : new ArrayList<>(chain);
        return this;
    }
}
