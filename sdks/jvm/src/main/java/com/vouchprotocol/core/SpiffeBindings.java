package com.vouchprotocol.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The SPIFFE bindings a guard accepts. Give it to a guard with
 * {@code new Guard.Options().spiffe(bindings)}, and set
 * {@link Call#peerSpiffeId} on each call. Each method gives back new bindings.
 */
public final class SpiffeBindings {

    /** The largest bindings file read. */
    private static final int MAX_FILE = 8 * 1024 * 1024;

    private final List<Object> bindings;
    private final Path file;
    private final List<String> trustDomains;
    private final boolean acceptPresented;
    private final long clockSkewSeconds;

    private SpiffeBindings(List<Object> bindings, Path file, List<String> trustDomains, boolean acceptPresented,
            long clockSkewSeconds) {
        this.bindings = bindings;
        this.file = file;
        this.trustDomains = trustDomains;
        this.acceptPresented = acceptPresented;
        this.clockSkewSeconds = clockSkewSeconds;
    }

    /**
     * The binding credentials themselves.
     *
     * @param bindingsJson each binding, as JSON text
     * @return the bindings
     */
    public static SpiffeBindings of(List<String> bindingsJson) {
        List<Object> all = new ArrayList<>();
        for (String one : bindingsJson) {
            all.add(JsonReader.objectStrict(one));
        }
        return new SpiffeBindings(all, null, null, false, 30);
    }

    /**
     * The file that {@code vouch bind} writes. It is read at every check.
     *
     * @param path the file
     * @return the bindings
     */
    public static SpiffeBindings fromFile(Path path) {
        return new SpiffeBindings(Collections.emptyList(), Objects.requireNonNull(path, "path"), null, false, 30);
    }

    /**
     * The only trust domains accepted.
     *
     * @param domains the trust domains
     * @return new bindings
     */
    public SpiffeBindings trustDomains(String... domains) {
        return new SpiffeBindings(bindings, file, Arrays.asList(domains.clone()), acceptPresented, clockSkewSeconds);
    }

    /**
     * Also accept a binding that comes with the call.
     *
     * @return new bindings
     */
    public SpiffeBindings acceptPresented() {
        return new SpiffeBindings(bindings, file, trustDomains, true, clockSkewSeconds);
    }

    /**
     * The clock drift allowed for a binding's window. 30 seconds by default.
     *
     * @param seconds the drift
     * @return new bindings
     */
    public SpiffeBindings clockSkewSeconds(long seconds) {
        return new SpiffeBindings(bindings, file, trustDomains, acceptPresented, seconds);
    }

    /** The bindings as the core takes them. */
    Map<String, Object> toJson() {
        List<Object> all = new ArrayList<>(bindings);
        if (file != null) {
            all.addAll(read(file));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("bindings", all);
        out.put("trustDomains", trustDomains);
        out.put("acceptPresented", acceptPresented);
        out.put("clockSkewSeconds", clockSkewSeconds);
        return out;
    }

    /** What the file holds. While it cannot be used, nothing in it counts. */
    private static List<?> read(Path path) {
        try {
            if (!Files.isRegularFile(path)) {
                return Collections.emptyList();
            }
            byte[] bytes;
            try (InputStream in = Files.newInputStream(path)) {
                bytes = in.readNBytes(MAX_FILE + 1);
            }
            if (bytes.length > MAX_FILE) {
                return Collections.emptyList();
            }
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            while (text.startsWith("\ufeff")) {
                text = text.substring(1);
            }
            Object value = JsonReader.parseStrict(text);
            List<?> found = value instanceof List ? (List<?>) value
                    : value instanceof Map ? Collections.singletonList(value) : Collections.emptyList();
            GuardNative.write(found); // what cannot be handed on does not count
            return found;
        } catch (IOException | RuntimeException e) {
            return Collections.emptyList();
        }
    }
}
