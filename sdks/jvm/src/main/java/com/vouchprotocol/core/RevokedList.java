package com.vouchprotocol.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The file of agents and grants that a server has revoked for itself.
 * {@code vouch revoke} writes it, next to the policy or where
 * {@code checks.revokedList} says. It is read again for every call, so a
 * change counts from the next call on.
 *
 * With no list nothing is revoked, until there has been one: once the policy
 * names it, or this process has read it, a list that is gone refuses every
 * call. What a list means is decided in the core.
 */
final class RevokedList {

    static final String DEFAULT_NAME = "vouch-revoked.json";

    /** The lists this process has read, and the policies it read them for. */
    private static final Set<Path> SEEN = ConcurrentHashMap.newKeySet();

    private final Path policyFile;
    private final String named;
    private final Path folder;

    /**
     * @param policyFile the policy's file, or null for a policy made in code
     * @param named what the policy calls the list, or null
     */
    RevokedList(Path policyFile, String named) {
        this.policyFile = policyFile == null ? null : policyFile.toAbsolutePath();
        this.named = named;
        this.folder = Paths.get("").toAbsolutePath();
    }

    /** Where the list is: in the folder of the policy, the one a link leads to. */
    Path path() {
        Path name = Paths.get(named == null ? DEFAULT_NAME : named);
        Path in = folder;
        if (policyFile != null) {
            in = policyFile.getParent();
            try {
                in = policyFile.toRealPath().getParent();
            } catch (IOException gone) {
                try {
                    in = in.toRealPath();
                } catch (IOException folderGone) {
                    // Then the list is gone too, and reading it says so.
                }
            }
        }
        return in.resolve(name);
    }

    /**
     * Where {@link Guard#revoke} changes the list: the policy's file, or else
     * the list a policy written in code names, at the place this guard reads
     * it. Both null for a policy in memory that names no list.
     */
    String[] place() {
        if (policyFile != null) return new String[] {policyFile.toString(), null};
        return new String[] {null, named == null ? null : path().toString()};
    }

    /**
     * The list's text, or null when there is none and there has been none.
     *
     * @throws PolicyException when it is gone or cannot be read
     */
    String read() {
        if (policyFile == null && named == null) {
            return null; // made in code, so there is no folder to look in
        }
        Path path = path();
        byte[] raw;
        try {
            raw = PolicyFile.read(path.toString(), "revoked list");
        } catch (NoSuchFileException e) {
            boolean known = named != null || SEEN.contains(path) || SEEN.contains(policyFile);
            if (!known && !Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            throw new PolicyException(path + ": the revoked list is not there, so every call is refused. Put the file "
                    + "back. In a container, mount the folder it is in, at the same path. If there never was one, "
                    + "start it: vouch revoke --new-list");
        }
        SEEN.add(path);
        if (policyFile != null) SEEN.add(policyFile);
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
        } catch (CharacterCodingException e) {
            throw new PolicyException(path + ": the revoked list is not UTF-8 text");
        }
    }

    /**
     * The policy, or its list, when a container has that file only and not the
     * folder it is in: a new version of such a file never arrives. Null when
     * there is no such file.
     */
    Path mountedAlone(Path mounts) {
        if (policyFile == null && named == null) {
            return null;
        }
        Set<String> places = new HashSet<>();
        try {
            for (String line : Files.readAllLines(mounts, StandardCharsets.ISO_8859_1)) {
                String[] parts = line.split(" ");
                if (parts.length > 4) places.add(parts[4]);
            }
        } catch (IOException e) {
            return null; // not Linux
        }
        boolean beside = policyFile != null && (named == null || !Paths.get(named).isAbsolute());
        Path[] files = beside ? new Path[] {policyFile, path()} : new Path[] {path()};
        for (Path file : files) {
            Path real = file;
            try {
                real = file.toRealPath();
            } catch (IOException e) {
                // It is looked for under its own name.
            }
            String name = new String(real.toString().getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
            String written = name.replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011").replace("\n", "\\012");
            if (places.contains(written)) return real;
        }
        return null;
    }

    /**
     * The list next to the policy, when the policy names another one and this
     * one stops somebody that one lets in: a line for the log, or null.
     */
    String stillThere(String text) {
        if (named == null || policyFile == null || text == null) {
            return null;
        }
        RevokedList other = new RevokedList(policyFile, null);
        Path theirs = other.path();
        try {
            if (!Files.isRegularFile(theirs) || Files.isSameFile(theirs, path())) {
                return null;
            }
            Set<String> missed = names(new String(PolicyFile.read(theirs.toString(), "revoked list"), StandardCharsets.UTF_8));
            missed.removeAll(names(text));
            if (missed.isEmpty()) {
                return null;
            }
            return theirs + " stops " + (missed.size() == 1 ? "one agent or grant" : missed.size() + " agents or grants")
                    + " that this server lets in, because the policy names another list (" + path() + "). To stop them "
                    + "here too: vouch revoke --new-list. To let one in for good: vouch revoke --undo DID";
        } catch (IOException | RuntimeException e) {
            return "the policy names another list, and the one next to it cannot be read: " + theirs;
        }
    }

    private static Set<String> names(String text) {
        Set<String> out = new HashSet<>();
        Object entries = JsonReader.objectStrict(text).get("revoked");
        for (Object entry : (Iterable<?>) entries) {
            String did = JsonReader.string(entry, "did");
            out.add(did == null ? JsonReader.string(entry, "grant") : did);
        }
        return out;
    }
}
