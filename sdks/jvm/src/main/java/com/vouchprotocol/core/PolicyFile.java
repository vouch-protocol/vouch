package com.vouchprotocol.core;

import com.sun.jna.LastErrorException;
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Platform;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * Finds and reads the files a server's owner writes: the policy and the
 * revoked list. Such a file is a regular file of at most 1 MiB that only its
 * owner can change, the same rules as in every other SDK.
 */
final class PolicyFile {

    static final int MAX_BYTES = 1024 * 1024;
    static final String DEFAULT_NAME = "vouch-policy.json";

    static final String NO_POLICY = "no policy file: pass one in code, set VOUCH_POLICY, or put " + DEFAULT_NAME
            + " in the working directory. To write one: pip install vouch-protocol, then "
            + "vouch policy init --root yourcompany.com";

    private static final Path PASSWD = Paths.get("/etc/passwd");
    private static final Path GROUP = Paths.get("/etc/group");

    private PolicyFile() {}

    /**
     * The file the search order names: VOUCH_POLICY, else
     * {@code ./vouch-policy.json}. One named by VOUCH_POLICY counts whether it
     * is there or not, so a wrong name is an error.
     */
    static String find(UnaryOperator<String> env) {
        String named = env.apply("VOUCH_POLICY");
        if (named != null && !named.trim().isEmpty()) {
            return named.trim();
        }
        if (Files.exists(Paths.get(DEFAULT_NAME), LinkOption.NOFOLLOW_LINKS)) {
            return DEFAULT_NAME;
        }
        throw new PolicyException(NO_POLICY);
    }

    /** The bytes of a policy file, under the file rules. */
    static byte[] readPolicy(String file) {
        try {
            return read(file, "policy file");
        } catch (NoSuchFileException e) {
            throw new PolicyException(file + ": there is no such file. To make it: pip install vouch-protocol, then "
                    + "vouch policy init " + shellQuote(file) + " --root yourcompany.com");
        }
    }

    /**
     * The bytes of a file that only this user, or root, can change.
     *
     * @param kind what the file is, for the messages
     * @throws NoSuchFileException when there is no such file
     * @throws PolicyException when it breaks a rule or cannot be read
     */
    static byte[] read(String file, String kind) throws NoSuchFileException {
        try {
            Path path = Paths.get(file).toAbsolutePath();
            // Look before opening: opening a pipe would wait for its other end.
            if (!Files.readAttributes(path, BasicFileAttributes.class).isRegularFile()) {
                throw unreadable(file, kind, "not a regular file");
            }
            // On Windows the mode bits do not hold the access rules.
            byte[] raw = Platform.isWindows() ? readBytes(path) : readOwn(path, file, kind);
            if (raw.length > MAX_BYTES) {
                throw new PolicyException(file + ": " + kind + " is larger than 1 MiB");
            }
            return raw;
        } catch (NoSuchFileException | PolicyException e) {
            throw e;
        } catch (AccessDeniedException e) {
            throw unreadable(file, kind, "PermissionError");
        } catch (IOException | RuntimeException | LinkageError e) {
            throw unreadable(file, kind, "OSError");
        }
    }

    private static PolicyException unreadable(String file, String kind, String why) {
        return new PolicyException(file + ": cannot read the " + kind + " (" + why + ")");
    }

    /** One byte past the limit is enough to see that a file is too large. */
    private static byte[] readBytes(Path path) throws IOException {
        try (InputStream in = Files.newInputStream(path)) {
            return in.readNBytes(MAX_BYTES + 1);
        }
    }

    /** The parts of the C library that Java has no call for. */
    interface C extends Library {
        int open(byte[] path, int flags) throws LastErrorException;

        int close(int fd);

        int geteuid();
    }

    private static final class Loaded {
        static final C LIB = Native.load(Platform.C_LIBRARY_NAME, C.class);
    }

    /**
     * Opens the file once, and looks at and reads that very file, so that a
     * file put in its place a moment later is not taken for it.
     */
    private static byte[] readOwn(Path path, String file, String kind) throws IOException {
        int flags;
        String opened;
        if (Platform.isLinux() || Platform.isAndroid()) {
            flags = 0x800 | 0x80000; // O_NONBLOCK, O_CLOEXEC
            opened = "/proc/self/fd/";
        } else if (Platform.isMac()) {
            flags = 0x4 | 0x1000000;
            opened = "/dev/fd/";
        } else {
            throw unreadable(file, kind, "the file rules of this system are not known");
        }
        int fd = open(path, flags);
        try {
            Path held = Paths.get(opened + fd);
            Map<String, Object> is = Files.readAttributes(held, "unix:isRegularFile,uid,gid,mode");
            if (!is.get("isRegularFile").equals(true)) {
                throw unreadable(file, kind, "not a regular file");
            }
            int uid = (Integer) is.get("uid");
            int me = Loaded.LIB.geteuid();
            if (othersCanWrite(uid, (Integer) is.get("gid"), (Integer) is.get("mode"), me, PASSWD, GROUP)) {
                String fix = ownedByAnother(uid, me)
                        ? "it belongs to another user" : "to fix it, run: chmod go-w " + shellQuote(file);
                throw new PolicyException(file + ": " + kind + " can be changed by other users (" + fix + ")");
            }
            return readBytes(held);
        } finally {
            Loaded.LIB.close(fd);
        }
    }

    private static int open(Path path, int flags) throws IOException {
        String names = System.getProperty("sun.jnu.encoding");
        byte[] name = path.toString().getBytes(names == null ? StandardCharsets.UTF_8 : Charset.forName(names));
        byte[] ended = new byte[name.length + 1];
        System.arraycopy(name, 0, ended, 0, name.length);
        try {
            return Loaded.LIB.open(ended, flags);
        } catch (LastErrorException e) {
            switch (e.getErrorCode()) {
                case 2: // ENOENT
                    throw new NoSuchFileException(path.toString());
                case 1: // EPERM
                case 13: // EACCES
                    throw new AccessDeniedException(path.toString());
                default:
                    throw new IOException("open failed");
            }
        }
    }

    private static boolean ownedByAnother(int uid, int me) {
        return uid != me && uid != 0;
    }

    /**
     * Whether a user other than the file's owner, and root, can change it.
     * Group write is harmless only in the owner's own private group: the
     * owner's first group, with nobody else in it.
     */
    static boolean othersCanWrite(int uid, int gid, int mode, int me, Path passwd, Path group) {
        if (ownedByAnother(uid, me) || (mode & 0002) != 0) {
            return true;
        }
        if ((mode & 0020) == 0) {
            return false;
        }
        String owner = Integer.toUnsignedString(uid);
        String wanted = Integer.toUnsignedString(gid);
        try {
            String name = null;
            for (String line : lines(passwd)) {
                String[] parts = line.split(":", -1);
                if (parts.length < 4) continue;
                if (parts[2].equals(owner)) {
                    if (name == null) name = parts[0];
                    if (!parts[3].equals(wanted)) return true;
                } else if (parts[3].equals(wanted)) {
                    return true; // the group is somebody else's first group too
                }
            }
            if (name == null) {
                return true; // nobody can say which group is the owner's
            }
            boolean found = false;
            for (String line : lines(group)) {
                String[] parts = line.split(":", -1);
                if (parts.length < 4 || !parts[2].equals(wanted)) continue;
                found = true;
                for (String member : parts[3].split(",")) {
                    if (!member.isEmpty() && !member.equals(name)) return true;
                }
            }
            return !found;
        } catch (IOException e) {
            return true;
        }
    }

    private static List<String> lines(Path file) throws IOException {
        return Files.readAllLines(file, StandardCharsets.ISO_8859_1);
    }

    /** A file name as a POSIX shell reads it. */
    static String shellQuote(String text) {
        return text.matches("[A-Za-z0-9_@%+=:,./-]+") ? text : "'" + text.replace("'", "'\"'\"'") + "'";
    }
}
