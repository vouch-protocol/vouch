package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * A {@link LimitStore} in one file, so the records survive a restart (new in
 * 5.0.0). Several programs on one computer can share the file: this SDK
 * and every other Vouch Protocol SDK, Python and TypeScript too (new in 5.1.0), keep
 * it the same way. Give the file's full path. A file
 * that is not there is made on the first write, for its owner alone. A file that
 * other users may change, or that cannot be read, is an error, which a limit
 * answers with a refusal. It keeps every record.
 * A program keeps to the file it used: one that went away, another file or
 * folder put in its place, or one in which a count is missing or went back,
 * is refused. On Windows the owner and
 * access list are checked, and a new file is for your user alone.
 * A change waits up to {@code waitSeconds} (ten when not given) for another
 * program that is changing the file, and then fails, writing nothing, which a
 * limit answers with a refusal.
 */
public final class FileLimitStore implements LimitStore {

    private final String path;
    private final double waitSeconds;

    /**
     * The records in this file.
     *
     * @param path the file's full path
     */
    public FileLimitStore(Path path) {
        this(path, 10);
    }

    /**
     * The records in this file, with changes that wait up to {@code waitSeconds}
     * (new in 5.1.0).
     *
     * @param path the file's full path
     * @param waitSeconds how long a change waits for another program, from 0 to 86400 seconds
     */
    public FileLimitStore(Path path, double waitSeconds) {
        if (!Objects.requireNonNull(path, "path").isAbsolute()) {
            throw new IllegalArgumentException(
                    "give the limit file's full path: a short name would start at zero in another folder");
        }
        if (!(waitSeconds >= 0 && waitSeconds <= 86400)) {
            throw new IllegalArgumentException("\"waitSeconds\" must be a number of seconds, from 0 to 86400");
        }
        this.path = path.toString();
        this.waitSeconds = waitSeconds;
    }

    @Override
    public String read(String key) {
        Map<String, Object> answer = LimitRules.ask(map("fn", "limits.fileRead", "path", path, "key", key));
        Object stored = answer.get("stored");
        if (answer.containsKey("stored") && (stored == null || stored instanceof String)) {
            return (String) stored;
        }
        throw new IllegalStateException("the limit file gave no answer");
    }

    @Override
    public boolean swap(String key, String old, String next, Instant keepUntil) {
        Map<String, Object> answer = LimitRules.ask(
                map("fn", "limits.fileSwap", "path", path, "key", key, "old", old, "new", next,
                        "waitSeconds", waitSeconds));
        Object swapped = answer.get("swapped");
        if (swapped instanceof Boolean) {
            return (Boolean) swapped;
        }
        throw new IllegalStateException("the limit file gave no answer");
    }
}
