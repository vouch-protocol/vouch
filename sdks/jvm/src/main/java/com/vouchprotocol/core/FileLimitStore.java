package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * A {@link LimitStore} in one file, so the records survive a restart (new in the
 * next release). Several programs on one computer can share the file: this SDK
 * and the others that use the Vouch Protocol core's file store (on Linux and
 * macOS Python keeps its own database file, so give it another one there; on
 * Windows Python uses this file too). Give the file's full path. A file
 * that is not there is made on the first write, for its owner alone. A file that
 * other users may change, or that cannot be read, is an error, which a limit
 * answers with a refusal. It keeps every record.
 * A program keeps to the file it used: one that went away, or a folder put in
 * its folder's place, is refused. On Windows the owner and
 * access list are checked, and a new file is for your user alone.
 */
public final class FileLimitStore implements LimitStore {

    private final String path;

    /**
     * The records in this file.
     *
     * @param path the file's full path
     */
    public FileLimitStore(Path path) {
        if (!Objects.requireNonNull(path, "path").isAbsolute()) {
            throw new IllegalArgumentException(
                    "give the limit file's full path: a short name would start at zero in another folder");
        }
        this.path = path.toString();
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
                map("fn", "limits.fileSwap", "path", path, "key", key, "old", old, "new", next));
        Object swapped = answer.get("swapped");
        if (swapped instanceof Boolean) {
            return (Boolean) swapped;
        }
        throw new IllegalStateException("the limit file gave no answer");
    }
}
