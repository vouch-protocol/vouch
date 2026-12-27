package com.vouchprotocol.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What a call to revoke, or to let in again, came to (new in 4.5.0). See
 * {@link Guard#revoke} and {@link Revoking}.
 */
public final class RevokeResult {

    private final String stopped;
    private final String path;
    private final boolean changed;
    private final String undo;
    private final String message;
    private final Map<String, String> entry;

    RevokeResult(String stopped, String path, boolean changed, String undo, String message, Map<String, String> entry) {
        this.stopped = stopped;
        this.path = path;
        this.changed = changed;
        this.undo = undo;
        this.message = message;
        this.entry = Collections.unmodifiableMap(new LinkedHashMap<>(entry));
    }

    /** @return the agent's DID, or the grant ("the grant from A to B") */
    public String stopped() {
        return stopped;
    }

    /** @return the revoked list, or null when nothing had to be done (a grant that ended already) */
    public String path() {
        return path;
    }

    /** @return whether the list now differs */
    public boolean changed() {
        return changed;
    }

    /** @return the call that undoes this one, or null when nothing was done */
    public String undo() {
        return undo;
    }

    /** @return what the terminal says */
    public String message() {
        return message;
    }

    /** @return the list's entry for it, which cannot be changed */
    public Map<String, String> entry() {
        return entry;
    }

    /** @return what the terminal says */
    @Override
    public String toString() {
        return message;
    }
}
