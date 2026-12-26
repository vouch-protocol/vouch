package com.vouchprotocol.core;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The newest version of each did:webvh DID that this process has accepted. The
 * log of such a DID only grows, so a log that no longer holds the version seen
 * is an old one, or another one, and the core refuses it. Every guard shares
 * one record, from any thread.
 *
 * It holds a fixed number of DIDs and forgets the one used longest ago first.
 * A trusted root is never forgotten.
 */
final class DidVersions {

    static final DidVersions SHARED = new DidVersions(65_536);

    private final Map<String, String> seen;
    private final Map<String, String> roots = new HashMap<>();

    DidVersions(int most) {
        this.seen = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
                return size() > most;
            }
        };
    }

    /** Never forget these DIDs. */
    synchronized void keep(List<String> dids) {
        for (String did : dids) {
            if (did.startsWith("did:webvh:") && !roots.containsKey(did)) {
                roots.put(did, seen.remove(did));
            }
        }
    }

    /** The newest version seen, or null when there is none. */
    synchronized String get(String did) {
        return roots.containsKey(did) ? roots.get(did) : seen.get(did);
    }

    /**
     * Keep a version the core has verified. A lower one changes nothing.
     *
     * @return false when a later version, or another one with this number, was seen already
     */
    synchronized boolean put(String did, String version) {
        long number = number(version);
        String now = get(did);
        if (now != null && number(now) >= number) {
            return now.equals(version);
        }
        (roots.containsKey(did) ? roots : seen).put(did, version);
        return true;
    }

    /** The number a versionId starts with, such as 3 in {@code 3-QmHash}. */
    private static long number(String version) {
        if (!version.matches("[1-9][0-9]{0,8}-(?s:.)+")) {
            throw new IllegalArgumentException("not a did:webvh versionId");
        }
        return Long.parseLong(version.substring(0, version.indexOf('-')));
    }
}
