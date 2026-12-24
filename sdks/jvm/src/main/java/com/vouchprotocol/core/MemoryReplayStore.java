package com.vouchprotocol.core;

import java.time.Instant;
import java.util.HashSet;
import java.util.PriorityQueue;
import java.util.Set;

/**
 * A {@link ReplayStore} in this process's memory. It can be used from many
 * threads at once. It forgets a key only when the key has expired. When it is
 * full of keys that are still good, it says that it cannot take another one,
 * and the guard refuses the call.
 */
public final class MemoryReplayStore implements ReplayStore {

    /** How many keys a store holds, unless it is told otherwise. */
    public static final int DEFAULT_CAPACITY = 1_000_000;

    /** The one that every guard in the process uses, unless it is given another. */
    public static final MemoryReplayStore SHARED = new MemoryReplayStore();

    private static final class Entry implements Comparable<Entry> {
        final String key;
        final Instant expiresAt;

        Entry(String key, Instant expiresAt) {
            this.key = key;
            this.expiresAt = expiresAt;
        }

        @Override
        public int compareTo(Entry other) {
            return expiresAt.compareTo(other.expiresAt);
        }
    }

    private final int capacity;
    private final Set<String> keys = new HashSet<>();
    // The same keys, the first one to expire on top.
    private final PriorityQueue<Entry> byExpiry = new PriorityQueue<>();
    // The latest expiry of a key that was dropped.
    private Instant droppedUpTo = Instant.MIN;

    /** A store for {@link #DEFAULT_CAPACITY} keys. */
    public MemoryReplayStore() {
        this(DEFAULT_CAPACITY);
    }

    /**
     * A store for the given number of keys.
     *
     * @param capacity the most keys it holds at one time, at least 1
     */
    public MemoryReplayStore(int capacity) {
        if (capacity < 1) {
            throw new IllegalArgumentException("capacity must be at least 1");
        }
        this.capacity = capacity;
    }

    @Override
    public synchronized boolean checkAndMark(String key, Instant expiresAt, Instant now) {
        if (key == null || key.isEmpty() || expiresAt == null || now == null) {
            throw new IllegalArgumentException("a key, its expiry and the time are needed");
        }
        // At its expiry a key is still held: the credential is still good then.
        while (!byExpiry.isEmpty() && byExpiry.peek().expiresAt.isBefore(now)) {
            Entry old = byExpiry.poll();
            keys.remove(old.key);
            droppedUpTo = old.expiresAt;
        }
        if (keys.contains(key)) {
            return false;
        }
        if (expiresAt.isBefore(now)) {
            // It ended before now, so there is nothing to remember.
            return true;
        }
        if (!expiresAt.isAfter(droppedUpTo)) {
            // Another thread was a moment ahead and dropped keys as old as this
            // one, so nobody can say whether this one was among them.
            throw new IllegalStateException("the replay store no longer knows about keys this old");
        }
        if (keys.size() >= capacity) {
            throw new IllegalStateException("the replay store is full of keys that are still good");
        }
        keys.add(key);
        byExpiry.add(new Entry(key, expiresAt));
        return true;
    }

    /**
     * How many keys it holds now.
     *
     * @return the number of keys, expired ones that were not dropped yet included
     */
    public synchronized int size() {
        return keys.size();
    }
}
