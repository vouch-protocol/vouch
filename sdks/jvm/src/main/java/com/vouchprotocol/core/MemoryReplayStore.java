package com.vouchprotocol.core;

import java.time.Instant;
import java.util.HashSet;
import java.util.PriorityQueue;
import java.util.Set;

/**
 * A {@link ReplayStore} in this process's memory. It can be used from many
 * threads at once. It forgets a key only when the key has expired. When it
 * cannot say, it throws, and the guard refuses the call: when it is full of
 * keys that are still good, and when the clock goes back to a time whose keys
 * it has dropped.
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
    // The latest time at which a key was dropped.
    private Instant droppedAt = Instant.MIN;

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
            if (now.isAfter(droppedAt)) droppedAt = now;
        }
        if (keys.contains(key)) {
            return false;
        }
        if (expiresAt.isBefore(now)) {
            // It ended before now, so there is nothing to remember.
            return true;
        }
        if (now.isBefore(droppedAt) && !expiresAt.isAfter(droppedAt)) {
            // The clock went back, or another thread was a moment ahead. Keys as
            // old as this one were dropped, and nobody can say if it was one.
            throw new IllegalStateException("the clock went back, and the replay store dropped keys this old");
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
