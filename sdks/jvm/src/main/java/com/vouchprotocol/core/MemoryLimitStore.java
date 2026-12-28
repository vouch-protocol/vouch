package com.vouchprotocol.core;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * A {@link LimitStore} in this process's memory (new in the next release). The
 * records end with the process, and no other process sees them. When it is
 * full, records past their time go first, and then a new one is refused.
 * Whether a record is past its time is judged by how long this process has run
 * since it was written, so a clock set ahead never ends a record early.
 */
public final class MemoryLimitStore implements LimitStore {

    /** How many records a store holds, unless it is told otherwise. */
    public static final int DEFAULT_CAPACITY = 100_000;

    private static final long MAX_CHARS = 256L * 1024 * 1024;

    /** The one that every limit in the process uses, unless it is given another. */
    private static final MemoryLimitStore SHARED = new MemoryLimitStore();

    private final class Held {
        final String text;
        final Instant keepUntil;
        // A time no later than when it was written, and System.nanoTime() then.
        final long wrote;
        final long ran = System.nanoTime();

        /** A record that replaces {@code before}, or a new one when that is null. */
        Held(String text, Instant keepUntil, Held before) {
            this.text = text;
            this.keepUntil = keepUntil;
            // A rewrite carries the time on, so a clock set ahead since never ends it early.
            this.wrote = before == null ? wall.getAsLong() : before.now();
        }

        /** The clock, but never later than the time it was written plus the time run since. */
        long now() {
            return Math.min(wall.getAsLong(), wrote + Math.max(0, (System.nanoTime() - ran) / 1_000_000));
        }

        boolean ended() {
            return keepUntil != null && keepUntil.isBefore(Instant.ofEpochMilli(now()));
        }
    }

    private final int capacity;
    private final LongSupplier wall;
    private final Map<String, Held> records = new HashMap<>();
    private long chars;

    /** A store for {@link #DEFAULT_CAPACITY} records. */
    public MemoryLimitStore() {
        this(DEFAULT_CAPACITY);
    }

    /**
     * A store for the given number of records.
     *
     * @param capacity the most records it holds at one time, at least 1
     */
    public MemoryLimitStore(int capacity) {
        this(capacity, System::currentTimeMillis);
    }

    /** A store whose wall clock, in milliseconds since 1970, is {@code wall}. For tests. */
    MemoryLimitStore(int capacity, LongSupplier wall) {
        if (capacity < 1) {
            throw new IllegalArgumentException("capacity must be at least 1");
        }
        this.capacity = capacity;
        this.wall = Objects.requireNonNull(wall, "wall");
    }

    /**
     * The store that everything in this process shares when it is given none.
     *
     * @return the shared store
     */
    public static MemoryLimitStore shared() {
        return SHARED;
    }

    @Override
    public synchronized String read(String key) {
        Held held = records.get(Objects.requireNonNull(key, "key"));
        return held == null ? null : held.text;
    }

    @Override
    public synchronized boolean swap(String key, String old, String next, Instant keepUntil) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(next, "next");
        Held held = records.get(key);
        if (!Objects.equals(held == null ? null : held.text, old)) {
            return false;
        }
        long growth = key.length() + next.length() - (held == null ? 0 : key.length() + held.text.length());
        if (full(held == null, growth)) {
            records.entrySet().removeIf(e -> {
                boolean drop = !e.getKey().equals(key) && e.getValue().ended();
                if (drop) chars -= e.getKey().length() + e.getValue().text.length();
                return drop;
            });
            if (full(held == null, growth)) {
                throw new IllegalStateException("the limit store is full");
            }
        }
        records.put(key, new Held(next, keepUntil, held));
        chars += growth;
        return true;
    }

    private boolean full(boolean isNew, long growth) {
        return (isNew && records.size() >= capacity) || (growth > 0 && chars + growth > MAX_CHARS);
    }
}
