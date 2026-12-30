package com.vouchprotocol.core;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Timer;
import java.util.TimerTask;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * Refused lines for the default log, said in full a few times, then counted.
 *
 * <p>One caller that keeps sending the same refused call would fill the log
 * with lines that say the same thing. A refusal is the same when it has the
 * same caller, action, resource and words. The first five of one refusal in a
 * window print in full; the rest are counted, and one line says how many:
 * {@code DENY x75  <caller>  <action>  <resource>  <words>}, 10 seconds after
 * the first counted one, and when the program ends (a shutdown hook, which
 * runs on every exit but a forced kill). Then a new window starts, and the
 * next five print in full again. A second caller's refusals are its own, so
 * they always print. The audit trail still has every call. With the
 * {@code vouch.guard} logger at {@code FINE}, every line is printed as it
 * happens; a {@link Guard.Log} of your own gets every line too.
 */
final class RepeatedLines {
    /** Milliseconds a window lasts: the time between two count lines of one refusal. */
    static final long WINDOW_MS = 10_000;
    /** The most refusals counted at once; past it, each is said and cleared. */
    static final int MOST = 256;
    /** How many of one refusal print in full in a window before the rest are counted. */
    static final int FULL = 5;

    /** One timer thread for every guard's count lines; it never keeps the program running. */
    private static final Timer TIMER = new Timer("vouch-repeated-lines", true);
    /** Every guard's lines, said when the program ends, held weakly. */
    private static final List<WeakReference<RepeatedLines>> AT_EXIT = new ArrayList<>();

    static {
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            List<WeakReference<RepeatedLines>> all;
            synchronized (AT_EXIT) {
                all = new ArrayList<>(AT_EXIT);
            }
            for (WeakReference<RepeatedLines> one : all) {
                RepeatedLines lines = one.get();
                if (lines != null) {
                    lines.flush();
                }
            }
        }, "vouch-repeated-lines-exit"));
    }

    private static final class Group {
        int count;
        int said;
        long since; // when this window started, in milliseconds
        TimerTask task;
    }

    private final Map<List<String>, Group> groups = new HashMap<>();
    private final Consumer<String> write;
    private final LongSupplier now;

    RepeatedLines(Consumer<String> write) {
        this(write, () -> System.nanoTime() / 1_000_000);
    }

    /** With a clock of milliseconds of its own, for a test. */
    RepeatedLines(Consumer<String> write, LongSupplier now) {
        this.write = write;
        this.now = now;
        synchronized (AT_EXIT) {
            AT_EXIT.removeIf(one -> one.get() == null);
            AT_EXIT.add(new WeakReference<>(this));
        }
    }

    /**
     * Says a refused line the first {@link #FULL} times in a window that its
     * caller, action, resource and words come, then counts it. The line is
     * {@code DENY   issuer  action  resource  words}.
     */
    void say(String line) {
        List<String> key = keyOf(line);
        if (key == null) {
            write.accept(line);
            return;
        }
        synchronized (this) {
            long at = now.getAsLong();
            Group group = groups.get(key);
            if (group == null) {
                if (groups.size() >= MOST) {
                    flushLocked(true);
                }
                group = new Group();
                group.since = at;
                groups.put(key, group);
            }
            if (group.count == 0 && at - group.since >= WINDOW_MS) {
                // A window with nothing counted ended: a new one starts.
                group.said = 0;
                group.since = at;
            }
            if (group.said >= FULL) {
                group.count++;
                if (group.task == null) {
                    group.task = new TimerTask() {
                        @Override
                        public void run() {
                            sayCount(key);
                        }
                    };
                    TIMER.schedule(group.task, WINDOW_MS);
                }
                return;
            }
            group.said++;
        }
        write.accept(line);
    }

    /** Says every count not said yet. */
    synchronized void flush() {
        flushLocked(false);
    }

    private void sayCount(List<String> key) {
        String line = null;
        synchronized (this) {
            Group group = groups.get(key);
            if (group != null) {
                line = countLine(key, group.count);
                group.count = 0;
                group.said = 0;
                group.since = now.getAsLong();
                group.task = null;
            }
        }
        if (line != null) {
            write.accept(line);
        }
    }

    private void flushLocked(boolean clear) {
        for (Map.Entry<List<String>, Group> one : groups.entrySet()) {
            Group group = one.getValue();
            if (group.task != null) {
                group.task.cancel();
                group.task = null;
            }
            String line = countLine(one.getKey(), group.count);
            if (line != null) {
                write.accept(line);
                group.count = 0;
                group.said = 0;
                group.since = now.getAsLong();
            }
        }
        if (clear) {
            groups.clear();
        }
    }

    private static String countLine(List<String> key, int count) {
        return count == 0 ? null
                : "DENY x" + count + "  " + String.join("  ", key)
                        + "  (the same refusal again; the audit trail has each call)";
    }

    /** The caller, action, resource and words of a refused line, or null for any other line. */
    static List<String> keyOf(String line) {
        String deny = "DENY   ";
        if (line == null || !line.startsWith(deny)) {
            return null;
        }
        String[] parts = line.substring(deny.length()).split("  ", 4);
        return parts.length == 4 ? List.of(parts) : null;
    }
}
