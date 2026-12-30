package com.vouchprotocol.core;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Timer;
import java.util.TimerTask;
import java.util.function.Consumer;

/**
 * Refused lines for the default log, said once each, then counted.
 *
 * <p>A family of 20 helpers refused for the same full line would print 80
 * lines that differ only in who asked. The first five print in full; the same
 * refusal again (the same action and the same words) is counted, and one line
 * says how many: {@code DENY x75  sha256:...  <reason>}, 10 seconds after the
 * first counted one, and when the program ends. The audit trail still has
 * every call. With the {@code vouch.guard} logger at {@code FINE}, every line
 * is printed as it happens; a {@link Guard.Log} of your own gets every line
 * too.
 */
final class RepeatedLines {
    /** Milliseconds between two count lines of one refusal. */
    static final long WINDOW_MS = 10_000;
    /** The most refusals counted at once; past it, each is said and cleared. */
    static final int MOST = 256;
    /** How many of one refusal print in full before the rest are counted. */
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
        TimerTask task;
    }

    private final Map<List<String>, Group> groups = new HashMap<>();
    private final Consumer<String> write;

    RepeatedLines(Consumer<String> write) {
        this.write = write;
        synchronized (AT_EXIT) {
            AT_EXIT.removeIf(one -> one.get() == null);
            AT_EXIT.add(new WeakReference<>(this));
        }
    }

    /**
     * Says a refused line the first {@link #FULL} times its action and words
     * come, then counts it. The line is {@code DENY   issuer  action  resource  words}.
     */
    void say(String line) {
        List<String> key = keyOf(line);
        if (key == null) {
            write.accept(line);
            return;
        }
        synchronized (this) {
            Group group = groups.get(key);
            if (group == null) {
                if (groups.size() >= MOST) {
                    flushLocked(true);
                }
                group = new Group();
                groups.put(key, group);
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
            }
            group.count = 0;
        }
        if (clear) {
            groups.clear();
        }
    }

    private static String countLine(List<String> key, int count) {
        return count == 0 ? null
                : "DENY x" + count + "  " + key.get(0) + "  " + key.get(1)
                        + "  (the same refusal again; the audit trail has each call)";
    }

    /** The action and the words of a refused line, or null for any other line. */
    static List<String> keyOf(String line) {
        String deny = "DENY   ";
        if (line == null || !line.startsWith(deny)) {
            return null;
        }
        String[] parts = line.substring(deny.length()).split("  ", 4);
        return parts.length == 4 ? List.of(parts[1], parts[3]) : null;
    }
}
