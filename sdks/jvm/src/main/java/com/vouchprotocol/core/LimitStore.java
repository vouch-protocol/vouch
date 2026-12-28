package com.vouchprotocol.core;

import java.time.Instant;

/**
 * Where a limit keeps its records, such as what an agent spent this month (new
 * in the next release). A record is one short text under one key. The store
 * never adds numbers and never looks inside the text.
 *
 * <ol>
 *   <li>{@code swap} writes the new text only when the stored text is exactly
 *       the old one (old null: no record may exist). One step for every
 *       process that shares the store.</li>
 *   <li>It says true only once the write would survive a restart (the memory
 *       store cannot promise this).</li>
 *   <li>It throws when it cannot tell. It never guesses.</li>
 *   <li>It keeps a record until keepUntil, or for good. When full it throws.
 *       It never drops a live record.</li>
 *   <li>It never reads or changes the text.</li>
 * </ol>
 *
 * Any exception refuses what was asked. {@link MemoryLimitStore} keeps the
 * records in this process; {@link FileLimitStore} keeps them in one file.
 */
public interface LimitStore {

    /**
     * The text stored under a key.
     *
     * @param key the key
     * @return the text, or null when nothing is stored
     * @throws Exception when the store cannot say
     */
    String read(String key) throws Exception;

    /**
     * Write {@code next} under {@code key} if the stored text is still {@code old}.
     *
     * @param key the key
     * @param old the text that must be stored now, or null when none may be
     * @param next the new text
     * @param keepUntil how long to keep the record, or null for good
     * @return true only when it was written, false when someone else wrote first
     * @throws Exception when the store cannot say
     */
    boolean swap(String key, String old, String next, Instant keepUntil) throws Exception;
}
