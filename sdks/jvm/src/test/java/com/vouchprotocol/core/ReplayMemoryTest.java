package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * The clock jumps ahead, entries are dropped, and it is set back. The replay
 * memory cannot say what was used before, so it refuses, the same as in every
 * language.
 */
class ReplayMemoryTest {
    private static final double T = 1_796_389_509;

    @Test
    void afterTheClockIsSetBackItRefuses() {
        ReplayMemory memory = new ReplayMemory();
        assertTrue(memory.remember("used", T + 300, T));
        assertTrue(memory.remember("ahead", T + 3900, T + 3600));
        for (double moment : new double[] {T, T + 10, T + 300}) {
            assertFalse(memory.remember("used", T + 300, moment));
            assertFalse(memory.remember("new", T + 600, moment));
        }
        // Once every entry it dropped has ended, it can say again.
        assertTrue(memory.remember("new", T + 600, T + 301));
        assertFalse(memory.remember("new", T + 600, T + 302));
    }

    @Test
    void aClockThatIsSetBackALittleChangesNothing() {
        ReplayMemory memory = new ReplayMemory();
        assertTrue(memory.remember("used", T + 30, T));
        assertTrue(memory.remember("other", T + 400, T + 60));
        assertFalse(memory.remember("used", T + 30, T + 29));
        assertTrue(memory.remember("third", T + 400, T + 29));
    }

    @Test
    void aReplayIsRefusedUntilItsEnd() {
        ReplayMemory memory = new ReplayMemory();
        assertTrue(memory.remember("k", T + 30, T));
        assertFalse(memory.remember("k", T + 30, T + 30));
        assertTrue(memory.remember("k", T + 90, T + 31));
        assertFalse(memory.remember("k", T + 90, T + 10));
    }
}
