package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

/** The generated Kotlin binding finds the native library with no extra settings. */
class KotlinBindingLoadTest {

    @Test
    void loadsWithoutALibraryOverride() {
        assertNull(System.getProperty("uniffi.component.vouch_core.libraryOverride"));
        assertEquals(Vouch.version(), uniffi.vouch_core.Vouch_coreKt.version());
    }
}
