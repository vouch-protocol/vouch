package com.vouchprotocol.core;

import java.util.AbstractMap;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * A verified passport, as {@link Decision#passport()} gives it. It cannot be
 * changed, and asking it for {@code "iss"}, the old name of {@code "issuer"},
 * throws, so old code fails loudly instead of reading null.
 */
final class PassportMap extends AbstractMap<String, Object> {
    private final Map<String, Object> values;

    PassportMap(Map<String, Object> values) {
        this.values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    private static void refuseOld(Object key) {
        if ("iss".equals(key)) {
            throw new IllegalArgumentException("iss was renamed: use issuer");
        }
    }

    @Override
    public Object get(Object key) {
        refuseOld(key);
        return values.get(key);
    }

    @Override
    public Object getOrDefault(Object key, Object fallback) {
        refuseOld(key);
        return values.getOrDefault(key, fallback);
    }

    @Override
    public boolean containsKey(Object key) {
        refuseOld(key);
        return values.containsKey(key);
    }

    @Override
    public Set<Map.Entry<String, Object>> entrySet() {
        return values.entrySet();
    }
}
