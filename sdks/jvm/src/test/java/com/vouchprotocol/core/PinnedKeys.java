package com.vouchprotocol.core;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A did:key names only the agent's Ed25519 key. A policy pins each agent's
 * ML-DSA key too, in trust.keys, because the guard asks for both proofs by
 * default.
 */
final class PinnedKeys {
    private PinnedKeys() {}

    /** The trust.keys object for these agents. */
    static Map<String, Object> of(AgentIdentity... agents) {
        Map<String, Object> keys = new LinkedHashMap<>();
        for (AgentIdentity agent : agents) {
            Map<String, Object> pair = new LinkedHashMap<>();
            pair.put("ed25519", agent.did().substring("did:key:".length()));
            pair.put("mldsa", Multikey.encodeMldsaPublic(Base64.getDecoder().decode(agent.mldsaPublicKeyB64())));
            keys.put(agent.did(), pair);
        }
        return keys;
    }

    /** The same, as JSON text. */
    static String text(AgentIdentity... agents) {
        return GuardNative.write(of(agents));
    }

    /** The rules with these agents' keys pinned. */
    static Rules pin(Rules rules, AgentIdentity... agents) {
        Map<String, Object> trust = new LinkedHashMap<>();
        trust.put("keys", of(agents));
        return rules.section("trust", trust);
    }
}
