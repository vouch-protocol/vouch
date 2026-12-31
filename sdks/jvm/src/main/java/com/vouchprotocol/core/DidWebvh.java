package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Making a did:webvh DID (DIF did:webvh v1.0). */
public final class DidWebvh {
    private DidWebvh() {}

    private interface Core extends Library {
        void vouch_string_free(Pointer s);

        Pointer vouch_create_did_webvh_log(String requestJson, PointerByReference err);
    }

    private static final class Holder {
        static final Core CORE = NativeText.load(Core.class);
    }

    /** A new did:webvh DID and the log to host for it. */
    public static final class Created {
        private final String did;
        private final String log;
        private final String url;

        Created(String did, String log, String url) {
            this.did = did;
            this.log = log;
            this.url = url;
        }

        /** The new DID. */
        public String did() {
            return did;
        }

        /** The {@code did.jsonl} text: one entry and a newline. */
        public String log() {
            return log;
        }

        /** Where to host the log, over HTTPS. */
        public String url() {
            return url;
        }
    }

    /**
     * Create a new did:webvh DID for the Ed25519 key of a 32-byte {@code seed},
     * with its log. The log has one entry, signed with the key, that lists the
     * key under authentication and assertionMethod. {@code domain} is
     * {@code example.com} or {@code example.com:8443}. With a null or empty
     * {@code path} the log goes under {@code /.well-known/}. {@code now} (null:
     * now) is the entry's time, in whole seconds. The same key, domain, path and
     * time always give the same DID and the same log.
     *
     * @throws Vouch.VouchException the domain or path breaks a did:webvh rule
     *     (the message starts with the code, such as {@code invalidDid}), or the
     *     seed is not 32 bytes
     */
    public static Created createLog(byte[] seed, String domain, List<String> path, Instant now) {
        if (seed == null || seed.length != 32) throw new Vouch.VouchException("the key is not a usable Ed25519 key");
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("seed", Base64.getEncoder().encodeToString(seed));
        request.put("domain", domain);
        request.put("path", path == null ? null : new ArrayList<>(path));
        request.put("now", AgentIdentity.iso(now == null ? Instant.now() : now));
        PointerByReference err = new PointerByReference();
        Pointer result = Holder.CORE.vouch_create_did_webvh_log(NativeText.check(GuardNative.write(request)), err);
        if (result == null) {
            Pointer said = err.getValue();
            String message = said == null ? "unknown error" : NativeText.read(said);
            if (said != null) Holder.CORE.vouch_string_free(said);
            throw new Vouch.VouchException(message);
        }
        String text = NativeText.read(result);
        Holder.CORE.vouch_string_free(result);
        Map<String, Object> answer = JsonReader.objectStrict(text);
        if (answer.get("error") instanceof Map) {
            Map<?, ?> error = (Map<?, ?>) answer.get("error");
            throw new Vouch.VouchException(error.get("code") + ": " + error.get("text"));
        }
        return new Created((String) answer.get("did"), (String) answer.get("log"), (String) answer.get("url"));
    }

    /** {@link #createLog(byte[], String, List, Instant)} with no path, now. */
    public static Created createLog(byte[] seed, String domain) {
        return createLog(seed, domain, null, null);
    }

    /**
     * {@link #createLog(byte[], String, List, Instant)} with the key of
     * {@code identity}. Its own DID is not used: the did:webvh DID is a new one
     * for the same key.
     *
     * @throws Vouch.VouchException the identity's key is held elsewhere, so it cannot sign here
     */
    public static Created createLog(AgentIdentity identity, String domain, List<String> path, Instant now) {
        if (identity == null) throw new Vouch.VouchException("createLog needs an identity");
        if (identity.keyHeldElsewhere()) {
            throw new Vouch.VouchException("the key of " + identity.did()
                    + " is held elsewhere, so it cannot sign a did:webvh log here");
        }
        byte[] seed = Base64.getDecoder().decode(identity.seedB64());
        try {
            return createLog(seed, domain, path, now);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }
}
