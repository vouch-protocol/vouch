package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * A list of bits, one per credential. A set bit means revoked, suspended or
 * message-bit-on. Bit i is the most significant bit first in byte i / 8.
 */
public final class StatusList {

    public static final int DEFAULT_LENGTH = 131072;

    /** A status list operation was refused. */
    public static final class StatusListException extends RuntimeException {
        StatusListException(String message) { super(message); }
    }

    private final String statusListId;
    private final String statusPurpose;
    private byte[] bits;
    private long next;

    public StatusList(String statusListId) {
        this(statusListId, "revocation", DEFAULT_LENGTH);
    }

    public StatusList(String statusListId, String statusPurpose) {
        this(statusListId, statusPurpose, DEFAULT_LENGTH);
    }

    public StatusList(String statusListId, String statusPurpose, int length) {
        checkPurpose(statusPurpose);
        if (length < DEFAULT_LENGTH) {
            throw new StatusListException(
                    "bitstring length must be at least 131072 per BitstringStatusList §4.2, got " + length);
        }
        if (length % 8 != 0) {
            throw new StatusListException("bitstring length must be a multiple of 8, got " + length);
        }
        if (statusListId == null || statusListId.isEmpty()) {
            throw new StatusListException("status_list_id is required");
        }
        this.statusListId = statusListId;
        this.statusPurpose = statusPurpose;
        this.bits = new byte[length / 8];
    }

    private static void checkPurpose(String purpose) {
        if (!Arrays.asList("revocation", "suspension", "message").contains(purpose)) {
            throw new StatusListException(
                    "status_purpose must be one of ('revocation', 'suspension', 'message'), got '" + purpose + "'");
        }
    }

    private static Map<String, Object> ask(Map<String, Object> request) {
        return TrustNative.ask(TrustNative::statusList, request, StatusListException::new);
    }

    /** Read a list from its encodedList. Verify the list credential's proof first. */
    public static StatusList decode(String encoded, String statusListId, String statusPurpose) {
        StatusList list = new StatusList(statusListId, statusPurpose);
        if (encoded == null || encoded.isEmpty()) {
            throw new StatusListException("encodedList must be a non-empty string");
        }
        list.bits = Base64.getDecoder().decode((String) ask(map("op", "decode", "encodedList", encoded)).get("bits"));
        return list;
    }

    public String statusListId() { return statusListId; }

    public String statusPurpose() { return statusPurpose; }

    public long length() { return bits.length * 8L; }

    public long allocateIndex() {
        if (next >= length()) {
            throw new StatusListException("status list exhausted: all " + length() + " indices allocated");
        }
        return next++;
    }

    private void checkIndex(long index) {
        if (index < 0 || index >= length()) {
            throw new StatusListException("index " + index + " out of range [0, " + length() + ")");
        }
    }

    public void setStatus(long index, boolean value) {
        checkIndex(index);
        int at = (int) (index / 8);
        int bit = 1 << (int) (7 - index % 8);
        bits[at] = (byte) (value ? bits[at] | bit : bits[at] & ~bit);
    }

    public boolean getStatus(long index) {
        checkIndex(index);
        return (bits[(int) (index / 8)] & (1 << (int) (7 - index % 8))) != 0;
    }

    public void revoke(long index) { setStatus(index, true); }

    public void reinstate(long index) { setStatus(index, false); }

    public boolean isSet(long index) { return getStatus(index); }

    /** The encodedList text, the same in every language. */
    public String encode() {
        return (String) ask(map("op", "encode", "bits", Base64.getEncoder().encodeToString(bits))).get("encodedList");
    }

    /** Everything needed to build this list again (JSON), the next index included. */
    public String toStateDict() {
        return GuardNative.write(map("version", 1, "status_list_id", statusListId, "status_purpose", statusPurpose,
                "length", length(), "next_index", next, "encoded_list", encode()));
    }

    /** A list from {@link #toStateDict}. */
    public static StatusList fromStateDict(String stateJson) {
        Object read = TrustNative.read(stateJson);
        if (!(read instanceof Map)) throw new StatusListException("state must be a dict");
        Map<?, ?> state = (Map<?, ?>) read;
        List<String> missing = new ArrayList<>();
        for (String name : new String[] {"status_list_id", "status_purpose", "length", "next_index", "encoded_list"}) {
            if (!state.containsKey(name)) missing.add("'" + name + "'");
        }
        if (!missing.isEmpty()) {
            throw new StatusListException("state dict missing required keys: [" + String.join(", ", missing) + "]");
        }
        StatusList list = decode(text(state.get("encoded_list")), text(state.get("status_list_id")),
                text(state.get("status_purpose")));
        Object declared = state.get("length");
        if (!(declared instanceof Long) || (Long) declared != list.length()) {
            throw new StatusListException(
                    "length mismatch: state declares " + declared + ", decoded bitstring has " + list.length());
        }
        Object n = state.get("next_index");
        if (!(n instanceof Long)) throw new StatusListException("next_index must be an integer");
        if ((Long) n < 0 || (Long) n > list.length()) {
            throw new StatusListException("next_index " + n + " out of range [0, " + list.length() + "]");
        }
        list.next = (Long) n;
        return list;
    }

    private static String text(Object value) {
        return value instanceof String ? (String) value : "";
    }

    /** The unsigned BitstringStatusListCredential (JSON), valid for 30 days from now. */
    public static String buildStatusListCredential(String issuerDid, StatusList list) {
        return buildStatusListCredential(issuerDid, list, 30 * 24 * 60 * 60, null, null);
    }

    /**
     * The unsigned BitstringStatusListCredential (JSON) for {@code list}, to be
     * signed with a Data Integrity proof. A null validFrom is now.
     */
    public static String buildStatusListCredential(
            String issuerDid, StatusList list, long validSeconds, Instant validFrom, String credentialId) {
        if (validSeconds <= 0) {
            throw new StatusListException("valid_seconds must be a whole number of seconds greater than zero");
        }
        Instant from = validFrom == null ? Instant.now() : validFrom;
        if (validSeconds > 253402300799L - from.getEpochSecond()) {
            throw new StatusListException("date value out of range");
        }
        String id = credentialId == null || credentialId.isEmpty() ? list.statusListId : credentialId;
        return GuardNative.write(map(
                "@context", List.of("https://www.w3.org/ns/credentials/v2"),
                "id", id,
                "type", List.of("VerifiableCredential", "BitstringStatusListCredential"),
                "issuer", issuerDid,
                "validFrom", ProtocolTime.formatProtocolTime(from),
                "validUntil", ProtocolTime.formatProtocolTime(from.plusSeconds(validSeconds)),
                "credentialSubject", map("id", id + "#list", "type", "BitstringStatusList",
                        "statusPurpose", list.statusPurpose, "encodedList", list.encode())));
    }

    /** The credentialStatus (JSON) of a credential that points at one bit of a published list. */
    public static String buildStatusListEntry(String statusListCredential, long statusListIndex) {
        return buildStatusListEntry(statusListCredential, statusListIndex, "revocation", null);
    }

    public static String buildStatusListEntry(
            String statusListCredential, long statusListIndex, String statusPurpose, String entryId) {
        checkPurpose(statusPurpose);
        if (statusListIndex < 0) throw new StatusListException("status_list_index must be non-negative");
        if (statusListCredential == null || statusListCredential.isEmpty()) {
            throw new StatusListException("status_list_credential URL is required");
        }
        String id = entryId == null || entryId.isEmpty() ? statusListCredential + "#" + statusListIndex : entryId;
        return GuardNative.write(map("id", id, "type", "BitstringStatusListEntry", "statusPurpose", statusPurpose,
                "statusListIndex", Long.toString(statusListIndex), "statusListCredential", statusListCredential));
    }
}
