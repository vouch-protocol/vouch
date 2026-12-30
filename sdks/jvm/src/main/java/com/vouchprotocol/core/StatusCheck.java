package com.vouchprotocol.core;

import java.util.HashMap;
import java.util.Map;

/**
 * Who looks up whether a credential was cancelled. An issuer cancels one in its
 * status list, a signed file on its website, and the credential names that file.
 * {@link AgentIdentity#verify(String)} does not fetch it, so it refuses such a
 * credential ({@code status_unavailable}) unless the call says one of these.
 */
public final class StatusCheck {

    static final StatusCheck NO_LISTS = new StatusCheck(new HashMap<>());

    /** The lists handed over, or null when the caller checks the status. */
    final Map<String, String> statusLists;

    private StatusCheck(Map<String, String> statusLists) {
        this.statusLists = statusLists;
    }

    /**
     * Here are the lists: the URL in credentialStatus.statusListCredential, to
     * the text you fetched there. verify checks each one and reads it.
     *
     * @param statusLists each list's URL and its text
     * @return what to pass to verify
     */
    public static StatusCheck lists(Map<String, String> statusLists) {
        return new StatusCheck(new HashMap<>(statusLists));
    }

    /**
     * Your own code checks the status. verify does not look at it.
     *
     * @return what to pass to verify
     */
    public static StatusCheck byCaller() {
        return new StatusCheck(null);
    }
}
