package com.vouchprotocol.core;

/** A replica identity and the grant it acts under. */
public final class Replica {
    private final AgentIdentity identity;
    private final String grant;

    Replica(AgentIdentity identity, String grant) {
        this.identity = identity;
        this.grant = grant;
    }

    /** The replica's own identity, with its own DID. */
    public AgentIdentity identity() {
        return identity;
    }

    /** The replica grant, as JSON. The replica signs with it as its parent credential. */
    public String grant() {
        return grant;
    }
}
