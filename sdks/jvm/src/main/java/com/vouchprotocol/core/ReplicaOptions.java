package com.vouchprotocol.core;

/** What {@link AgentIdentity#issueReplica(String, String, String, ReplicaOptions)} can also say. */
public final class ReplicaOptions {
    private AgentIdentity replica;
    private Integer validSeconds;
    private String credentialStatus;
    private boolean postQuantum = true;

    /** The replica's identity. Left out, a fresh did:key identity is made. */
    public ReplicaOptions replica(AgentIdentity value) {
        replica = value;
        return this;
    }

    /** How long the grant lasts, in seconds. Left out, one day. */
    public ReplicaOptions validSeconds(int value) {
        validSeconds = value;
        return this;
    }

    /** A status list entry (JSON text), so the parent can revoke the grant later. */
    public ReplicaOptions credentialStatus(String value) {
        credentialStatus = value;
        return this;
    }

    /** Sign the grant with the post-quantum keys too. Default: true. False signs with the Ed25519 key alone. */
    public ReplicaOptions postQuantum(boolean value) {
        postQuantum = value;
        return this;
    }

    AgentIdentity replica() {
        return replica;
    }

    Integer validSeconds() {
        return validSeconds;
    }

    String credentialStatus() {
        return credentialStatus;
    }

    boolean postQuantum() {
        return postQuantum;
    }
}
