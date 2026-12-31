package com.vouchprotocol.core;

/**
 * The agent's side of the canary chain: each heartbeat promises a fresh secret
 * (its commitment) and shows the secret promised the heartbeat before. A vitals
 * service checks each shown secret against the last promise, so a second copy
 * of the agent's key breaks the chain at once.
 *
 * <pre>
 *   CanaryChain chain = new CanaryChain();
 *   CanaryChain.Step first = chain.next();   // a commitment, and no secret shown yet
 *   CanaryChain.Step second = chain.next();  // shows the secret the first one promised
 * </pre>
 */
public final class CanaryChain {

    /** One step of the chain. */
    public static final class Step {
        private final String commitment;
        private final String reveal;
        private final String fresh;

        private Step(String commitment, String reveal, String fresh) {
            this.commitment = commitment;
            this.reveal = reveal;
            this.fresh = fresh;
        }

        /** The commitment to send. */
        public String commitment() { return commitment; }

        /** The secret shown, or null on the first heartbeat of a session. */
        public String reveal() { return reveal; }

        /** From {@link CanaryChain#peek}: the secret to {@link CanaryChain#keep} once sent. Else null. */
        public String fresh() { return fresh; }
    }

    private String pending;

    /** The next step, without moving the chain. */
    public synchronized Step peek() {
        String fresh = Heartbeats.canarySecret();
        return new Step(Heartbeats.canaryCommitment(fresh), pending, fresh);
    }

    /** Keep {@code fresh} as the secret the next heartbeat shows. */
    public synchronized void keep(String fresh) {
        pending = fresh;
    }

    /** Move the chain one heartbeat on. */
    public synchronized Step next() {
        Step step = peek();
        keep(step.fresh);
        return new Step(step.commitment, step.reveal, null);
    }

    /** True when the next heartbeat shows a secret. */
    public synchronized boolean hasPendingReveal() {
        return pending != null;
    }
}
