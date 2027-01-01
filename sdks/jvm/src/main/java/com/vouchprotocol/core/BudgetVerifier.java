package com.vouchprotocol.core;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;

/**
 * Holds payments to a budget credential, a signed limit on what an agent may
 * spend (new in 5.0.0). The totals of the day and of the month belong
 * to the issuer, the agent, the currency and the scopes, so a renewed budget
 * carries them on. They are kept in the store, not in this object. A total the
 * store cannot give is a refusal.
 *
 * <pre>
 *   BudgetVerifier verifier = new BudgetVerifier(budget, principalKey, agent.did(),
 *       new FileLimitStore(Path.of("/var/lib/myapp/limits.json")), null,
 *       new RecordChecking().mldsaPublicKey(principalMldsaKey));
 *   BudgetVerdict v = verifier.checkAndRecord(new BudgetVerifier.Payment("40").currency("USD"));
 * </pre>
 *
 * To spend, call {@link #checkAndRecord}: it checks and counts in one step.
 * {@link #checkPayment} followed by {@link #recordPayment} leaves a race and is
 * for dry runs.
 */
public final class BudgetVerifier {

    /** One payment. Amounts are decimal text or a decimal, never a binary float. */
    public static final class Payment {
        private final String amount;
        private String counterparty;
        private String currency;
        private String scope;
        private Instant now;

        /**
         * A payment of this amount.
         *
         * @param amount decimal text such as {@code "40.25"}
         */
        public Payment(String amount) {
            this.amount = amount;
        }

        /**
         * A payment of this amount.
         *
         * @param amount the amount
         */
        public Payment(BigDecimal amount) {
            this(LimitRules.amount(amount));
        }

        /**
         * Who is paid. Needed when the budget caps what each payee may get.
         *
         * @param counterparty the payee's name
         * @return this
         */
        public Payment counterparty(String counterparty) {
            this.counterparty = counterparty;
            return this;
        }

        /**
         * The currency. Needed to check a payment.
         *
         * @param currency such as {@code USD}
         * @return this
         */
        public Payment currency(String currency) {
            this.currency = currency;
            return this;
        }

        /**
         * What the payment is for. Left out: {@code payments}.
         *
         * @param scope the scope
         * @return this
         */
        public Payment scope(String scope) {
            this.scope = scope;
            return this;
        }

        /**
         * When. Left out: now.
         *
         * @param now the time of the payment
         * @return this
         */
        public Payment now(Instant now) {
            this.now = now;
            return this;
        }
    }

    private final String credential;
    private final String publicKey;
    private final String agentDid;
    private final String issuerDid;
    private final LimitStore store;
    private final RecordChecking checking;

    /** As {@link #BudgetVerifier(String, String, String, LimitStore, String)}, with the process's own store. */
    public BudgetVerifier(String credential, String publicKey, String agentDid) {
        this(credential, publicKey, agentDid, null, null);
    }

    /** As {@link #BudgetVerifier(String, String, String, LimitStore, String)}, for any issuer. */
    public BudgetVerifier(String credential, String publicKey, String agentDid, LimitStore store) {
        this(credential, publicKey, agentDid, store, null);
    }

    /**
     * A verifier for one budget.
     *
     * @param credential the budget credential, as JSON text
     * @param publicKey the key of its issuer, as a Multikey or a JWK
     * @param agentDid the agent that pays
     * @param store where the totals are kept, or null for the process's memory store
     * @param issuerDid the issuer whose key {@code publicKey} is, or null; any other issuer is refused
     */
    public BudgetVerifier(String credential, String publicKey, String agentDid, LimitStore store, String issuerDid) {
        this(credential, publicKey, agentDid, store, issuerDid, null);
    }

    /**
     * {@link #BudgetVerifier(String, String, String, LimitStore, String)}, checking both signatures of the
     * budget (new in 5.1.0). The shorter forms have no ML-DSA key, so they refuse a budget with two
     * signatures.
     *
     * @param checking the issuer's ML-DSA key, or the opt-out for a budget of 5.0.0
     */
    public BudgetVerifier(String credential, String publicKey, String agentDid, LimitStore store, String issuerDid,
            RecordChecking checking) {
        this.checking = checking;
        if (issuerDid != null && issuerDid.isEmpty()) {
            throw new IllegalArgumentException("issuerDid must be a DID, or left out");
        }
        this.credential = credential;
        this.publicKey = publicKey;
        this.agentDid = agentDid;
        this.issuerDid = issuerDid;
        this.store = LimitRules.storeOrShared(store);
    }

    private Map<String, Object> run(String fn, Map<String, Object> payment, Instant now) {
        Map<String, Object> request = LimitRules.request("fn", fn, "credential", credential,
                "publicKey", publicKey, "agentDid", agentDid, "issuerDid", issuerDid,
                "now", LimitRules.time(now), "payment", payment);
        RecordChecking.addTo(checking, request);
        return LimitRules.run(store, request);
    }

    private BudgetVerdict verdict(String fn, Payment p) {
        return new BudgetVerdict(run(fn, LimitRules.request("amount", p.amount, "counterparty", p.counterparty,
                "currency", p.currency, "scope", p.scope), p.now));
    }

    /**
     * Check a payment and count nothing.
     *
     * @param payment the payment
     * @return the verdict
     */
    public BudgetVerdict checkPayment(Payment payment) {
        return verdict("budget.check", payment);
    }

    /**
     * Check a payment and, if it is allowed, count it, in one step.
     *
     * @param payment the payment
     * @return the verdict
     */
    public BudgetVerdict checkAndRecord(Payment payment) {
        return verdict("budget.spend", payment);
    }

    /**
     * Count a payment that was already made, whatever the limits say. Only its
     * amount, payee and time are used.
     *
     * @param p the payment
     * @throws LimitRefusedException when it was not counted
     */
    public void recordPayment(Payment p) {
        LimitRules.mustAllow(run("budget.record",
                LimitRules.request("amount", p.amount, "counterparty", p.counterparty), p.now));
    }

    /**
     * Start the totals again at zero, for every budget that shares them. For the
     * person who runs the verifier, after a wrong clock or a record that cannot
     * be read.
     *
     * @throws LimitRefusedException when nothing was changed
     */
    public void resetTotals() {
        resetTotals(null);
    }

    /**
     * {@link #resetTotals()} at a given time.
     *
     * @param now the time, or null for now
     */
    public void resetTotals(Instant now) {
        LimitRules.mustAllow(run("budget.reset", null, now));
    }
}
