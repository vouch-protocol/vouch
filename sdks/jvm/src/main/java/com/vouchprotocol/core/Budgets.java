package com.vouchprotocol.core;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Make a budget credential, and check an outside mandate against one (new in the next release). */
public final class Budgets {
    private Budgets() {}

    /** The limits of a new budget. Only the ones given are enforced. */
    public static final class NewBudget {
        private final String subjectDid;
        private final String currency;
        private String perTransaction;
        private String daily;
        private String monthly;
        private final Map<String, Object> perCounterparty = new LinkedHashMap<>();
        private List<String> scope;
        private Long validSeconds;
        private Instant now;

        /**
         * A budget for an agent.
         *
         * @param subjectDid the agent that may spend
         * @param currency such as {@code USD}
         */
        public NewBudget(String subjectDid, String currency) {
            this.subjectDid = subjectDid;
            this.currency = currency;
        }

        /**
         * The most one payment may be.
         *
         * @param amount decimal text
         * @return this
         */
        public NewBudget perTransaction(String amount) {
            this.perTransaction = amount;
            return this;
        }

        /** {@link #perTransaction(String)} with a decimal. */
        public NewBudget perTransaction(BigDecimal amount) {
            return perTransaction(LimitRules.amount(amount));
        }

        /**
         * The most one day may hold.
         *
         * @param amount decimal text
         * @return this
         */
        public NewBudget daily(String amount) {
            this.daily = amount;
            return this;
        }

        /** {@link #daily(String)} with a decimal. */
        public NewBudget daily(BigDecimal amount) {
            return daily(LimitRules.amount(amount));
        }

        /**
         * The most one month may hold.
         *
         * @param amount decimal text
         * @return this
         */
        public NewBudget monthly(String amount) {
            this.monthly = amount;
            return this;
        }

        /** {@link #monthly(String)} with a decimal. */
        public NewBudget monthly(BigDecimal amount) {
            return monthly(LimitRules.amount(amount));
        }

        /**
         * A cap for one named payee. Anyone not named has no cap, so set a daily limit too.
         *
         * @param name the payee
         * @param amount decimal text
         * @return this
         */
        public NewBudget perCounterparty(String name, String amount) {
            perCounterparty.put(name, amount);
            return this;
        }

        /** {@link #perCounterparty(String, String)} with a decimal. */
        public NewBudget perCounterparty(String name, BigDecimal amount) {
            return perCounterparty(name, LimitRules.amount(amount));
        }

        /**
         * What the budget may be spent on. Left out: {@code payments}.
         *
         * @param scope the scopes
         * @return this
         */
        public NewBudget scope(String... scope) {
            this.scope = Arrays.asList(scope.clone());
            return this;
        }

        /**
         * How long it lasts. Left out: one day.
         *
         * @param seconds the seconds
         * @return this
         */
        public NewBudget validSeconds(long seconds) {
            this.validSeconds = seconds;
            return this;
        }

        /**
         * When it starts. Left out: now.
         *
         * @param now the time
         * @return this
         */
        public NewBudget now(Instant now) {
            this.now = now;
            return this;
        }
    }

    /**
     * A budget credential signed by the principal that grants it.
     *
     * @param issuer who grants it, and signs
     * @param budget the limits
     * @return the credential as JSON text
     * @throws Vouch.VouchException when the budget cannot be made
     */
    public static String buildBudgetCredential(VouchAgent issuer, NewBudget budget) {
        Instant now = budget.now == null ? Instant.now() : budget.now;
        Map<String, Object> answer = LimitRules.ask(LimitRules.request("fn", "budget.build",
                "issuer", issuer.did(), "subjectDid", budget.subjectDid, "currency", budget.currency,
                "perTransaction", budget.perTransaction, "daily", budget.daily, "monthly", budget.monthly,
                "perCounterparty", budget.perCounterparty.isEmpty() ? null : budget.perCounterparty,
                "scope", budget.scope, "validSeconds", budget.validSeconds, "now", LimitRules.time(now)));
        return GuardNative.write(
                LimitRules.withProof(issuer, GuardNative.object(answer.get("credential")), now));
    }

    /**
     * Check one payment an outside mandate states against the budget's own
     * limits. Nothing is read from a store and nothing is counted.
     *
     * @param credential the budget credential, as JSON text
     * @param mandate the mandate as JSON text: {@code amount}, {@code currency} and optionally
     *     {@code payee}. Write amounts as text so they stay exact
     * @param budgetPublicKey the issuer's key
     * @param agentDid the agent that pays
     * @return the verdict
     */
    public static BudgetVerdict verifyMandateWithinBudget(
            String credential, String mandate, String budgetPublicKey, String agentDid) {
        return verifyMandateWithinBudget(credential, mandate, budgetPublicKey, agentDid, null, null);
    }

    /**
     * {@link #verifyMandateWithinBudget(String, String, String, String)} at a time, for a scope.
     *
     * @param now the time, or null for now
     * @param scope what the payment is for, or null
     */
    public static BudgetVerdict verifyMandateWithinBudget(String credential, String mandate,
            String budgetPublicKey, String agentDid, Instant now, String scope) {
        String request = GuardNative.write(LimitRules.request("fn", "budget.mandate", "credential", credential,
                "publicKey", budgetPublicKey, "agentDid", agentDid, "now", LimitRules.time(now), "scope", scope));
        // The mandate goes in as it was written, so no number changes on the way.
        String said = "null";
        if (mandate != null) {
            try {
                JsonReader.objectStrict(mandate);
                said = mandate;
            } catch (IllegalArgumentException e) {
                said = "null";
            }
        }
        return new BudgetVerdict(LimitRules.askText(
                request.substring(0, request.length() - 1) + ",\"mandate\":" + said + "}"));
    }
}
