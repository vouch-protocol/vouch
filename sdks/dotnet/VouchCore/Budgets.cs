using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>The limits of a new budget (new in 5.0.0). Only the ones given are enforced.</summary>
public sealed class NewBudget
{
    /// <summary>A budget for an agent.</summary>
    /// <param name="subjectDid">The agent that may spend.</param>
    /// <param name="currency">Such as <c>USD</c>.</param>
    public NewBudget(string subjectDid, string currency)
    {
        SubjectDid = subjectDid;
        Currency = currency;
    }

    public string SubjectDid { get; }

    public string Currency { get; }

    /// <summary>The most one payment may be.</summary>
    public decimal? PerTransaction { get; init; }

    /// <summary>The most one day may hold.</summary>
    public decimal? Daily { get; init; }

    /// <summary>The most one month may hold.</summary>
    public decimal? Monthly { get; init; }

    /// <summary>A cap for each named payee. Anyone not named has no cap, so set a daily limit too.</summary>
    public IReadOnlyDictionary<string, decimal>? PerCounterparty { get; init; }

    /// <summary>What the budget may be spent on. Left out: <c>payments</c>.</summary>
    public IReadOnlyList<string>? Scope { get; init; }

    /// <summary>How long it lasts. Left out: one day.</summary>
    public long? ValidSeconds { get; init; }

    /// <summary>When it starts. Left out: now.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>
    /// Sign with both keys, Ed25519 and ML-DSA (true by default, new in 5.1.0). An issuer
    /// with no ML-DSA key is refused: <c>vouch init --add-post-quantum-key</c> adds one.
    /// False signs with the Ed25519 key alone.
    /// </summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>One payment. Amounts are decimal text or a decimal, never a binary float.</summary>
public sealed class Payment
{
    /// <param name="amount">Decimal text such as <c>"40.25"</c>.</param>
    public Payment(string amount) => Amount = amount;

    public Payment(decimal amount) => Amount = amount.ToString(CultureInfo.InvariantCulture);

    public string Amount { get; }

    /// <summary>Who is paid. Needed when the budget caps what each payee may get.</summary>
    public string? Counterparty { get; init; }

    /// <summary>The currency. Needed to check a payment.</summary>
    public string? Currency { get; init; }

    /// <summary>What the payment is for. Left out: <c>payments</c>.</summary>
    public string? Scope { get; init; }

    /// <summary>When. Left out: now.</summary>
    public DateTimeOffset? Now { get; init; }
}

/// <summary>What a budget said of a payment (new in 5.0.0).</summary>
public sealed class BudgetVerdict
{
    internal BudgetVerdict(JsonObject answer)
    {
        Allowed = LimitRules.Allowed(answer);
        Reasons = LimitRules.Reasons(answer);
        Numbers = LimitRules.Element(answer["numbers"]);
    }

    public bool Allowed { get; }

    /// <summary>Why not, as codes such as <c>over_daily</c>; empty when allowed.</summary>
    public IReadOnlyList<string> Reasons { get; }

    /// <summary>The figures behind the first limit that was passed, as decimal text, or null.</summary>
    public JsonElement? Numbers { get; }
}

/// <summary>
/// Holds payments to a budget credential, a signed limit on what an agent may
/// spend (new in 5.0.0). The totals of the day and of the month belong
/// to the issuer, the agent, the currency and the scopes, so a renewed budget
/// carries them on. They are kept in the store, not in this object. A total the
/// store cannot give is a refusal.
///
/// To spend, call <see cref="CheckAndRecord"/>: it checks and counts in one
/// step. <see cref="CheckPayment"/> followed by <see cref="RecordPayment"/>
/// leaves a race and is for dry runs.
/// </summary>
public sealed class BudgetVerifier
{
    private readonly string _credential;
    private readonly string _publicKey;
    private readonly string _agentDid;
    private readonly string? _issuerDid;
    private readonly ILimitStore _store;
    private readonly string? _mldsaPublicKey;
    private readonly bool _requirePostQuantum;

    /// <summary>A verifier for one budget.</summary>
    /// <param name="credential">The budget credential, as JSON text.</param>
    /// <param name="publicKey">The Ed25519 key of its issuer, as a Multikey or a JWK.</param>
    /// <param name="agentDid">The agent that pays.</param>
    /// <param name="store">Where the totals are kept. Left out: the process's memory store.</param>
    /// <param name="issuerDid">The issuer whose key <paramref name="publicKey"/> is. Any other issuer is refused.</param>
    /// <param name="mldsaPublicKey">The issuer's ML-DSA key, a "u" Multikey, from a place you trust (new in 5.1.0).</param>
    /// <param name="requirePostQuantum">Ask for both signatures (true by default). False reads a budget with one signature, made with 5.0.0 or older (new in 5.1.0).</param>
    public BudgetVerifier(string credential, string publicKey, string agentDid, ILimitStore? store = null, string? issuerDid = null,
        string? mldsaPublicKey = null, bool requirePostQuantum = true)
    {
        if (issuerDid is { Length: 0 }) throw new ArgumentException("issuerDid must be a DID, or left out");
        _credential = credential;
        _publicKey = publicKey;
        _agentDid = agentDid;
        _issuerDid = issuerDid;
        _store = LimitRules.StoreOrShared(store);
        _mldsaPublicKey = mldsaPublicKey;
        _requirePostQuantum = requirePostQuantum;
    }

    private JsonObject Run(string fn, JsonObject? payment, DateTimeOffset? now)
        => LimitRules.Run(_store, LimitRules.Request(
            ("fn", fn), ("credential", _credential), ("publicKey", _publicKey), ("agentDid", _agentDid),
            ("issuerDid", _issuerDid), ("now", LimitRules.Now(now)), ("payment", payment),
            ("mldsaPublicKey", _mldsaPublicKey), ("requirePostQuantum", JsonValue.Create(_requirePostQuantum))));

    private BudgetVerdict Verdict(string fn, Payment p)
        => new(Run(fn, LimitRules.Request(("amount", p.Amount), ("counterparty", p.Counterparty),
            ("currency", p.Currency), ("scope", p.Scope)), p.Now));

    /// <summary>Check a payment and count nothing.</summary>
    public BudgetVerdict CheckPayment(Payment payment) => Verdict("budget.check", payment);

    /// <summary>Check a payment and, if it is allowed, count it, in one step.</summary>
    public BudgetVerdict CheckAndRecord(Payment payment) => Verdict("budget.spend", payment);

    /// <summary>Count a payment that was already made, whatever the limits say. Only its amount, payee and time are used.</summary>
    /// <exception cref="LimitRefusedException">It was not counted.</exception>
    public void RecordPayment(Payment payment)
        => LimitRules.MustAllow(Run("budget.record",
            LimitRules.Request(("amount", payment.Amount), ("counterparty", payment.Counterparty)), payment.Now));

    /// <summary>
    /// Start the totals again at zero, for every budget that shares them. For the
    /// person who runs the verifier, after a wrong clock or a record that cannot
    /// be read.
    /// </summary>
    /// <exception cref="LimitRefusedException">Nothing was changed.</exception>
    public void ResetTotals(DateTimeOffset? now = null) => LimitRules.MustAllow(Run("budget.reset", null, now));
}

/// <summary>Make a budget credential, and check an outside mandate against one (new in 5.0.0).</summary>
public static class Budgets
{
    /// <summary>A budget credential signed by the principal that grants it, as JSON text. It carries two
    /// signatures unless <see cref="NewBudget.PostQuantum"/> is false.</summary>
    /// <exception cref="VouchException">The budget cannot be made, or the issuer cannot make both signatures.</exception>
    public static string BuildBudgetCredential(AgentIdentity issuer, NewBudget budget)
    {
        DateTimeOffset now = budget.Now ?? DateTimeOffset.UtcNow;
        JsonObject? caps = null;
        if (budget.PerCounterparty is { Count: > 0 } perPayee)
        {
            caps = new JsonObject();
            foreach (var one in perPayee) caps[one.Key] = LimitRules.Amount(one.Value);
        }
        JsonObject answer = LimitRules.Ask(LimitRules.Request(
            ("fn", "budget.build"), ("issuer", issuer.Did), ("subjectDid", budget.SubjectDid),
            ("currency", budget.Currency), ("perTransaction", LimitRules.Amount(budget.PerTransaction)),
            ("daily", LimitRules.Amount(budget.Daily)), ("monthly", LimitRules.Amount(budget.Monthly)),
            ("perCounterparty", caps),
            ("scope", budget.Scope is null ? null : LimitRules.Texts(budget.Scope)),
            ("validSeconds", budget.ValidSeconds is long seconds ? JsonValue.Create(seconds) : null),
            ("now", LimitRules.Time(now))));
        return LimitRules.Json(LimitRules.SignRecord(issuer, LimitRules.Obj(answer["credential"]), now, budget.PostQuantum))!;
    }

    /// <summary>
    /// Check one payment an outside mandate states against the budget's own
    /// limits. Nothing is read from a store and nothing is counted.
    /// </summary>
    /// <param name="credential">The budget credential, as JSON text.</param>
    /// <param name="mandate">The mandate as JSON text: <c>amount</c>, <c>currency</c> and optionally <c>payee</c>. Write amounts as text so they stay exact.</param>
    /// <param name="budgetPublicKey">The Ed25519 key of the budget's issuer.</param>
    /// <param name="budgetMldsaPublicKey">Its ML-DSA key, a "u" Multikey (new in 5.1.0).</param>
    /// <param name="requirePostQuantum">False reads a budget with one signature, made with 5.0.0 or older (new in 5.1.0).</param>
    public static BudgetVerdict VerifyMandateWithinBudget(string credential, string mandate, string budgetPublicKey,
        string agentDid, DateTimeOffset? now = null, string? scope = null, string? budgetMldsaPublicKey = null,
        bool requirePostQuantum = true)
    {
        JsonObject request = LimitRules.Request(
            ("fn", "budget.mandate"), ("credential", credential), ("publicKey", budgetPublicKey),
            ("agentDid", agentDid), ("now", LimitRules.Now(now)), ("scope", scope),
            ("mldsaPublicKey", budgetMldsaPublicKey), ("requirePostQuantum", JsonValue.Create(requirePostQuantum)));
        // A mandate that cannot be read goes in as nothing, and the core refuses it.
        request["mandate"] = TrustNative.Read(mandate) as JsonObject;
        return new BudgetVerdict(LimitRules.Ask(request));
    }
}
