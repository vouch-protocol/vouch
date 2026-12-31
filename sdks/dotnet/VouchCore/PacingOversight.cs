using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.oversight rules: review work measured against compute.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>The ledger key of one receipt.</summary>
    public static string OversightReceiptKey(string performer, string nonce)
    {
        JsonObject answer = Rule("pacing.oversight.receiptKey",
            ("performer", performer),
            ("nonce", nonce));
        return TextMember(answer, "key");
    }

    /// <summary>A receipt for review work, signed by the person who did it.</summary>
    public static string OversightReceipt(AgentIdentity performer, string workClass, double measure, string period,
        IEnumerable<string> artifactDigests, string nonce, string? independence = null, string? unit = null,
        DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.oversight.oversightReceipt",
            ("performer", performer.Did),
            ("workClass", workClass),
            ("measure", LimitRules.Finite(measure, "measure")),
            ("period", period),
            ("artifactDigests", LimitRules.Texts(artifactDigests)),
            ("nonce", nonce),
            ("independence", independence),
            ("unit", unit),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(performer, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>Make a receipt's measure available in the ledger.</summary>
    public static string RegisterOversightMeasure(string key, double measure, string? ledger = null)
    {
        JsonObject answer = Rule("pacing.oversight.register",
            ("ledger", Maybe(ledger, "ledger")),
            ("key", key),
            ("measure", LimitRules.Finite(measure, "measure")));
        return JsonMember(answer, "ledger");
    }

    /// <summary>How much of a receipt's measure is still unspent.</summary>
    public static double AvailableOversight(string key, double measure, string? ledger = null)
    {
        JsonObject answer = Rule("pacing.oversight.available",
            ("ledger", Maybe(ledger, "ledger")),
            ("key", key),
            ("measure", LimitRules.Finite(measure, "measure")));
        return NumberMember(answer, "available");
    }

    /// <summary>Spend from a receipt in the ledger.</summary>
    public static string SpendOversight(string key, double amount, string? ledger = null)
    {
        JsonObject answer = Rule("pacing.oversight.spend",
            ("ledger", Maybe(ledger, "ledger")),
            ("key", key),
            ("amount", LimitRules.Finite(amount, "amount")));
        return JsonMember(answer, "ledger");
    }

    /// <summary>Add up the oversight that receipts show for a step.</summary>
    public static string AccumulateOversight(IEnumerable<string> receipts, IEnumerable<string> stepArtifacts,
        string period, IReadOnlyDictionary<string, string> publicKeys, string? ledger = null,
        string? classWeights = null, string? independenceWeights = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.oversight.accumulate", postQuantumJson,
            ("receipts", Records(receipts, "receipts")),
            ("stepArtifacts", LimitRules.Texts(stepArtifacts)),
            ("period", period),
            ("publicKeys", LimitRules.Map(publicKeys)),
            ("ledger", Maybe(ledger, "ledger")),
            ("classWeights", Maybe(classWeights, "classWeights")),
            ("independenceWeights", Maybe(independenceWeights, "independenceWeights")));
        return Complete(answer, "accumulation", "ledger");
    }

    /// <summary>Why there is not enough oversight; empty when there is.</summary>
    public static IReadOnlyList<string> CheckOversightRatio(double computeMeasure, string accumulation, double ratio,
        string? classFloors = null)
    {
        JsonObject answer = Rule("pacing.oversight.checkRatio",
            ("computeMeasure", LimitRules.Finite(computeMeasure, "computeMeasure")),
            ("accumulation", LimitRules.Value(accumulation, "accumulation")),
            ("ratio", LimitRules.Finite(ratio, "ratio")),
            ("classFloors", Maybe(classFloors, "classFloors")));
        return TextsMember(answer, "reasons");
    }

    /// <summary>Sign the authorization of a step. Keep the new ledger.</summary>
    public static string AuthorizeOversightStep(AgentIdentity operatorIdentity, string stepId, double computeMeasure,
        string accumulation, double ratio, string ledger, string? policyReference = null, string? classFloors = null,
        DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.oversight.authorizeStep",
            ("operator", operatorIdentity.Did),
            ("stepId", stepId),
            ("computeMeasure", LimitRules.Finite(computeMeasure, "computeMeasure")),
            ("accumulation", LimitRules.Value(accumulation, "accumulation")),
            ("ratio", LimitRules.Finite(ratio, "ratio")),
            ("ledger", LimitRules.Value(ledger, "ledger")),
            ("policyReference", policyReference),
            ("classFloors", Maybe(classFloors, "classFloors")),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return SignedWithin(operatorIdentity, answer, when, postQuantum, "credential", "credential", "ledger");
    }

    /// <summary>Why an authorization does not hold; empty when it does.</summary>
    public static IReadOnlyList<string> VerifyOversightAuthorization(string authorization, string publicKey,
        double? expectedRatio = null, string? expectedStep = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.oversight.verifyAuthorization", postQuantumJson,
            ("authorization", LimitRules.Value(authorization, "authorization")),
            ("publicKey", publicKey),
            ("expectedRatio", LimitRules.Finite(expectedRatio, "expectedRatio")),
            ("expectedStep", expectedStep));
        return TextsMember(answer, "reasons");
    }

    /// <summary>The nonces the receipts carry, in order.</summary>
    public static IReadOnlyList<string> ReceiptNonces(IEnumerable<string> receipts)
    {
        JsonObject answer = Rule("pacing.oversight.receiptNonces",
            ("receipts", Records(receipts, "receipts")));
        return TextsMember(answer, "nonces");
    }
}
