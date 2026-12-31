using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.disclosure rules: two sided disclosure rounds.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>The descriptor of a disclosure round, signed by the convenor.</summary>
    public static string OpenDisclosureRound(AgentIdentity convenor, string roundId, IEnumerable<string> participants,
        string schema, long closingIndex, long revealIndex, string predicate, string? mode = null,
        double? referenceValue = null, DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.disclosure.openRound",
            ("convenor", convenor.Did),
            ("roundId", roundId),
            ("participants", LimitRules.Texts(participants)),
            ("schema", LimitRules.Value(schema, "schema")),
            ("closingIndex", closingIndex),
            ("revealIndex", revealIndex),
            ("predicate", predicate),
            ("mode", mode),
            ("referenceValue", LimitRules.Finite(referenceValue, "referenceValue")),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(convenor, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>The digest of a round's descriptor.</summary>
    public static string DescriptorDigest(string descriptor)
    {
        JsonObject answer = Rule("pacing.disclosure.descriptorDigest",
            ("descriptor", LimitRules.Value(descriptor, "descriptor")));
        return TextMember(answer, "digest");
    }

    /// <summary>What a measurement commitment is made over.</summary>
    public static string MeasurementCommitmentPayload(string round, string participant, string descriptor, double value)
    {
        JsonObject answer = Rule("pacing.disclosure.commitmentPayload",
            ("round", round),
            ("participant", participant),
            ("descriptor", descriptor),
            ("value", LimitRules.Finite(value, "value")));
        return JsonMember(answer, "payload");
    }

    /// <summary>A commitment to a measurement, signed by the participant.</summary>
    public static string CommitMeasurement(AgentIdentity participant, string descriptor, double value, string blinding,
        long? logIndex = null, DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.disclosure.commitMeasurement",
            ("participant", participant.Did),
            ("descriptor", LimitRules.Value(descriptor, "descriptor")),
            ("value", LimitRules.Finite(value, "value")),
            ("blinding", blinding),
            ("logIndex", logIndex),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(participant, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>The reveal that opens a commitment, signed by the participant.</summary>
    public static string RevealMeasurement(AgentIdentity participant, string descriptor, double value, string blinding,
        long? logIndex = null, DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.disclosure.revealMeasurement",
            ("participant", participant.Did),
            ("descriptor", LimitRules.Value(descriptor, "descriptor")),
            ("value", LimitRules.Finite(value, "value")),
            ("blinding", blinding),
            ("logIndex", logIndex),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(participant, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>Whether a round has closed at a log size.</summary>
    public static bool DisclosureRoundClosed(string descriptor, long logSize)
    {
        JsonObject answer = Rule("pacing.disclosure.isClosed",
            ("descriptor", LimitRules.Value(descriptor, "descriptor")),
            ("logSize", logSize));
        return BoolMember(answer, "closed");
    }

    /// <summary>The state of a round from its commitments and reveals.</summary>
    public static string CollectDisclosureRound(string descriptor, IEnumerable<string> commitments,
        IEnumerable<string> reveals, IReadOnlyDictionary<string, string> participantPublicKeys,
        string convenorPublicKey, long? logSize = null, string? log = null, string? evidence = null,
        bool? allowAssertedOrdering = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.disclosure.collectRound", postQuantumJson,
            ("descriptor", LimitRules.Value(descriptor, "descriptor")),
            ("commitments", Records(commitments, "commitments")),
            ("reveals", Records(reveals, "reveals")),
            ("participantPublicKeys", LimitRules.Map(participantPublicKeys)),
            ("convenorPublicKey", convenorPublicKey),
            ("logSize", logSize),
            ("log", Maybe(log, "log")),
            ("evidence", Maybe(evidence, "evidence")),
            ("allowAssertedOrdering", allowAssertedOrdering));
        return Complete(answer, "roundId", "committed", "revealed", "states", "reasons", "ordering", "nonCommitters", "unrevealed", "disqualified");
    }

    /// <summary>The signed closure of a round, naming who did not commit.</summary>
    public static string DisclosureClosureRecord(AgentIdentity signer, string descriptor, string state, long logSize,
        DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.disclosure.closureRecord",
            ("signer", signer.Did),
            ("descriptor", LimitRules.Value(descriptor, "descriptor")),
            ("state", LimitRules.Value(state, "state")),
            ("logSize", logSize),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(signer, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>The comparison the descriptor fixed, over the revealed values.</summary>
    public static string EvaluateDisclosurePredicate(string descriptor, string state, double? threshold = null)
    {
        JsonObject answer = Rule("pacing.disclosure.evaluatePredicate",
            ("descriptor", LimitRules.Value(descriptor, "descriptor")),
            ("state", LimitRules.Value(state, "state")),
            ("threshold", LimitRules.Finite(threshold, "threshold")));
        return JsonMember(answer, "evaluation");
    }

    /// <summary>An absolute value from a difference to the reference.</summary>
    public static double AbsoluteFromOrdinal(string descriptor, double difference)
    {
        JsonObject answer = Rule("pacing.disclosure.absoluteFromOrdinal",
            ("descriptor", LimitRules.Value(descriptor, "descriptor")),
            ("difference", LimitRules.Finite(difference, "difference")));
        return NumberMember(answer, "value");
    }
}
