using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.dissent rules: sealed concerns and their release.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in the next release.
public static partial class Pacing
{
    /// <summary>A concern, ready to be sealed.</summary>
    public static string ConcernObject(string subjectDescriptor, string statement, string? evidenceAnchors = null,
        string? releaseConditions = null, DateTimeOffset? timeLock = null, long? corroborationThreshold = null,
        long? maxGapSeconds = null)
    {
        JsonObject answer = Rule("pacing.dissent.concernObject",
            ("subjectDescriptor", subjectDescriptor),
            ("statement", statement),
            ("evidenceAnchors", Maybe(evidenceAnchors, "evidenceAnchors")),
            ("releaseConditions", Maybe(releaseConditions, "releaseConditions")),
            ("timeLock", timeLock is null ? null : RuleTime(timeLock.Value)),
            ("corroborationThreshold", corroborationThreshold),
            ("maxGapSeconds", maxGapSeconds));
        return JsonMember(answer, "concern");
    }

    /// <summary>The tag that groups concerns about one subject.</summary>
    public static string SubjectTag(string subjectDescriptor, string registrySalt)
    {
        JsonObject answer = Rule("pacing.dissent.subjectTag",
            ("subjectDescriptor", subjectDescriptor),
            ("registrySalt", registrySalt));
        return TextMember(answer, "subjectTag");
    }

    /// <summary>Seal a concern to the escrow's key.</summary>
    public static string SealConcern(string concern, string escrowPublicKey)
    {
        JsonObject answer = Rule("pacing.dissent.sealConcern",
            ("concern", LimitRules.Value(concern, "concern")),
            ("escrowPublicKey", escrowPublicKey));
        return JsonMember(answer, "sealed");
    }

    /// <summary>Open a sealed concern.</summary>
    public static string UnsealConcern(string sealedConcern, string escrowPrivateKey)
    {
        JsonObject answer = Rule("pacing.dissent.unsealConcern",
            ("sealed", LimitRules.Value(sealedConcern, "sealed")),
            ("escrowPrivateKey", escrowPrivateKey));
        return JsonMember(answer, "concern");
    }

    /// <summary>A new escrow key pair.</summary>
    public static string EscrowKeypair()
    {
        JsonObject answer = Rule("pacing.dissent.escrowKeypair");
        return Complete(answer, "privateKey", "publicKey");
    }

    /// <summary>Seal a concern and make its registry entry. Keep the blinding secret.</summary>
    public static string RegisterConcern(string concern, string escrowPublicKey, string registrySalt,
        string? blinding = null)
    {
        JsonObject answer = Rule("pacing.dissent.registerConcern",
            ("concern", LimitRules.Value(concern, "concern")),
            ("escrowPublicKey", escrowPublicKey),
            ("registrySalt", registrySalt),
            ("blinding", blinding));
        return Complete(answer, "commitment", "sealed", "subjectTag", "blinding", "entryDigest");
    }

    /// <summary>How many distinct registrations carry one subject tag.</summary>
    public static long CorroborationCount(IEnumerable<string> entries, string tag, string? authors = null)
    {
        JsonObject answer = Rule("pacing.dissent.corroborationCount",
            ("entries", Records(entries, "entries")),
            ("tag", tag),
            ("authors", Maybe(authors, "authors")));
        return WholeMember(answer, "count");
    }

    /// <summary>A saved liveness chain checked, or a new one.</summary>
    public static string LivenessChain(string? commitment = null, DateTimeOffset? lastSeen = null,
        DateTimeOffset? now = null)
    {
        JsonObject answer = Rule("pacing.dissent.livenessChain",
            ("commitment", commitment),
            ("lastSeen", lastSeen is null ? null : RuleTime(lastSeen.Value)),
            ("now", RuleTime(now ?? DateTimeOffset.UtcNow)));
        return JsonMember(answer, "chain");
    }

    /// <summary>A sign of life: open the last commitment and make the next.</summary>
    public static string PulseLivenessChain(string chain, string secret, string nextSecret,
        DateTimeOffset? atTime = null, DateTimeOffset? now = null)
    {
        JsonObject answer = Rule("pacing.dissent.pulse",
            ("chain", LimitRules.Value(chain, "chain")),
            ("secret", secret),
            ("nextSecret", nextSecret),
            ("atTime", atTime is null ? null : RuleTime(atTime.Value)),
            ("now", RuleTime(now ?? DateTimeOffset.UtcNow)));
        return Complete(answer, "ok", "chain");
    }

    /// <summary>Whether the author has been silent for too long.</summary>
    public static bool LivenessLapsed(string chain, long maxGapSeconds, DateTimeOffset? atTime = null)
    {
        JsonObject answer = Rule("pacing.dissent.lapsed",
            ("chain", LimitRules.Value(chain, "chain")),
            ("maxGapSeconds", maxGapSeconds),
            ("atTime", RuleTime(atTime ?? DateTimeOffset.UtcNow)));
        return BoolMember(answer, "lapsed");
    }

    /// <summary>Which release conditions of a concern are met.</summary>
    public static string EvaluateConcernRelease(string concern, bool? authorReleased = null,
        bool? escrowQuorumReleased = null, IEnumerable<string>? registryEntries = null, string? tag = null,
        string? liveness = null, long? maxGapSeconds = null, DateTimeOffset? atTime = null,
        string? registryAuthors = null)
    {
        JsonObject answer = Rule("pacing.dissent.evaluateRelease",
            ("concern", LimitRules.Value(concern, "concern")),
            ("authorReleased", authorReleased),
            ("escrowQuorumReleased", escrowQuorumReleased),
            ("registryEntries", registryEntries is null ? null : Records(registryEntries, "registryEntries")),
            ("tag", tag),
            ("liveness", Maybe(liveness, "liveness")),
            ("maxGapSeconds", maxGapSeconds),
            ("atTime", RuleTime(atTime ?? DateTimeOffset.UtcNow)),
            ("registryAuthors", Maybe(registryAuthors, "registryAuthors")));
        return Complete(answer, "released", "conditionsMet");
    }

    /// <summary>Why a revealed concern is not the one registered; empty when it is.</summary>
    public static IReadOnlyList<string> VerifyConcernRelease(string revealedConcern, string blinding,
        string registrationEntry)
    {
        JsonObject answer = Rule("pacing.dissent.verifyRelease",
            ("revealedConcern", LimitRules.Value(revealedConcern, "revealedConcern")),
            ("blinding", blinding),
            ("registrationEntry", LimitRules.Value(registrationEntry, "registrationEntry")));
        return TextsMember(answer, "reasons");
    }
}
