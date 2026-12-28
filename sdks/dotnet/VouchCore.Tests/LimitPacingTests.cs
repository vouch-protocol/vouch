using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class LimitPacingTests
{
    private readonly DateTimeOffset _now = DateTimeOffset.Parse("2026-12-27T12:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
    private readonly AgentIdentity _a = AgentIdentity.Create();
    private readonly AgentIdentity _b = AgentIdentity.Create();
    private readonly QuorumPolicy _policy;

    public LimitPacingTests() => _policy = new QuorumPolicy(new[] { _a.Did, _b.Did }, 2);

    private Dictionary<string, string> Keys() => new() { [_a.Did] = LimitShared.Key(_a), [_b.Did] = LimitShared.Key(_b) };

    private string Epoch(long number, double rate)
        => Pacing.PaceEpoch(new NewPaceEpoch(number, rate) { EffectiveFrom = _now.AddSeconds(-60) });

    private string Signed(string record)
        => PaceKeeper.Candidate(record, new[] { Pacing.EndorseEpoch(_a, record, _now), Pacing.EndorseEpoch(_b, record, _now) });

    private static string Sorted(string json)
        => string.Join(";", JsonDocument.Parse(json).RootElement.EnumerateObject().Select(p => p.Name + "=" + p.Value.GetRawText()).Order());

    [Fact]
    public void TheKeeperKeepsTheStricterPaceAfterARestartAndRefusesAReplay()
    {
        string file = Path.Combine(LimitShared.Folder(), "pace.json");
        string slow = Signed(Epoch(1, 0.001));
        string strict = Signed(Epoch(2, 0.5));
        PaceAnswer taken = new PaceKeeper(_policy, Keys(), new FileLimitStore(file), newKeeper: true).Accept(new[] { strict }, _now);
        Assert.True(taken.Allowed, string.Join(",", taken.Reasons));
        Assert.True(taken.Changed);
        PaceAnswer replayed = new PaceKeeper(_policy, Keys(), new FileLimitStore(file), newKeeper: true).Accept(new[] { slow }, _now);
        Assert.False(replayed.Changed);
        Assert.Equal(Sorted(taken.StoredPace!), Sorted(replayed.StoredPace!));
        Assert.Equal(0.5, Pacing.EffectiveLambda(replayed.Pace, new LambdaOptions { At = _now }));
    }

    [Fact]
    public void AForgedEndorsementIsNotCounted()
    {
        string record = Epoch(3, 0.001);
        AgentIdentity mallory = AgentIdentity.Create();
        string forged = Pacing.EndorseEpoch(mallory, record, _now).Replace(mallory.Did, _b.Did);
        PaceAnswer answer = new PaceKeeper(_policy, Keys(), new MemoryLimitStore(), newKeeper: true)
            .Accept(new[] { PaceKeeper.Candidate(record, new[] { Pacing.EndorseEpoch(_a, record, _now), forged }) }, _now);
        Assert.False(answer.Allowed);
        Assert.Null(answer.Pace);
        Assert.Contains("invalid_endorsement", answer.Candidates[0]);
        Assert.NotEmpty(Pacing.VerifyEpoch(record, new[] { forged }, _policy, Keys()));
    }

    [Fact]
    public void AKeeperThatDoesNotSayWhereItStartsOrCannotReadIsRefused()
    {
        Assert.Equal(new[] { "floor_needed" },
            new PaceKeeper(_policy, Keys(), new MemoryLimitStore()).Accept(new[] { Signed(Epoch(1, 0.1)) }, _now).Reasons);
        Assert.False(new PaceKeeper(_policy, Keys(), new LimitShared.Down(), newKeeper: true)
            .Accept(new[] { Signed(Epoch(1, 0.1)) }, _now).Allowed);
    }

    [Fact]
    public void StandingFadesAndRemovesTheHighestClassesFirst()
    {
        double left = Pacing.EffectiveStanding(_now, 1.0, 0.1, _now.AddSeconds(10));
        Assert.InRange(left, 0.3, 0.4);
        Assert.True(Pacing.Permits(Pacing.ClassRoutine, 1.0));
        Assert.DoesNotContain(Pacing.ClassIrreversible, Pacing.PermittedClasses(left));
        Assert.Equal(double.PositiveInfinity, Pacing.HalfLifeSeconds(0));
        Assert.Null(Pacing.SelectEpoch(new[] { Epoch(1, 0.1) }, _now, floorEpoch: 2));
        Assert.Throws<ArgumentException>(() => Pacing.Permits(Pacing.ClassRoutine, double.NaN));
    }

    [Fact]
    public void OnlyTheExactWeightsAreAdmitted()
    {
        var weights = new Dictionary<string, byte[]> { ["layer"] = new byte[] { 1, 2, 3 } };
        const string envelope = """{"maxConsequenceClass":"routine"}""";
        string record = LoadAuth.LoadAuthorization(new NewLoadAuthorization(LoadAuth.IdentifierFor(weights), envelope, 0.0) { AnchoredAt = _now });
        string[] endorsed = { LoadAuth.EndorseAuthorization(_a, record), LoadAuth.EndorseAuthorization(_b, record) };
        LoadDecision ok = LoadAuth.CheckLoad(new LoadRequest(record, endorsed, _policy, Keys(), weights, "routine") { At = _now });
        Assert.True(ok.Admitted, string.Join(",", ok.Reasons));
        var other = new Dictionary<string, byte[]> { ["layer"] = new byte[] { 9 } };
        Assert.False(LoadAuth.CheckLoad(new LoadRequest(record, endorsed, _policy, Keys(), other, "routine") { At = _now }).Admitted);
        Assert.True(LoadAuth.IsAttenuation(LoadAuth.AttenuateEnvelope(envelope, 1.0), envelope));
        Assert.StartsWith("{", LoadAuth.RuntimeAttestation(_a, "secure-enclave", "{}"));
    }
}
