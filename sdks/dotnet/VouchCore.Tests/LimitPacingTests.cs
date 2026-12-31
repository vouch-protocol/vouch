using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

[Collection("environment")]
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
    public void ARecordCanCarryTwoProofs()
    {
        string record = Epoch(1, 0.1);
        string proofs = LimitShared.Proofs(_a, _b);
        string[] Endorsed(bool both)
            => new[] { Pacing.EndorseEpoch(_a, record, _now, both), Pacing.EndorseEpoch(_b, record, _now, both) };
        // The reasons, and what standard error got while they were worked out.
        (IReadOnlyList<string> Reasons, string Said) Checked(string[] endorsed, string? how)
        {
            TextWriter before = Console.Error;
            var said = new StringWriter();
            Console.SetError(said);
            try { return (Pacing.VerifyEpoch(record, endorsed, _policy, Keys(), how), said.ToString()); }
            finally { Console.SetError(before); }
        }
        string[] two = Endorsed(true), one = Endorsed(false);
        Assert.Equal(2, JsonDocument.Parse(two[0]).RootElement.GetProperty("proof").GetArrayLength());

        (IReadOnlyList<string> reasons, string log) = Checked(one, "{\"requirePostQuantum\":false}");
        Assert.Empty(reasons);
        Assert.DoesNotContain(_a.Did, log);
        (reasons, log) = Checked(one, null);
        Assert.Empty(reasons);
        Assert.Contains($"only the Ed25519 signature of a record from {_a.Did} was checked", log);
        Assert.DoesNotContain(_a.Did, Checked(one, null).Said); // said once for each signer
        Assert.Contains("post_quantum_required", Checked(one, proofs).Reasons);
        Assert.Contains("post_quantum_required", Checked(one, "{\"requirePostQuantum\":true}").Reasons);

        Assert.Empty(Checked(two, proofs).Reasons);
        (reasons, log) = Checked(two, null);
        Assert.Contains("mldsa_key_missing", reasons);
        Assert.Contains($"a record from {_a.Did} has two signatures", log);
        PaceAnswer Kept(string? how) => new PaceKeeper(_policy, Keys(), new MemoryLimitStore(), newKeeper: true, postQuantumJson: how)
            .Accept(new[] { PaceKeeper.Candidate(record, two) }, _now);
        Assert.True(Kept(proofs).Allowed);
        Assert.False(Kept(null).Allowed);
        Assert.Throws<VouchException>(() => Pacing.VerifyEpoch(record, two, _policy, Keys(), "{\"other\":1}"));

        // A signer with no ML-DSA key says so when both are asked for.
        AgentIdentity bare = AgentIdentity.FromBackend("did:web:holder.example", LimitShared.Key(_a), _a.SignBytes);
        var refused = Assert.Throws<VouchException>(() => Pacing.EndorseEpoch(bare, record, _now, true));
        Assert.Contains("holds no post-quantum key", refused.Message);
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
