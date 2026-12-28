using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class LimitCensusTests
{
    private static JsonElement Vector(string part) => LimitShared.Vector("pacing").GetProperty(part);

    private static string[] Texts(JsonElement list) => list.EnumerateArray().Select(e => e.GetString()!).ToArray();

    private static string[] Records(JsonElement list) => list.EnumerateArray().Select(e => e.GetRawText()).ToArray();

    private static void Same(JsonElement one, CensusAnswer got)
    {
        Assert.Equal(Texts(one.GetProperty("reasons")), got.Reasons);
        JsonElement wanted = one.GetProperty("census");
        if (wanted.ValueKind == JsonValueKind.Null)
        {
            Assert.Null(got.Census);
            return;
        }
        Assert.NotNull(got.Census);
        Assert.Equal(wanted.GetProperty("operator").GetString(), got.Census!.Operator);
        Assert.Equal(wanted.GetProperty("root").GetString(), got.Census.Root);
        Assert.Equal(wanted.GetProperty("cardinality").GetInt64(), got.Census.Cardinality);
        Assert.Equal(Texts(wanted.GetProperty("deviceDids")), got.Census.DeviceDids);
        Assert.Equal(wanted.GetProperty("commitmentDigest").GetString(), got.Census.CommitmentDigest);
    }

    [Fact]
    public void TheSharedCensusCasesHold()
    {
        JsonElement census = Vector("census");
        Dictionary<string, string> keys = census.GetProperty("publicKeys").EnumerateObject()
            .ToDictionary(p => p.Name, p => p.Value.GetString()!);
        foreach (JsonElement one in census.GetProperty("build").EnumerateArray())
            Same(one, Pacing.BuildCensus(one.GetProperty("operator").GetString()!, Records(one.GetProperty("enrollments")), keys));
        foreach (JsonElement one in census.GetProperty("chain").EnumerateArray())
        {
            // The last census, built again from the records behind it and compared with the file's.
            JsonElement prior = one.GetProperty("prior");
            Census before = Pacing.BuildCensus(prior.GetProperty("operator").GetString()!,
                Records(census.GetProperty("build")[0].GetProperty("enrollments")), keys).Census!;
            Assert.Equal(prior.GetProperty("root").GetString(), before.Root);
            Same(one, Pacing.ChainCensus(before, one.GetProperty("period").GetString()!,
                Records(one.GetProperty("enrollments")), Records(one.GetProperty("decommissions")),
                Records(one.GetProperty("priorEnrollments")), keys));
            Assert.Equal(Texts(one.GetProperty("deviceDids")), Pacing.CensusDeviceDids(Records(one.GetProperty("enrollments"))));
        }
    }

    [Fact]
    public void SignedRecordsBuildAndChainACensus()
    {
        AgentIdentity owner = AgentIdentity.Create();
        var keys = new Dictionary<string, string> { [owner.Did] = LimitShared.Key(owner) };
        string record = Pacing.EnrollCensusDevice(owner, "did:web:gpu.example", "serial-1", "{\"quote\":\"q\"}");
        Census census = Pacing.BuildCensus(owner.Did, new[] { record }, keys).Census!;
        Assert.True(census.Contains("did:web:gpu.example"));
        string gone = Pacing.DecommissionCensusDevice(owner, "did:web:gpu.example", "2027-01", "retired", census.CommitmentDigest);
        CensusAnswer next = Pacing.ChainCensus(census, "2027-01", System.Array.Empty<string>(), new[] { gone }, new[] { record }, keys);
        Assert.Empty(next.Reasons);
        Assert.Equal(0, next.Census!.Cardinality);
    }

    [Fact]
    public void SealedAmountsMatchTheSharedCases()
    {
        JsonElement commit = Vector("commit");
        foreach (JsonElement one in commit.GetProperty("commit").EnumerateArray())
        {
            MagnitudeCommitment made = Pacing.CommitMagnitude(one.GetProperty("magnitude").GetInt64(), one.GetProperty("blinding").GetString());
            Assert.Equal(one.GetProperty("commitment").GetString(), made.Commitment);
            Assert.Equal(one.GetProperty("blinding").GetString(), made.Blinding);
        }
        foreach (JsonElement one in commit.GetProperty("refused").EnumerateArray())
            Assert.ThrowsAny<System.Exception>(() => Pacing.CommitMagnitude(one.GetProperty("magnitude").GetInt64(), one.GetProperty("blinding").GetString()));
        JsonElement sum = commit.GetProperty("aggregate");
        Assert.Equal(sum.GetProperty("commitment").GetString(), Pacing.AggregateCommitments(Texts(sum.GetProperty("commitments"))));
        Assert.Equal(sum.GetProperty("blinding").GetString(), Pacing.AggregateBlindings(Texts(sum.GetProperty("blindings"))));
        foreach (JsonElement one in commit.GetProperty("openings").EnumerateArray())
            Assert.Equal(one.GetProperty("valid").GetBoolean(), Pacing.VerifyOpening(one.GetProperty("commitment").GetString()!,
                one.GetProperty("magnitude").GetInt64(), one.GetProperty("blinding").GetString()!, one.GetProperty("recordCount").GetInt64()));
        MagnitudeCommitment fresh = Pacing.CommitMagnitude(7);
        Assert.True(Pacing.VerifyOpening(fresh.Commitment, 7, fresh.Blinding));
        Assert.False(Pacing.VerifyOpening(fresh.Commitment, 8, fresh.Blinding));
    }
}
