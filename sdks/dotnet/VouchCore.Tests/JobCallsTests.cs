using System;
using System.Linq;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// A helper under a job card in one line, one call signed under it in one line, and the guard's
/// matching check: <see cref="VouchAgent.Helper"/>, <see cref="VouchAgent.SignCall"/> and
/// <see cref="Guard.CheckCall"/>. Every rule is the core's (job.callIntent, job.readCall).
/// </summary>
[Collection("environment")]
public sealed class JobCallsTests : IDisposable
{
    private const string Body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"run_tests"}]}
        """;

    private readonly JobTesting.VouchDir _dir = new();

    public void Dispose() => _dir.Dispose();

    private sealed class Family
    {
        internal readonly AgentIdentity Owner = AgentIdentity.Create();
        internal readonly AgentIdentity Lead = AgentIdentity.Create();
        internal readonly MemoryJobStore Store = new();
        internal readonly string Card;
        internal readonly Guard Guard;

        internal Family()
        {
            Card = JobGuardTests.IssueCard(Owner, Lead.Did, Body, Store.StoreId);
            Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + Owner.Did + "\"]},"
                + "\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
            Guard = new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = Store });
        }

        internal AgentIdentity Helper(params string[] actions)
            => Lead.Helper(actions, new HelperOptions { ParentCredential = Card });
    }

    [Fact]
    public void TwentyHelpersSayARepeatedRefusalOnce()
    {
        var f = new Family();
        Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + f.Owner.Did + "\"]},"
            + "\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        // The default log, to standard error.
        var guard = new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, JobStore = f.Store });
        var said = new System.IO.StringWriter();
        System.IO.TextWriter before = Console.Error;
        Console.SetError(said);
        try
        {
            var helpers = new AgentIdentity[20];
            for (int i = 0; i < helpers.Length; i++) helpers[i] = f.Helper("crm_lookup");
            string? first = null;
            int allowed = 0;
            for (int i = 0; i < helpers.Length; i++)
            {
                string request = helpers[i].SignCall("crm_lookup", "{\"customer_id\":\"C" + i + "\"}");
                first ??= request;
                if (guard.CheckCall(request).Allowed) allowed++;
            }
            string[] Lines() => said.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            // Twenty helpers made in memory say nothing each.
            Assert.DoesNotContain("minted identity", said.ToString());
            // The card allows two customers; the other 18 refusals print five lines.
            Assert.Equal(2, allowed);
            Assert.Equal(5, Lines().Count(line => line.StartsWith("DENY   ", StringComparison.Ordinal)));
            // What the guard says on its own 10 seconds later.
            said.GetStringBuilder().Clear();
            guard.DenyLines!.Flush();
            Assert.Single(Lines());
            Assert.StartsWith("DENY x13  ", Lines()[0]);
            // Adversarial: another refusal (the first call again) is its own group, said in full.
            said.GetStringBuilder().Clear();
            Assert.False(guard.CheckCall(first!).Allowed);
            Assert.Single(Lines());
            Assert.StartsWith("DENY   ", Lines()[0]);
            // A Log of your own gets every line.
            var own = new System.Collections.Generic.List<string>();
            var mine = new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, JobStore = f.Store, Log = own.Add });
            for (int i = 0; i < helpers.Length; i++) mine.CheckCall(helpers[i].SignCall("crm_lookup", "{\"customer_id\":\"D" + i + "\"}"));
            Assert.Equal(20, own.Count);
        }
        finally
        {
            Console.SetError(before);
        }
    }

    [Fact]
    public void AHelperSignsACallAndTheGuardCountsItWithTheFamily()
    {
        var f = new Family();
        AgentIdentity helper = f.Helper("crm_lookup");
        string request = helper.SignCall("crm_lookup", """{"customer_id":"C1"}""");
        JsonObject read = JobTesting.Obj(request);
        Assert.Equal("crm_lookup", read["action"]!.GetValue<string>());
        Assert.Equal("C1", read["arguments"]!["customer_id"]!.GetValue<string>());
        Decision d = f.Guard.CheckCall(request);
        Assert.True(d.Allowed, d.Reason + " " + d.Detail);
        Assert.Equal("C1", d.Arguments.GetProperty("customer_id").GetString());
        // The same request again is a credential already used.
        Assert.Equal(GuardReason.AlreadyUsed, f.Guard.CheckCall(request).Reason);

        // A helper of the helper needs no card: it holds the chain.
        AgentIdentity grand = helper.Helper(new[] { "crm_lookup" });
        Assert.True(f.Guard.CheckCall(grand.SignCall("crm_lookup", """{"customer_id":"C2"}""")).Allowed);
        // The card's limit is the whole family's: a third customer is full.
        Decision full = f.Guard.CheckCall(helper.SignCall("crm_lookup", """{"customer_id":"C3"}"""));
        Assert.False(full.Allowed);
        Assert.Equal("job_full", full.Code);
        // Sign with the held chain works too.
        Assert.True(f.Guard.CheckCall(helper.SignCall("crm_lookup", """{"customer_id":"C1"}""")).Allowed);
    }

    [Fact]
    public void ATamperedArgumentIsRefused()
    {
        var f = new Family();
        string request = f.Helper("crm_lookup").SignCall("crm_lookup", """{"customer_id":"C1"}""");
        Decision d = f.Guard.CheckCall(request.Replace("\"C1\"", "\"C9\""));
        Assert.False(d.Allowed);
        Assert.Equal(GuardReason.Mismatch, d.Reason);
        Assert.Equal("intent.resource does not match these arguments", d.Detail);
        Assert.NotNull(d.Help);
        // Another action than the one signed is refused too.
        Assert.False(f.Guard.CheckCall(request.Replace("\"action\":\"crm_lookup\"", "\"action\":\"run_tests\"")).Allowed);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[1]")]
    [InlineData("{\"action\":\"crm_lookup\"}")]
    [InlineData("{\"action\":\"crm_lookup\",\"arguments\":{},\"credential\":7}")]
    [InlineData("{\"action\":\"crm_lookup\",\"arguments\":{},\"credential\":{},\"extra\":1}")]
    [InlineData("{\"action\":\"crm_lookup\",\"arguments\":[],\"credential\":{}}")]
    [InlineData("{\"action\":\"crm_lookup\",\"action\":\"x\",\"arguments\":{},\"credential\":{}}")]
    public void AGarbageRequestIsRefusedAndNothingThrows(string? request)
    {
        var f = new Family();
        Decision d = f.Guard.CheckCall(request);
        Assert.False(d.Allowed);
        Assert.NotNull(d.Reason);
        Assert.NotNull(d.Help);
    }

    [Fact]
    public void ARequestNestedTooDeeplyOrWithExtraMembersIsRefused()
    {
        var f = new Family();
        string deep = new string('[', 5000) + new string(']', 5000);
        Assert.False(f.Guard.CheckCall("{\"action\":\"a\",\"arguments\":{\"x\":" + deep + "},\"credential\":{}}").Allowed);
        string request = f.Helper("crm_lookup").SignCall("crm_lookup", """{"customer_id":"C1"}""");
        JsonObject more = JobTesting.Obj(request);
        more["note"] = "hi";
        Decision d = f.Guard.CheckCall(more.ToJsonString());
        Assert.Equal("a signed call holds a tool name, its arguments and a credential, and nothing else", d.Detail);
    }

    [Fact]
    public void AHelperWiderThanItsGrantAndCallsOffTheCardAreRefused()
    {
        var f = new Family();
        AgentIdentity helper = f.Helper("crm_lookup");
        Assert.Throws<VouchException>(() => helper.Helper(new[] { "run_tests" }));
        Assert.Throws<VouchException>(() => helper.Helper(Array.Empty<string>()));
        Assert.Throws<VouchException>(() => helper.Helper(new[] { "" }));
        var off = Assert.Throws<VouchException>(() => helper.SignCall("send_email", "{}"));
        Assert.StartsWith("cannot sign 'send_email': ", off.Message);
        var notGranted = Assert.Throws<VouchException>(() => helper.SignCall("run_tests", "{}"));
        Assert.Contains("does not give it 'run_tests'", notGranted.Message);
        Assert.Throws<VouchException>(() => helper.SignCall("crm_lookup", """{"customer_id":"C1"}""",
            new SignCallOptions { Target = "prod" }));
        Assert.Throws<ArgumentException>(() => helper.SignCall("crm_lookup", "[1]"));
        // No card held: an agent never given one, and the owner.
        AgentIdentity bare = AgentIdentity.Create();
        var none = Assert.Throws<VouchException>(() => bare.SignCall("crm_lookup", "{}"));
        Assert.Contains("holds no job card", none.Message);
        Assert.Throws<VouchException>(() => f.Owner.Helper(new[] { "crm_lookup" }));
        Assert.Throws<VouchException>(() => bare.SignCall("crm_lookup", "{}", new SignCallOptions { ParentCredential = "not json" }));
        // Another agent cannot use the lead's card.
        AgentIdentity stranger = AgentIdentity.Create();
        Assert.Throws<VouchException>(() => stranger.Helper(new[] { "crm_lookup" }, new HelperOptions { ParentCredential = f.Card }));
    }

    [Fact]
    public void TheLeadKeepsTheCardItWasGivenOnce()
    {
        var f = new Family();
        f.Helper("crm_lookup");
        // No card argument from now on: the lead remembers it.
        AgentIdentity second = f.Lead.Helper(new[] { "crm_lookup" });
        Decision d = f.Guard.CheckCall(second.SignCall("crm_lookup", """{"customer_id":"C1"}"""));
        Assert.True(d.Allowed, d.Reason + " " + d.Detail);
        Assert.True(f.Guard.CheckCall(f.Lead.SignCall("crm_lookup", """{"customer_id":"C2"}""")).Allowed);
        // A chain it already holds is kept: another card given for one call does not replace it.
        string other = JobGuardTests.IssueCard(f.Owner, f.Lead.Did, Body, f.Store.StoreId);
        string otherId = Resource(other);
        string once = f.Lead.SignCall("crm_lookup", """{"customer_id":"C1"}""", new SignCallOptions { ParentCredential = other });
        Assert.StartsWith(otherId + "/", Resource(JobTesting.Obj(once)["credential"]!.ToJsonString()));
        Assert.StartsWith(Resource(f.Card) + "/",
            Resource(JobTesting.Obj(f.Lead.SignCall("crm_lookup", """{"customer_id":"C1"}"""))["credential"]!.ToJsonString()));
        // SignCall with a card keeps it too.
        var g = new Family();
        Assert.True(g.Guard.CheckCall(g.Lead.SignCall("crm_lookup", """{"customer_id":"C1"}""",
            new SignCallOptions { ParentCredential = g.Card })).Allowed);
        Assert.True(g.Guard.CheckCall(g.Lead.SignCall("crm_lookup", """{"customer_id":"C2"}""")).Allowed);
    }

    [Fact]
    public void AHelperUnderAGrantThatIsNotAJobCardIsRefusedAndNotKept()
    {
        var f = new Family();
        string plain = f.Owner.Delegate(f.Lead.Did, "crm_lookup", "acme-dev", "customers");
        var e = Assert.Throws<VouchException>(() => f.Lead.Helper(new[] { "crm_lookup" }, new HelperOptions { ParentCredential = plain }));
        Assert.Equal("this agent holds no job card: the first grant of its chain is not one. "
            + "A helper is made under a job card (vouch job, or owner.JobCard(...))", e.Message);
        Assert.Throws<VouchException>(() => f.Lead.SignCall("crm_lookup", "{}", new SignCallOptions { ParentCredential = plain }));
        // Neither refusal left the grant behind.
        Assert.Contains("holds no job card", Assert.Throws<VouchException>(() => f.Lead.SignCall("crm_lookup", "{}")).Message);
    }

    [Fact]
    public void WhatCameWithTheCallReachesTheCheck()
    {
        var f = new Family();
        AgentIdentity vitals = AgentIdentity.Create();
        Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + f.Owner.Did + "\"]},"
            + "\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}],"
            + "\"freshness\":{\"tiers\":{\"routine\":{\"requireSession\":true}}},\"heartbeat\":{\"vitals\":[\"" + vitals.Did + "\"],\"quorum\":1}}");
        var guard = new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = f.Store });
        AgentIdentity helper = f.Helper("crm_lookup");
        Decision none = guard.CheckCall(helper.SignCall("crm_lookup", """{"customer_id":"C1"}"""));
        Assert.False(none.Allowed);
        Assert.Equal(GuardReason.NoSession, none.Reason);
        Assert.Equal("no live pass came with the call", none.Detail);
        // A pass that came is checked: this one is no pass the vitals service signed.
        Decision given = guard.CheckCall(helper.SignCall("crm_lookup", """{"customer_id":"C2"}"""),
            new CheckCallOptions { LivePass = """{"type":"VouchLivePass"}""" });
        Assert.False(given.Allowed);
        Assert.Equal(GuardReason.NoSession, given.Reason);
        Assert.NotNull(given.Detail);
        Assert.NotEqual("no live pass came with the call", given.Detail);
        // Another target than the card's is refused.
        Assert.False(f.Guard.CheckCall(helper.SignCall("crm_lookup", """{"customer_id":"C1"}"""),
            new CheckCallOptions { Target = "prod" }).Allowed);
    }

    // The resource a credential (or a card) names.
    private static string Resource(string credential)
        => JobTesting.Text(JobTesting.Obj(credential)["credentialSubject"]!["intent"]!["resource"]);

    [Fact]
    public void AReplicaIsAnIdentityThatWorksUnderTheCard()
    {
        var f = new Family();
        AgentIdentity helper = f.Helper("crm_lookup");
        string resource = JobTesting.Text(JobTesting.Obj(f.Card)["credentialSubject"]!["intent"]!["resource"]);
        (AgentIdentity copy, string grant) = helper.IssueReplica("crm_lookup", "acme-dev", resource);
        Assert.IsType<AgentIdentity>(copy);
        // Under a held chain the grant is the whole chain, root first.
        JsonArray chain = JsonNode.Parse(grant)!.AsArray();
        Assert.Equal(3, chain.Count);
        Assert.Equal(copy.Did, chain[2]!["credentialSubject"]!["intent"]!["delegatee"]!.GetValue<string>());
        Decision d = f.Guard.CheckCall(copy.SignCall("crm_lookup", """{"customer_id":"C1"}"""));
        Assert.True(d.Allowed, d.Reason + " " + d.Detail);
        // Under a card a copy may make a helper, never another copy.
        AgentIdentity under = copy.Helper(new[] { "crm_lookup" });
        Assert.True(f.Guard.CheckCall(under.SignCall("crm_lookup", """{"customer_id":"C2"}""")).Allowed);
        Assert.Throws<VouchException>(() => copy.IssueReplica("crm_lookup", "acme-dev", resource));
        Assert.Throws<VouchException>(() => under.IssueReplica("crm_lookup", "acme-dev", resource));
    }
}
