using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>A server and an agent, with real keys and the real core: what a developer writes, and what an attacker tries.</summary>
public class GuardJourneyTests
{
    private readonly AgentIdentity _agent = AgentIdentity.Create();
    private readonly AgentIdentity _stranger = AgentIdentity.Create();

    private Rules Rules => new Rules(target: "crm", issuers: _agent.Did, sections: PinnedKeys.Sections(_agent))
        .Allow("read_customer", resource: "customers/**", id: "read")
        .Allow("add_note", resource: "**");

    private Guard Gate(Rules? rules = null, Func<DateTimeOffset>? clock = null)
        => new(rules ?? Rules, new GuardOptions { ReplayStore = new MemoryReplayStore(), Clock = clock, Log = _ => { } });

    private static readonly Call Seven = new("read_customer", "customers/7");

    [Fact]
    public async Task ASignedCallRunsOnce()
    {
        Guard gate = Gate();
        string credential = _agent.Sign("read_customer", "crm", "customers/7");
        Decision d = gate.Check(credential, Seven);
        Assert.True(d.Allowed, d.Reason + ": " + d.Detail);
        Assert.Equal((_agent.Did, "read", "routine"), (d.Issuer, d.RuleId, d.Tier));
        Assert.Equal(_agent.Did, d.Passport.GetProperty("issuer").GetString());
        d = gate.Check(credential, Seven);
        Assert.Equal(GuardReason.AlreadyUsed, d.Reason);
        Assert.False(string.IsNullOrEmpty(d.Help));

        Assert.Equal("Ann", gate.Run(_agent.Sign("read_customer", "crm", "customers/7"), Seven, () => "Ann"));
        Assert.Equal("Ann", await gate.RunAsync(_agent.Sign("read_customer", "crm", "customers/7"), Seven, () => Task.FromResult("Ann")));
        var e = Assert.Throws<RefusedException>(() => gate.Run(credential, Seven, () => "Ann"));
        Assert.Equal(GuardReason.AlreadyUsed, e.Reason);
    }

    [Fact]
    public void WhatIsNotThisCallFromThisAgentIsRefused()
    {
        Guard gate = Gate();
        string good = _agent.Sign("read_customer", "crm", "customers/7");
        void Refused(string reason, string? credential, Call call)
        {
            Decision d = gate.Check(credential, call);
            Assert.False(d.Allowed);
            Assert.Equal(reason, d.Reason);
        }
        Refused(GuardReason.NoCredential, null, Seven);
        Refused(GuardReason.NoCredential, "", Seven);
        Refused(GuardReason.NotReadable, "not JSON", Seven);
        Refused(GuardReason.NotReadable, good + "\0", Seven);
        Refused(GuardReason.UntrustedIssuer, _stranger.Sign("read_customer", "crm", "customers/7"), Seven);
        Refused(GuardReason.Mismatch, good, Seven with { Resource = "customers/8" });
        Refused(GuardReason.Mismatch, good, Seven with { Action = "add_note" });
        Refused(GuardReason.Mismatch, good, Seven with { Target = "billing" });
        Refused(GuardReason.Mismatch, good, Seven with { Target = "" });
        Refused(GuardReason.Mismatch, good, Seven with { Amount = 5 });
        Refused(GuardReason.Mismatch, good, Seven with { Amount = double.NaN });
        Refused(GuardReason.NoMatchingRule, _agent.Sign("delete_customer", "crm", "customers/7"), new Call("delete_customer", "customers/7"));
        Refused(GuardReason.ResourceOutsideScope, _agent.Sign("read_customer", "crm", "salaries/7"), new Call("read_customer", "salaries/7"));

        // A changed word, a changed signature, and the name of the agent on a stranger's signature.
        JsonObject changed = JsonNode.Parse(_agent.Sign("read_customer", "crm", "customers/8"))!.AsObject();
        changed["credentialSubject"]!["intent"]!["resource"] = "customers/7";
        Refused(GuardReason.DidNotVerify, changed.ToJsonString(), Seven);
        changed = JsonNode.Parse(good)!.AsObject();
        // Each proof of the set, Ed25519 and ML-DSA, changed in turn.
        for (int at = 0; at < 2; at++)
        {
            changed = JsonNode.Parse(good)!.AsObject();
            JsonNode one = changed["proof"]![at]!;
            string proof = one["proofValue"]!.GetValue<string>();
            one["proofValue"] = proof[..^1] + (proof[^1] == '2' ? '3' : '2');
            Refused(GuardReason.DidNotVerify, changed.ToJsonString(), Seven);
        }
        changed = JsonNode.Parse(_stranger.Sign("read_customer", "crm", "customers/7"))!.AsObject();
        changed["issuer"] = _agent.Did;
        Refused(GuardReason.DidNotVerify, changed.ToJsonString(), Seven);

        // None of it used the good one up.
        Assert.True(gate.Check(good, Seven).Allowed);
    }

    [Fact]
    public void ACredentialThatEndedIsRefused()
    {
        string credential = _agent.Sign("read_customer", "crm", "customers/7", validSeconds: 60);
        Assert.Equal(GuardReason.DidNotVerify, Gate(clock: () => DateTimeOffset.UtcNow.AddMinutes(5)).Check(credential, Seven).Reason);
        Assert.Equal(GuardReason.DidNotVerify, Gate(clock: () => DateTimeOffset.UtcNow.AddMinutes(-5)).Check(credential, Seven).Reason);
        Assert.True(Gate().Check(credential, Seven).Allowed);
    }

    [Fact]
    public async Task ManyCallsAtOnceGetOneYes()
    {
        Guard gate = Gate();
        string credential = _agent.Sign("read_customer", "crm", "customers/7");
        Decision[] decisions = await Task.WhenAll(Enumerable.Range(0, 100).Select(_ => Task.Run(() => gate.Check(credential, Seven))));
        Assert.Single(decisions, d => d.Allowed);
    }

    private static string Params(string name, string arguments, string? credential)
        => $"{{\"name\":\"{name}\",\"arguments\":{arguments}" + (credential is null ? "}" : ",\"_meta\":{\"com.vouch-protocol/credential\":" + JsonValue.Create(credential).ToJsonString() + "}}");

    [Fact]
    public void AToolCallIsCheckedAndRunsWithWhatWasChecked()
    {
        Guard gate = Gate();
        string Signed(string resource, string action = "read_customer") => _agent.Sign(action, "crm", resource);
        Decision d = gate.CheckToolCall(Params("read_customer", "{\"id\":7}", Signed("customers/7")), resource: "customers/{id}", inputSchema: "{\"properties\":{\"id\":{},\"limit\":{\"default\":5}}}");
        Assert.True(d.Allowed, d.Reason + ": " + d.Detail);
        Assert.Equal((7, 5), (d.Arguments.GetProperty("id").GetInt32(), d.Arguments.GetProperty("limit").GetInt32()));

        // Without a template the credential is for exactly these arguments.
        Assert.True(gate.CheckToolCall(Params("add_note", "{\"text\":\"hi\",\"id\":7}", Signed("{\"id\":7,\"text\":\"hi\"}", "add_note"))).Allowed);
        Assert.Equal(GuardReason.Mismatch, gate.CheckToolCall(Params("add_note", "{\"text\":\"bye\",\"id\":7}", Signed("{\"id\":7,\"text\":\"hi\"}", "add_note"))).Reason);

        Assert.Equal(GuardReason.NoCredential, gate.CheckToolCall(Params("read_customer", "{\"id\":7}", null), resource: "customers/{id}").Reason);
        Assert.Equal(GuardReason.Mismatch, gate.CheckToolCall(Params("read_customer", "{\"id\":8}", Signed("customers/7")), resource: "customers/{id}").Reason);
        Assert.Equal(GuardReason.Mismatch, gate.CheckToolCall(Params("read_customer", "{\"id\":\"../7\"}", Signed("customers/../7")), resource: "customers/{id}").Reason);
        Assert.Equal(GuardReason.Mismatch, gate.CheckToolCall(Params("read_customer", "{\"id\":7}", Signed("customers/7")), resource: "customers/{id}", amount: "cost").Reason);
        // A name written twice is one thing to one reader and another to the next.
        Assert.False(gate.CheckToolCall(Params("read_customer", "{\"id\":8,\"id\":7}", Signed("customers/7")), resource: "customers/{id}").Allowed);
        Assert.False(gate.CheckToolCall(Params("read_customer", "{\"id\":7}", Signed("customers/7")).Replace("{\"name\"", "{\"name\":\"delete\",\"name\""), resource: "customers/{id}").Allowed);
        // So is a name that is the same but for its letter case, when the check uses it.
        Assert.False(gate.CheckToolCall(Params("read_customer", "{\"id\":7,\"ID\":8}", Signed("customers/7")), resource: "customers/{id}").Allowed);
        Assert.False(gate.CheckToolCall(Params("read_customer", "{\"id\":7}", Signed("customers/7")).Replace("{\"name\"", "{\"Name\":\"delete\",\"name\""), resource: "customers/{id}").Allowed);
        foreach (string bad in new[] { "", "null", "[]", "{}", "{\"name\":7}", "{\"name\":\"read_customer\",\"arguments\":[]}" })
            Assert.False(gate.CheckToolCall(bad).Allowed, bad);
    }

    [Fact]
    public void TheSchemaOfAToolSaysWhatItReads()
    {
        Guard gate = Gate();
        const string schema = "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\",\"default\":5}}}";
        string Signed(string resource) => _agent.Sign("read_customer", "crm", resource);
        Decision d = gate.CheckToolCall(Params("read_customer", "{\"id\":7}", Signed("customers/7")), resource: "customers/{id}", inputSchema: schema);
        Assert.True(d.Allowed, d.Reason + ": " + d.Detail);
        Assert.Equal(5, d.Arguments.GetProperty("limit").GetInt32());

        // An argument the tool does not have says nothing about what the call does.
        Assert.Equal(GuardReason.Mismatch, gate.CheckToolCall(Params("read_customer", "{\"id\":7,\"to\":7}", Signed("customers/7")), resource: "customers/{to}", inputSchema: schema).Reason);
        // A tool with an argument named credential of its own never gets the one of the call mixed up with it.
        d = gate.CheckToolCall(Params("read_customer", "{\"id\":7,\"credential\":\"mine\"}", Signed("customers/7")), resource: "customers/{id}", inputSchema: schema.Replace("\"limit\"", "\"credential\""));
        Assert.False(d.Allowed);
        Assert.Equal(GuardReason.NotProtected, d.Reason);
        Assert.StartsWith("the tool has a `credential` argument of its own", d.Detail);

        // The later round of a call needs a credential of its own.
        string later = Params("read_customer", "{\"id\":7}", Signed("customers/7")).Replace("{\"name\"", "{\"requestState\":\"s\",\"name\"");
        d = gate.CheckToolCall(later, resource: "customers/{id}", inputSchema: schema);
        Assert.True(d.Allowed, d.Reason + ": " + d.Detail);
        d = gate.CheckToolCall(later, resource: "customers/{id}", inputSchema: schema);
        Assert.Equal((GuardReason.AlreadyUsed, "each round of a call needs a new credential"), (d.Reason, d.Detail));
        d = gate.CheckToolCall("{\"requestState\":\"s\",\"name\":\"read_customer\",\"arguments\":{\"id\":7}}", resource: "customers/{id}");
        Assert.Equal((GuardReason.NoCredential, "each round of a call needs a new credential"), (d.Reason, d.Detail));
    }

    [Fact]
    public void APolicyReachedThroughALinkFindsTheListBesideIt()
    {
        if (OperatingSystem.IsWindows()) return;
        using var folder = new Folder();
        Directory.CreateDirectory(Path.Combine(folder.Root, "real/release"));
        Directory.CreateSymbolicLink(Path.Combine(folder.Root, "current"), "real/release");
        folder.Put("real/shared/vouch-policy.json", Rules.ToJson());
        folder.Put("real/shared/vouch-revoked.json", "{\"version\":1,\"revoked\":[{\"did\":\"" + _agent.Did + "\"}]}");
        var gate = new Guard(Policy.Load(folder.Root + "/current/../shared/vouch-policy.json"), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { } });
        Assert.Equal(GuardReason.Revoked, gate.Check(_agent.Sign("read_customer", "crm", "customers/7"), Seven).Reason);
    }

    [Fact]
    public void AUsedCredentialThatEndsDuringTheCheckGetsNoSecondYes()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var store = new MemoryReplayStore();
        TimeSpan late = TimeSpan.Zero;
        var slow = new ForgetfulStore((key, ends) => { now += late; return store.CheckAndMark(key, ends, now); });
        var gate = new Guard(Rules, new GuardOptions { ReplayStore = slow, Clock = () => now, Log = _ => { } });
        string credential = _agent.Sign("read_customer", "crm", "customers/7", validSeconds: 60);
        Assert.True(gate.Check(credential, Seven).Allowed);
        late = TimeSpan.FromMinutes(10); // the store answers when the credential has long ended
        Assert.False(gate.Check(credential, Seven).Allowed);
    }

    [Fact]
    public void RulesInCodeAreThePolicyFile()
    {
        using var folder = new Folder();
        string file = folder.Put("vouch-policy.json", Rules.ToJson());
        var gate = new Guard(Policy.Load(file), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { } });
        string credential = _agent.Sign("read_customer", "crm", "customers/7");
        Assert.True(gate.Check(credential, Seven).Allowed);

        // The list of revoked agents beside it counts from the next call on.
        folder.Put("vouch-revoked.json", "{\"version\":1,\"revoked\":[{\"did\":\"" + _agent.Did + "\"}]}");
        Assert.Equal(GuardReason.Revoked, gate.Check(_agent.Sign("read_customer", "crm", "customers/7"), Seven).Reason);
        folder.Put("vouch-revoked.json", "damaged");
        Assert.Equal(GuardReason.StatusUnavailable, gate.Check(_agent.Sign("read_customer", "crm", "customers/7"), Seven).Reason);
        Assert.Throws<PolicyException>(() => new Guard(Policy.Load(file), new GuardOptions { Log = _ => { } }));
    }

    [Fact]
    public void NothingIsAllowedByDefault()
    {
        Assert.Throws<PolicyException>(() => Gate(new Rules()));
        Assert.Throws<PolicyException>(() => Gate(new Rules(target: "crm", issuers: _agent.Did)));
        Assert.Throws<PolicyException>(() => Gate(new Rules(target: "crm").Allow("read_customer", "customers/**")));
        Assert.Throws<PolicyException>(() => Gate(new Rules(target: "crm", trustedRoot: Array.Empty<string>()).Allow("read_customer", "customers/**")));
        Policy policy = Rules.ToPolicy();
        Assert.Equal("crm", policy.Target);
        Assert.Equal(new RuleDecision(true, "allowed", "read", null), policy.CheckRules(_agent.Did, "read_customer", "crm", "customers/7"));
        Assert.Equal(GuardReason.ResourceOutsideScope, policy.CheckRules(_agent.Did, "read_customer", "crm", "x").Reason);
        Assert.False(new Rules().ToPolicy().CheckRules(_agent.Did, "read_customer", "crm", "customers/7").Allow);
    }

    [Fact]
    public void AMistakeInARuleSaysWhereItIs()
    {
        var e = Assert.Throws<PolicyException>(() => Rules.Allow("send", ""));
        Assert.StartsWith("<rules>: /rules/", e.Message);
        Assert.Contains("/resource: ", e.Message);
        Assert.Throws<PolicyException>(() => Rules.Allow("send", "m/**", tier: "huge"));
        Assert.Throws<PolicyException>(() => new Rules(sections: new JsonObject { ["trusts"] = new JsonObject() }));
        Assert.Throws<PolicyException>(() => new Rules(trustedRoot: "not a DID"));
        e = Assert.Throws<PolicyException>(() => Policy.FromJson("{\"version\":1,\"version\":1,\"credential\":{\"maxLifetime\":3600}}"));
        Assert.StartsWith("<json>: ", e.Message);
        Assert.Throws<PolicyException>(() => Policy.FromJson(""));
        Assert.ThrowsAny<Exception>(() => Policy.FromJson("{\"version\":1,\"target\":\"\ud800\"}"));
    }

    [Fact]
    public void APartOfTheResourceCanBeLeftOut()
    {
        Guard gate = Gate(new Rules(target: "crm", issuers: new List<string> { _agent.Did }, sections: PinnedKeys.Sections(_agent)).Allow("read_customer", "customers/**", except: new[] { "customers/vip/**" }));
        Assert.True(gate.Check(_agent.Sign("read_customer", "crm", "customers/7"), Seven).Allowed);
        Assert.False(gate.Check(_agent.Sign("read_customer", "crm", "customers/vip/1"), new Call("read_customer", "customers/vip/1")).Allowed);
    }
}

[CollectionDefinition("environment", DisableParallelization = true)]
public class EnvironmentCollection
{
}

/// <summary>Where the policy file is looked for. These change the process, so nothing else runs beside them.</summary>
[Collection("environment")]
public class PolicyPlaceTests
{
    [Fact]
    public void AFileThatIsNamedWinsAndIsNeverSkipped()
    {
        using var folder = new Folder();
        string before = Environment.CurrentDirectory;
        string? named = Environment.GetEnvironmentVariable("VOUCH_POLICY"), store = Environment.GetEnvironmentVariable("VOUCH_REPLAY_STORE");
        static string Document(string target) => "{\"version\":1,\"target\":\"" + target + "\"}";
        try
        {
            Environment.CurrentDirectory = folder.Root;
            Environment.SetEnvironmentVariable("VOUCH_POLICY", null);
            Environment.SetEnvironmentVariable("VOUCH_REPLAY_STORE", null);
            Assert.StartsWith("no policy file:", Assert.Throws<PolicyException>(() => Policy.Load()).Message);
            folder.Put("vouch-policy.json", Document("here"));
            folder.Put("other.json", Document("other"));
            Assert.Equal(("here", "vouch-policy.json"), (Policy.Load().Target, Policy.Load().Source));
            Environment.SetEnvironmentVariable("VOUCH_POLICY", "  other.json ");
            Assert.Equal("other", Policy.Load().Target);
            Assert.Equal("here", Policy.Load("vouch-policy.json").Target);
            Environment.SetEnvironmentVariable("VOUCH_POLICY", "gone.json");
            Assert.StartsWith("gone.json: there is no such file.", Assert.Throws<PolicyException>(() => Policy.Load()).Message);

            // The same place from a path that starts at the working folder, and goes up after a link.
            Directory.CreateDirectory(Path.Combine(folder.Root, "real/release"));
            if (!OperatingSystem.IsWindows())
            {
                Directory.CreateSymbolicLink(Path.Combine(folder.Root, "current"), "real/release");
                folder.Put("real/shared/vouch-policy.json", Document("shared"));
                string list = folder.Put("real/shared/vouch-revoked.json", "{\"version\":1,\"revoked\":[]}");
                Environment.SetEnvironmentVariable("VOUCH_POLICY", "current/../shared/vouch-policy.json");
                Assert.Equal(list, RevokedList.Of(Policy.Load(), _ => { })!.FilePath);
            }

            Environment.SetEnvironmentVariable("VOUCH_REPLAY_STORE", "redis://:secret@host");
            Assert.True(Policy.Load("vouch-policy.json").SharesReplayStore);
            Environment.SetEnvironmentVariable("VOUCH_REPLAY_STORE", "secret");
            Assert.DoesNotContain("secret", Assert.Throws<PolicyException>(() => Policy.Load("vouch-policy.json")).Message);
        }
        finally
        {
            Environment.CurrentDirectory = before;
            Environment.SetEnvironmentVariable("VOUCH_POLICY", named);
            Environment.SetEnvironmentVariable("VOUCH_REPLAY_STORE", store);
        }
    }
}
