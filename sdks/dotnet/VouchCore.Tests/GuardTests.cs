using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>A core that says what a test tells it to say, and keeps what it was asked.</summary>
internal sealed class FakeCore
{
    private readonly Func<JsonObject, string> _step;

    internal FakeCore(Func<JsonObject, string> step) => _step = step;

    internal FakeCore(params string[] replies)
    {
        var left = new Queue<string>(replies);
        _step = _ => left.Dequeue();
    }

    internal string Start { get; init; } = """{"errors":[]}""";

    internal string ToolCall { get; init; } = """{"credential":"c","call":{"action":"read","resource":"r/1"},"arguments":{"id":1}}""";

    internal List<JsonObject> Asked { get; } = new();

    internal string Answer(byte[] request)
    {
        Assert.Equal(0, request[^1]);
        Assert.Equal(request.Length - 1, Array.IndexOf(request, (byte)0));
        JsonObject asked = JsonNode.Parse(Encoding.UTF8.GetString(request, 0, request.Length - 1))!.AsObject();
        lock (Asked) Asked.Add(asked);
        return asked["fn"]!.GetValue<string>() switch { "start" => Start, "toolCall" => ToolCall, _ => _step(asked) };
    }

    internal const string Yes = """{"allowed":true,"reason":null,"issuer":"did:web:a.example","ruleId":"r","tier":"routine","log":"ALLOW  a","passport":{"issuer":"did:web:a.example"}}""";

    internal static string No(string reason) => $$"""{"allowed":false,"reason":"{{reason}}","detail":null,"help":"do this","log":"DENY   a"}""";

    internal static string Done(string decision) => $$"""{"next":"done","seen":{},"decision":{{decision}} }""";

    internal static string Mark(string key = "k") =>
        $$"""{"next":"mark","seen":{},"replay":{"key":"{{key}}","expiresAt":4102444800},"ifFirst":{{Yes}},"ifUsed":{{No("credential already used")}},"ifFailed":{{No("credential did not verify")}} }""";

    internal static Policy PolicyOf(string store = "memory", string budget = "20s") => Policy.Read("<test>", null, w => w.WriteNull("document"), false,
        _ => $$"""{"policy":{"target":"crm","network":{"replayStore":"{{store}}","fetchBudget":"{{budget}}"},"checks":{ } },"text":"{\"a\":\"é\"}","errors":[]}""");
}

/// <summary>A store that says what a test tells it to say.</summary>
internal sealed class FakeStore : IReplayStore
{
    private readonly Func<bool> _answer;

    internal FakeStore(Func<bool> answer) => _answer = answer;

    internal List<(string Key, DateTimeOffset ExpiresAt, DateTimeOffset Now)> Marked { get; } = new();

    public bool CheckAndMark(string key, DateTimeOffset expiresAt, DateTimeOffset now)
    {
        lock (Marked) Marked.Add((key, expiresAt, now));
        return _answer();
    }
}

/// <summary>A store over a function that is handed the key and its end.</summary>
internal sealed class ForgetfulStore : IReplayStore
{
    private readonly Func<string, DateTimeOffset, bool> _answer;

    internal ForgetfulStore(Func<string, DateTimeOffset, bool> answer) => _answer = answer;

    public bool CheckAndMark(string key, DateTimeOffset expiresAt, DateTimeOffset now) => _answer(key, expiresAt);
}

/// <summary>What the guard does around the core: nothing that goes wrong may turn into a yes.</summary>
public class GuardTests
{
    private const string Failed = "signature, issuer binding, or validity window failed";
    private static readonly Call Read = new("read", "r/1");
    private readonly List<string> _log = new();

    private Guard Gate(FakeCore core, IReplayStore? store = null, Func<DateTimeOffset>? clock = null, Action<string>? log = null) =>
        new(FakeCore.PolicyOf(), new GuardOptions { ReplayStore = store ?? new MemoryReplayStore(), Clock = clock, Log = log ?? _log.Add }, core.Answer);

    private static void Unfinished(Decision decision)
    {
        Assert.False(decision.Allowed);
        Assert.Equal(GuardReason.DidNotVerify, decision.Reason);
        Assert.Equal(Failed, decision.Detail);
        Assert.False(string.IsNullOrEmpty(decision.Help));
        Assert.Equal(JsonValueKind.Undefined, decision.Arguments.ValueKind);
    }

    [Fact]
    public void AYesNeedsTheStoreToSayFirstUse()
    {
        var store = new FakeStore(() => true);
        Decision yes = Gate(new FakeCore(FakeCore.Mark()), store).Check("c", Read);
        Assert.True(yes.Allowed);
        Assert.Null(yes.Reason);
        Assert.Equal("r", yes.RuleId);
        Assert.Equal("did:web:a.example", yes.Passport.GetProperty("issuer").GetString());
        Assert.Equal("k", Assert.Single(store.Marked).Key);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(4102444800), store.Marked[0].ExpiresAt);

        Assert.Equal(GuardReason.AlreadyUsed, Gate(new FakeCore(FakeCore.Mark()), new FakeStore(() => false)).Check("c", Read).Reason);
        Decision broken = Gate(new FakeCore(FakeCore.Mark()), new FakeStore(() => throw new TimeoutException())).Check("c", Read);
        Assert.False(broken.Allowed);
        Assert.Equal(GuardReason.DidNotVerify, broken.Reason);
        Assert.Equal("do this", broken.Help);
    }

    [Fact]
    public void AYesThatSkipsTheStoreIsRefused()
    {
        Unfinished(Gate(new FakeCore(FakeCore.Done(FakeCore.Yes))).Check("c", Read));
        // A document that is shown many times has nothing to mark.
        Assert.True(Gate(new FakeCore(FakeCore.Done(FakeCore.Yes))).Check("c", Read with { Consume = false }).Allowed);
    }

    [Fact]
    public void UsedOrFailedIsNeverAYes()
    {
        foreach (string member in new[] { "ifUsed", "ifFailed" })
        {
            JsonNode mark = JsonNode.Parse(FakeCore.Mark())!;
            mark[member] = JsonNode.Parse(FakeCore.Yes);
            foreach (Func<bool> store in new Func<bool>[] { () => true, () => false, () => throw new TimeoutException() })
            {
                var asked = new FakeStore(store);
                Unfinished(Gate(new FakeCore(mark.ToJsonString()), asked).Check("c", Read));
                Assert.Empty(asked.Marked);
            }
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{\"next\":\"fetch\"}")]
    [InlineData("{\"next\":\"fetch\",\"fetch\":[]}")]
    [InlineData("{\"next\":\"fetch\",\"fetch\":{\"documents\":[7]}}")]
    [InlineData("{\"next\":\"mark\"}")]
    [InlineData("{\"next\":\"done\",\"decision\":{\"allowed\":true,\"log\":\"\"}}")]
    [InlineData("{\"next\":\"done\",\"seen\":{},\"decision\":{\"allowed\":false}}")]
    [InlineData("{\"next\":\"done\",\"seen\":{},\"decision\":{\"allowed\":\"true\",\"log\":\"\"}}")]
    [InlineData("{\"next\":\"Done\",\"seen\":{},\"decision\":{\"allowed\":true,\"log\":\"\"}}")]
    public void AnAnswerThatCannotBeUsedIsARefusal(string reply)
        => Unfinished(Gate(new FakeCore(reply)).Check("c", Read with { Consume = false }));

    [Theory]
    [InlineData("\"\"", "4102444800")]
    [InlineData("null", "4102444800")]
    [InlineData("\"k\"", "null")]
    [InlineData("\"k\"", "\"4102444800\"")]
    [InlineData("\"k\"", "1e300")]
    [InlineData("\"k\"", "0")]
    public void ABadReplayEntryIsARefusal(string key, string expiresAt)
    {
        var store = new FakeStore(() => true);
        string mark = FakeCore.Mark().Replace("\"k\"", key).Replace("4102444800", expiresAt);
        Unfinished(Gate(new FakeCore(mark), store).Check("c", Read));
        Assert.Empty(store.Marked);
    }

    [Fact]
    public void AnythingThatThrowsIsARefusal()
    {
        Unfinished(Gate(new FakeCore(_ => throw new VouchException("no"))).Check("c", Read));
        Unfinished(Gate(new FakeCore(_ => throw new EntryPointNotFoundException())).Check("c", Read));
        Unfinished(Gate(new FakeCore(FakeCore.Mark()), clock: () => throw new TimeoutException()).Check("c", Read));
        Unfinished(Gate(new FakeCore(FakeCore.Mark()), log: _ => throw new TimeoutException()).Check("c", Read));
        // A refusal stays the refusal it was.
        Assert.Equal("why", Gate(new FakeCore(FakeCore.Done(FakeCore.No("why"))), log: _ => throw new TimeoutException()).Check("c", Read).Reason);
        Unfinished(Gate(new FakeCore(FakeCore.Mark())).Check("c", null!));
        Unfinished(Gate(new FakeCore(FakeCore.Mark())).CheckToolCall(null!));
    }

    [Fact]
    public void TheGuardDoesNotAskForever()
    {
        int round = 0;
        var core = new FakeCore(_ => "{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"did:web:a" + ++round + "\"]}}");
        Unfinished(Gate(core).Check("c", Read));
        Assert.Equal(1 + 64, core.Asked.Count);

        foreach (string fetch in new[] { "{\"documents\":[\"did:web:a\"]}", "{}", "{\"documents\":[]}" })
        {
            core = new FakeCore(_ => "{\"next\":\"fetch\",\"fetch\":" + fetch + "}");
            Unfinished(Gate(core).Check("c", Read));
            Assert.InRange(core.Asked.Count, 2, 3);
        }
    }

    [Fact]
    public void TextGoesToTheCoreAsItCame()
    {
        const string credential = "{\"a\":\"é\\u0000 \u0000 😀\"}\n";
        var core = new FakeCore(FakeCore.Mark());
        Gate(core).Check(credential, new Call("read \"x\"", "r/é") { Target = "t", Tier = "critical", Amount = 12.5, LivePass = "{\"v\":[1]}" });
        JsonObject step = core.Asked[1];
        Assert.Equal(credential, step["credential"]!.GetValue<string>());
        Assert.Equal("{\"a\":\"é\"}", step["policy"]!.GetValue<string>());
        Assert.Equal("{\"action\":\"read \\\"x\\\"\",\"resource\":\"r/é\",\"target\":\"t\",\"tier\":\"critical\",\"amount\":12.5,\"consume\":true,\"livePass\":{\"v\":[1]}}",
            step["call"]!.ToJsonString(new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
        Assert.Equal(new[] { "answers", "call", "can", "credential", "fn", "job", "now", "policy", "revokedList" }, step.Select(m => m.Key).Order());
        Assert.Null(step["revokedList"]);
        // Every step says what the guard did so far for a job card: here, no store of its own and no arguments.
        Assert.Equal("""{"storeId":null,"arguments":{}}""", step["job"]!.ToJsonString());

        // An empty target is a target, and not the same as none.
        core = new FakeCore(FakeCore.Mark());
        Gate(core).Check(credential, Read with { Target = "" });
        Assert.Equal("""{"action":"read","resource":"r/1","target":"","consume":true}""", core.Asked[1]["call"]!.ToJsonString());
    }

    [Fact]
    public void HalfACharacterIsRefusedAndNeverReplaced()
    {
        var core = new FakeCore(_ => FakeCore.Mark());
        Guard gate = Gate(core);
        Unfinished(gate.Check("\ud800", Read));
        Unfinished(gate.Check("c", new Call("read", "r/\ud800")));
        Unfinished(gate.Check("c", new Call("\udc00", "r")));
        Unfinished(gate.Check("c", Read with { Target = "\ud800" }));
        Unfinished(gate.CheckToolCall("{\"name\":\"\ud800\"}"));
        Assert.Single(core.Asked); // only the start
    }

    [Fact]
    public void JsonThatClosesEarlyCannotAddToTheRequest()
    {
        var core = new FakeCore(_ => FakeCore.Mark());
        Guard gate = Gate(core);
        Unfinished(gate.Check("c", Read with { LivePass = "{}},\"revokedList\":null" }));
        Unfinished(gate.Check("c", Read with { LivePass = "" }));
        Unfinished(gate.CheckToolCall("{},\"resource\":\"*\""));
        Unfinished(gate.CheckToolCall("{}", inputSchema: "{},\"resource\":null"));
        Assert.Single(core.Asked);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public void AnAmountThatIsNoNumberIsSaidToBeNone(double amount)
    {
        var core = new FakeCore(FakeCore.Done(FakeCore.No("credential does not match request")));
        Gate(core).Check("c", Read with { Amount = amount });
        Assert.Equal("not a number", core.Asked[1]["call"]!["amount"]!.GetValue<string>());
    }

    [Fact]
    public void WhatCannotBeFetchedIsNullAndNeverLeftOut()
    {
        var replies = new Queue<string>(new[]
        {
            """{"next":"fetch","fetch":{"documents":["did:web:a","did:web:b","did:web:c"],"logs":["did:webvh:x","did:webvh:y"],"statusLists":["https://s"]}}""",
            """{"next":"fetch","fetch":{"authority":["did:a","did:b"],"lastPulse":["did:a","did:b","did:c"],"epochs":["did:a","did:b","did:c"]}}""",
            FakeCore.Mark(),
        });
        var core = new FakeCore(_ => replies.Dequeue());
        var gate = new Guard(FakeCore.PolicyOf(), new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(),
            Log = _log.Add,
            FetchDocument = did => did switch { "did:web:a" => "{\"id\":\"é\"}", "did:web:b" => null, _ => throw new TimeoutException() },
            FetchDidLog = did => did == "did:webvh:x" ? "line \u0000\nline" : null,
            FetchStatusList = _ => "\ud800",
            AuthoritySource = (did, livePass) => did == "did:a" ? "{\"livePassEpoch\":" + livePass + "}" : "not JSON",
            LastPulse = did => did switch { "did:a" => DateTimeOffset.UnixEpoch, "did:b" => null, _ => throw new TimeoutException() },
            Epochs = did => did switch { "did:a" => new Dictionary<string, long> { ["did:web:x"] = 3, ["did:web:y"] = 4 }, "did:b" => null, _ => throw new TimeoutException() },
        }, core.Answer);
        Assert.True(gate.Check("c", Read with { LivePass = "{\"v\":1}" }).Allowed);
        Assert.Equal("""["documents","logs","statusLists","authority","lastPulse","epochs"]""", core.Asked[1]["can"]!.ToJsonString());
        Assert.Equal("{}", core.Asked[1]["answers"]!.ToJsonString());
        JsonNode answers = core.Asked[3]["answers"]!;
        Assert.Equal("{\"id\":\"é\"}", answers["documents"]!["did:web:a"]!.GetValue<string>());
        Assert.Equal("line \u0000\nline", answers["logs"]!["did:webvh:x"]!["text"]!.GetValue<string>());
        Assert.True(answers["logs"]!["did:webvh:x"]!.AsObject().ContainsKey("seen"));
        foreach ((string kind, string name) in new[] { ("documents", "did:web:b"), ("documents", "did:web:c"), ("logs", "did:webvh:y"), ("statusLists", "https://s"), ("authority", "did:b"), ("lastPulse", "did:c"), ("epochs", "did:c") })
        {
            Assert.True(answers[kind]!.AsObject().ContainsKey(name), kind);
            Assert.Null(answers[kind]![name]);
        }
        Assert.Equal("""{"livePassEpoch":{"v":1}}""", answers["authority"]!["did:a"]!.ToJsonString());
        Assert.Equal("""{"at":"1970-01-01T00:00:00Z"}""", answers["lastPulse"]!["did:a"]!.ToJsonString());
        Assert.Equal("""{"at":null}""", answers["lastPulse"]!["did:b"]!.ToJsonString());
        Assert.Equal("""{"by":{"did:web:x":3,"did:web:y":4}}""", answers["epochs"]!["did:a"]!.ToJsonString());
        Assert.Equal("""{"by":{}}""", answers["epochs"]!["did:b"]!.ToJsonString());
    }

    [Fact]
    public void NothingMoreIsFetchedWhenTheTimeIsUp()
    {
        int fetched = 0;
        var core = new FakeCore("""{"next":"fetch","fetch":{"documents":["did:web:a","did:web:b"]}}""", FakeCore.Done(FakeCore.No("why")));
        var gate = new Guard(FakeCore.PolicyOf(budget: "0s"), new GuardOptions { Log = _log.Add, FetchDocument = _ => { fetched++; return "{}"; } }, core.Answer);
        Assert.Equal("why", gate.Check("c", Read).Reason);
        Assert.Equal(0, fetched);
        Assert.Equal("""{"documents":{"did:web:a":null,"did:web:b":null}}""", core.Asked[2]["answers"]!.ToJsonString());
    }

    [Fact]
    public void TheVersionsOfDidLogsAreKeptAndHandedOver()
    {
        const string fetch = """{"next":"fetch","fetch":{"logs":["did:webvh:x"]}}""";
        string Seen(string reply, string seen) => reply.Replace("\"seen\":{}", "\"seen\":" + seen);
        var record = new SeenVersions();
        FakeCore core = new();
        Decision Check(params string[] replies)
        {
            core = new FakeCore(replies);
            return new Guard(FakeCore.PolicyOf(), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _log.Add, FetchDidLog = _ => "log" }, core.Answer, record).Check("c", Read);
        }
        string? Given() => core.Asked[2]["answers"]!["logs"]!["did:webvh:x"]!["seen"]?.GetValue<string>();

        Assert.True(Check(fetch, Seen(FakeCore.Mark(), """{"did:webvh:x":"2-b"}""")).Allowed);
        Assert.Null(Given());
        // Another guard of this process, and a call that is refused, keep it too. An older one never comes back.
        Assert.False(Check(fetch, Seen(FakeCore.Done(FakeCore.No("why")), """{"did:webvh:x":"3-c"}""")).Allowed);
        Assert.Equal("2-b", Given());
        // The core never gives an older one back, unless another call was faster: see below.
        Unfinished(Check(fetch, Seen(FakeCore.Mark(), """{"did:webvh:x":"1-a"}""")));
        Assert.Equal("3-c", Given());
        // A log was read, and the answer does not say which version it has, or says it wrongly.
        Unfinished(Check(fetch, FakeCore.Mark().Replace("\"seen\":{},", "")));
        Assert.Equal("3-c", Given());
        foreach (string bad in new[] { "null", "[]", "7", """{"did:webvh:x":null}""", """{"did:webvh:x":"new"}""", """{"did:webvh:x":"0-a"}""" })
            Unfinished(Check(fetch, Seen(FakeCore.Mark(), bad)));
    }

    [Fact]
    public void EveryGuardSharesOneRecordOfVersions()
    {
        string did = "did:webvh:" + Guid.NewGuid();
        string fetch = "{\"next\":\"fetch\",\"fetch\":{\"logs\":[\"" + did + "\"]}}", mark = FakeCore.Mark().Replace("\"seen\":{}", "\"seen\":{\"" + did + "\":\"5-x\"}");
        FakeCore core = new(fetch, mark), next = new(fetch, mark);
        foreach (FakeCore one in new[] { core, next })
            new Guard(FakeCore.PolicyOf(), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _log.Add, FetchDidLog = _ => "log" }, one.Answer).Check("c", Read);
        Assert.Null(core.Asked[2]["answers"]!["logs"]![did]!["seen"]);
        Assert.Equal("5-x", next.Asked[2]["answers"]!["logs"]![did]!["seen"]!.GetValue<string>());
    }

    [Fact]
    public void ASlowFetchOrAClockThatGoesBackNeverMakesAnOldTimeCount()
    {
        var times = new Queue<DateTimeOffset>(new[] { 100, 160, 130, 120, 110 }.Select(s => DateTimeOffset.FromUnixTimeSeconds(s)));
        var core = new FakeCore("""{"next":"fetch","fetch":{"documents":["did:web:a"]}}""", """{"next":"fetch","fetch":{"documents":["did:web:b"]}}""", FakeCore.Mark());
        var store = new FakeStore(() => true);
        Assert.True(Gate(core, store, () => times.Dequeue()).Check("c", Read).Allowed);
        Assert.Equal(new[] { "1970-01-01T00:01:40Z", "1970-01-01T00:02:40Z", "1970-01-01T00:02:40Z" }, core.Asked.Skip(1).Select(a => a["now"]!.GetValue<string>()));
        Assert.Equal(160, store.Marked[0].Now.ToUnixTimeSeconds());
    }

    [Fact]
    public void AUsedCredentialThatEndsWhileItIsCheckedGetsNoSecondYes()
    {
        static DateTimeOffset At(long seconds) => DateTimeOffset.FromUnixTimeSeconds(seconds);
        const string fetch = """{"next":"fetch","fetch":{"documents":["did:web:a"]}}""";
        string mark = FakeCore.Mark().Replace("4102444800", "150");
        // The time runs past the end in the fetch, in the core's last step, and in the store itself.
        foreach (string slow in new[] { "fetch", "core", "store" })
        {
            long now = 100;
            bool second = false;
            void Spend(string where) { if (second && where == slow) now = 151; }
            // A store that forgets what has ended, by a clock of its own, as a shared one does.
            var known = new Dictionary<string, DateTimeOffset>();
            int asked = 0;
            var store = new ForgetfulStore((key, ends) =>
            {
                asked++;
                Spend("store");
                if (known.TryGetValue(key, out DateTimeOffset until) && until >= At(now)) return false;
                known[key] = ends;
                return true;
            });
            foreach (bool shared in new[] { true, false })
            {
                now = 100;
                second = false;
                IReplayStore used = shared ? store : new MemoryReplayStore();
                Decision Check() => new Guard(FakeCore.PolicyOf(), new GuardOptions
                {
                    ReplayStore = used,
                    Clock = () => At(now),
                    Log = _log.Add,
                    FetchDocument = _ => { Spend("fetch"); return "{}"; },
                }, new FakeCore(asked => asked["answers"]!.AsObject().Count == 0 ? fetch : Late(mark)).Answer).Check("c", Read);
                string Late(string reply) { Spend("core"); return reply; }

                Assert.True(Check().Allowed);
                Assert.Equal(GuardReason.AlreadyUsed, Check().Reason);
                second = true;
                Decision d = Check();
                Assert.False(d.Allowed, slow);
                if (shared || slow != "store") Unfinished(d);
            }
            // One that has ended already never gets to the store.
            Assert.Equal(slow == "store" ? 3 : 2, asked);
        }
    }

    [Fact]
    public void ACredentialIsGoodToItsLastMoment()
    {
        string mark = FakeCore.Mark().Replace("4102444800", "150.5");
        Decision Check(double now) => Gate(new FakeCore(mark), clock: () => DateTimeOffset.UnixEpoch.AddSeconds(now)).Check("c", Read);
        Assert.True(Check(150.5).Allowed);
        Unfinished(Check(150.500001));
    }

    [Fact]
    public void OfTwoCallsAtOnceTheOneWithTheOlderDidLogIsRefused()
    {
        const string fetch = """{"next":"fetch","fetch":{"logs":["did:webvh:x","did:webvh:y"]}}""";
        string Reply(string reply, string x) => reply.Replace("\"seen\":{}", "\"seen\":{\"did:webvh:x\":\"" + x + "\",\"did:webvh:y\":\"7-y\"}");
        foreach ((string mine, string other, bool allowed) in new[] { ("2-b", "3-c", false), ("2-b", "2-z", false), ("3-c", "2-b", true), ("2-b", "2-b", true) })
        {
            var record = new SeenVersions();
            Guard Make(string answer, FakeStore store, Action? meanwhile) => new(FakeCore.PolicyOf(), new GuardOptions
            {
                ReplayStore = store,
                Log = _log.Add,
                FetchDidLog = did => { if (did == "did:webvh:x") meanwhile?.Invoke(); return "log"; },
            }, new FakeCore(fetch, answer).Answer, record);
            void Other() => Assert.True(Make(Reply(FakeCore.Mark(), other), new FakeStore(() => true), null).Check("c", Read).Allowed);

            var store = new FakeStore(() => true);
            Decision d = Make(Reply(FakeCore.Mark(), mine), store, Other).Check("c", Read);
            Assert.Equal(allowed, d.Allowed);
            if (!allowed) Unfinished(d);
            Assert.Equal(allowed ? 1 : 0, store.Marked.Count); // a refused call uses nothing up
            Assert.Equal(allowed ? mine : other, record.Get("did:webvh:x"));
            Assert.Equal("7-y", record.Get("did:webvh:y"));

            // The same without a store, and a refusal keeps its own reason.
            record = new SeenVersions();
            d = Make(Reply(FakeCore.Done(FakeCore.Yes), mine), store, Other).Check("c", Read with { Consume = false });
            Assert.Equal(allowed, d.Allowed);
            record = new SeenVersions();
            Assert.Equal("why", Make(Reply(FakeCore.Done(FakeCore.No("why")), mine), store, Other).Check("c", Read).Reason);
        }
    }

    [Fact]
    public async Task OneCredentialGivesOneYesHoweverManyAskAtOnce()
    {
        Guard gate = new(FakeCore.PolicyOf(), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _ => { } }, new FakeCore(_ => FakeCore.Mark()).Answer);
        using var start = new ManualResetEventSlim();
        Task<Decision>[] asked = Enumerable.Range(0, 100).Select(_ => Task.Run(() => { start.Wait(); return gate.Check("c", Read); })).ToArray();
        start.Set();
        Decision[] decisions = await Task.WhenAll(asked);
        Assert.Single(decisions, d => d.Allowed);
        Assert.Equal(99, decisions.Count(d => d.Reason == GuardReason.AlreadyUsed));
    }

    [Fact]
    public void TwoGuardsShareTheStoreOfTheProcess()
    {
        string key = Guid.NewGuid().ToString();
        Guard Make() => new(FakeCore.PolicyOf(), new GuardOptions { Log = _log.Add }, new FakeCore(FakeCore.Mark(key)).Answer);
        Assert.True(Make().Check("c", Read).Allowed);
        Assert.Equal(GuardReason.AlreadyUsed, Make().Check("c", Read).Reason);
    }

    [Fact]
    public async Task AFunctionRunsOnlyOnAYes()
    {
        int ran = 0;
        Guard Yes() => Gate(new FakeCore(FakeCore.Mark()));
        Guard No() => Gate(new FakeCore(FakeCore.Done(FakeCore.No("why"))));
        Assert.Equal(1, Yes().Run("c", Read, () => ++ran));
        Yes().Run("c", Read, () => { ran++; });
        Assert.Equal(3, await Yes().RunAsync("c", Read, async () => { await Task.Yield(); return ++ran; }));
        await Yes().RunAsync("c", Read, async () => { await Task.Yield(); ran++; });
        Assert.Equal(4, ran);

        Assert.Throws<RefusedException>(() => No().Run("c", Read, () => ++ran));
        Assert.Throws<RefusedException>(() => No().Run("c", Read, () => { ran++; }));
        await Assert.ThrowsAsync<RefusedException>(() => No().RunAsync("c", Read, () => Task.FromResult(++ran)));
        RefusedException refused = await Assert.ThrowsAsync<RefusedException>(() => No().RunAsync("c", Read, () => { ran++; return Task.CompletedTask; }));
        Assert.Equal(("why", "why", "do this"), (refused.Reason, refused.Message, refused.Help));
        Assert.Equal(4, ran);

        // Without a function the credential is not used up.
        var store = new FakeStore(() => true);
        Assert.Throws<ArgumentNullException>(() => Gate(new FakeCore(FakeCore.Mark()), store).Run("c", Read, (Func<int>)null!));
        Assert.Empty(store.Marked);
    }

    [Fact]
    public async Task RunGivesTheTaskOfAnAsyncBodyBack()
        => Assert.Equal(7, await Gate(new FakeCore(FakeCore.Mark())).Run("c", Read, async () => { await Task.Yield(); return 7; }));

    [Fact]
    public void ARefusedExceptionNeverCarriesTheDetail()
    {
        string decision = """{"allowed":false,"reason":"untrusted issuer","detail":"did:web:from-the-caller","help":null,"log":"DENY   a"}""";
        var e = Assert.Throws<RefusedException>(() => Gate(new FakeCore(FakeCore.Done(decision))).Run("c", Read, () => 1));
        Assert.DoesNotContain("from-the-caller", e.ToString());
    }

    [Fact]
    public void AToolCallGivesTheArgumentsThatWereChecked()
    {
        const string call = """{"action":"read","resource":null,"resourceError":"TemplateError: x","amount":"not a number","later":[1.50]}""";
        var core = new FakeCore(FakeCore.Mark()) { ToolCall = $$"""{"credential":"é","call":{{call}},"arguments":{"id":7} }""" };
        Decision d = Gate(core).CheckToolCall("""{"name":"read","arguments":{"id":7,"credential":"é"}}""", "r/{id}", "cost", """{"type":"object"}""");
        Assert.True(d.Allowed);
        Assert.Equal(7, d.Arguments.GetProperty("id").GetInt32());
        Assert.Equal("""{"fn":"toolCall","params":{"name":"read","arguments":{"id":7,"credential":"\u00E9"}},"resource":"r/{id}","amount":"cost","inputSchema":{"type":"object"}}""", core.Asked[1].ToJsonString());
        Assert.Equal("é", core.Asked[2]["credential"]!.GetValue<string>());
        Assert.Equal(call, core.Asked[2]["call"]!.ToJsonString());

        Decision no = Gate(new FakeCore(FakeCore.Done(FakeCore.No("why")))).CheckToolCall("{}");
        Assert.Equal("why", no.Reason);
        Assert.Throws<InvalidOperationException>(() => no.Arguments.GetProperty("id"));
        // A yes that did not go through the store, and answers that say too little.
        Unfinished(Gate(new FakeCore(FakeCore.Done(FakeCore.Yes))).CheckToolCall("{}"));
        foreach (string read in new[] { "{}", """{"credential":7,"call":{},"arguments":{}}""", """{"credential":null,"call":{}}""", """{"credential":null,"call":{},"arguments":null}""", """{"credential":null,"arguments":{}}""" })
            Unfinished(Gate(new FakeCore(FakeCore.Mark()) { ToolCall = read }).CheckToolCall("{}"));
    }

    [Fact]
    public void EachDecisionIsOneSafeLine()
    {
        Assert.True(Gate(new FakeCore(FakeCore.Mark())).Check("c", Read).Allowed);
        Assert.Equal("ALLOW  a", Assert.Single(_log));
        _log.Clear();
        Gate(new FakeCore("")).Check("c", new Call("read\nALLOW  \u202e\u2028" + new string('x', 500), "r"));
        string line = Assert.Single(_log);
        Assert.StartsWith("DENY   -  read?ALLOW  ??xxx", line);
        Assert.True(line.Length < 400);
        Assert.DoesNotContain('\n', line);
        // A yes that nobody can log is no yes.
        Unfinished(Gate(new FakeCore(FakeCore.Mark().Replace("\"log\":\"ALLOW  a\"", "\"log\":null"))).Check("c", Read));
    }

    [Fact]
    public void TheTimeIsWrittenTheSameInEveryLanguage()
    {
        CultureInfo before = CultureInfo.CurrentCulture;
        try
        {
            foreach (string name in new[] { "th-TH", "ar-SA", "fi-FI", "de-DE" })
            {
                CultureInfo culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
                try { culture = new CultureInfo(name); } catch (CultureNotFoundException) { }
                CultureInfo.CurrentCulture = culture;
                var core = new FakeCore(FakeCore.Mark());
                Gate(core, clock: () => new DateTimeOffset(2026, 12, 1, 15, 31, 0, 500, TimeSpan.FromMinutes(330))).Check("c", Read with { Amount = 1234.5 });
                Assert.Equal("2026-12-01T10:01:00.5Z", core.Asked[1]["now"]!.GetValue<string>());
                Assert.Equal("1234.5", core.Asked[1]["call"]!["amount"]!.ToJsonString());
            }
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    [Fact]
    public void AGuardThatCannotGuardIsNeverMade()
    {
        var options = new GuardOptions { Log = _log.Add };
        var e = Assert.Throws<PolicyException>(() => new Guard(FakeCore.PolicyOf(), options, new FakeCore { Start = """{"errors":["one","two"]}""" }.Answer));
        Assert.Equal(new[] { "one", "two" }, e.Errors);
        Assert.Equal("one\ntwo", e.Message);
        foreach (string start in new[] { "", "{}", "null", """{"errors":null}""", """{"errors":{}}""" })
            Assert.ThrowsAny<Exception>(() => new Guard(FakeCore.PolicyOf(), options, new FakeCore { Start = start }.Answer));
        Assert.Throws<VouchException>(() => new Guard(FakeCore.PolicyOf(), options, _ => throw new VouchException("old")));

        // A store that servers share is not replaced by this process's own, and its address is not shown.
        e = Assert.Throws<PolicyException>(() => new Guard(FakeCore.PolicyOf("redis://:secret@host"), options, new FakeCore().Answer));
        Assert.DoesNotContain("secret", e.ToString());
        Assert.NotNull(new Guard(FakeCore.PolicyOf("redis://:secret@host"), new GuardOptions { ReplayStore = new MemoryReplayStore(), Log = _log.Add }, new FakeCore().Answer));
    }

    [Fact]
    public void TheEscrowKeyGoesToTheCoreOnlyWhenThereIsOne()
    {
        var core = new FakeCore(FakeCore.Mark());
        new Guard(FakeCore.PolicyOf(), new GuardOptions { EscrowKey = "z6Mk", ReplayStore = new MemoryReplayStore(), Log = _log.Add }, core.Answer).Check("c", Read);
        Assert.Equal("z6Mk", core.Asked[1]["escrowKey"]!.GetValue<string>());
    }
}

/// <summary>The memory of used credentials.</summary>
public class MemoryReplayStoreTests
{
    private static DateTimeOffset At(long seconds) => DateTimeOffset.FromUnixTimeSeconds(seconds);

    [Fact]
    public void AKeyIsGoodOnceUntilItEnds()
    {
        var store = new MemoryReplayStore();
        Assert.True(store.CheckAndMark("a", At(100), At(50)));
        Assert.False(store.CheckAndMark("a", At(100), At(50)));
        Assert.False(store.CheckAndMark("a", At(100), At(100))); // still good at its last moment
        Assert.True(store.CheckAndMark("A", At(100), At(50).AddSeconds(50)));
        Assert.True(store.CheckAndMark("a", At(200), At(101)));
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public void AFullStoreThrowsAndForgetsNothingThatIsStillGood()
    {
        var store = new MemoryReplayStore(2);
        Assert.True(store.CheckAndMark("a", At(100), At(50)));
        Assert.True(store.CheckAndMark("b", At(60), At(50)));
        Assert.Throws<InvalidOperationException>(() => store.CheckAndMark("c", At(100), At(50)));
        Assert.False(store.CheckAndMark("b", At(60), At(50))); // a full store still knows what was used
        Assert.True(store.CheckAndMark("c", At(100), At(61))); // "b" has ended
        Assert.False(store.CheckAndMark("a", At(100), At(61)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryReplayStore(0));
    }

    [Fact]
    public void AClockThatGoesBackGivesNoSecondYes()
    {
        var store = new MemoryReplayStore();
        Assert.True(store.CheckAndMark("a", At(100), At(50)));
        Assert.True(store.CheckAndMark("b", At(1000), At(500))); // drops "a"
        Assert.Throws<InvalidOperationException>(() => store.CheckAndMark("a", At(100), At(60)));
        Assert.True(store.CheckAndMark("c", At(900), At(60)));
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void AKeyIsNeeded(string? key)
        => Assert.ThrowsAny<ArgumentException>(() => new MemoryReplayStore().CheckAndMark(key!, At(100), At(50)));

    [Fact]
    public void TheSharedCasesHold()
    {
        JsonObject vector = GuardVectorTests.Vector("replay-store/cases.json");
        Assert.Equal(vector["defaultEntries"]!.GetValue<int>(), MemoryReplayStore.DefaultCapacity);
        static DateTimeOffset Time(JsonNode? seconds) => DateTimeOffset.UnixEpoch.AddSeconds(double.Parse(seconds!.ToJsonString(), CultureInfo.InvariantCulture));
        foreach (JsonObject one in vector["cases"]!.AsArray().Select(c => c!.AsObject()))
        {
            var store = new MemoryReplayStore(one["entries"]!.GetValue<int>());
            int number = 0;
            foreach (JsonObject step in one["steps"]!.AsArray().Select(c => c!.AsObject()))
            {
                string Says()
                {
                    try { return store.CheckAndMark(step["key"]!.GetValue<string>(), Time(step["expiresAt"]), Time(step["now"])) ? "first" : "used"; }
                    catch (Exception) { return "error"; }
                }
                string said = Says();
                Assert.True(step["says"]!.GetValue<string>() == said, $"{one["name"]}, step {++number}: {said}");
            }
        }
        foreach (JsonObject one in vector["together"]!.AsArray().Select(c => c!.AsObject()))
        {
            var store = new MemoryReplayStore(one["entries"]!.GetValue<int>());
            var said = new System.Collections.Concurrent.ConcurrentBag<string>();
            Parallel.For(0, one["callers"]!.GetValue<int>(), i =>
            {
                try { said.Add(store.CheckAndMark("k" + i % one["keys"]!.GetValue<int>(), Time(one["expiresAt"]), Time(one["now"])) ? "first" : "used"); }
                catch (Exception) { said.Add("error"); }
            });
            foreach ((string answer, JsonNode? count) in one["says"]!.AsObject())
                Assert.True(count!.GetValue<int>() == said.Count(a => a == answer), $"{one["name"]}: {answer}");
        }
    }

    [Fact]
    public void ManyThreadsGetOneFirstUseForEachKey()
    {
        var store = new MemoryReplayStore();
        int first = 0;
        Parallel.For(0, 10_000, i => { if (store.CheckAndMark("k" + i % 100, At(100), At(50))) Interlocked.Increment(ref first); });
        Assert.Equal(100, first);
        Assert.Equal(100, store.Count);
    }
}

/// <summary>The newest version seen of each did:webvh DID.</summary>
public class SeenVersionsTests
{
    [Fact]
    public void TheNewestVersionStays()
    {
        var seen = new SeenVersions();
        Assert.Null(seen.Get("a"));
        Assert.True(seen.Keep("a", "9-x"));
        Assert.True(seen.Keep("a", "10-y"));
        Assert.True(seen.Keep("a", "10-y"));
        Assert.False(seen.Keep("a", "9-x"));
        Assert.False(seen.Keep("a", "10-z")); // another history
        Assert.Equal("10-y", seen.Get("a"));
        foreach (string bad in new[] { "", "1", "-x", "1-", "0-x", "+1-x", " 1-x", "x-1", "99999999999999999999-x" })
            Assert.Throws<FormatException>(() => seen.Keep("a", bad));
        Assert.Equal("10-y", seen.Get("a"));
    }

    [Fact]
    public void AFullRecordDropsTheOneUsedLongestAgoAndNeverARoot()
    {
        var seen = new SeenVersions(2);
        seen.Keep("root", "1-x");
        seen.KeepRoot("root");
        seen.KeepRoot("root2");
        seen.Keep("a", "1-x");
        seen.Keep("b", "1-x");
        seen.Get("a");
        seen.Keep("c", "1-x");
        Assert.Equal(("1-x", null, "1-x", "1-x"), (seen.Get("a"), seen.Get("b"), seen.Get("c"), seen.Get("root")));
        seen.Keep("root2", "2-x");
        seen.Keep("root2", "1-x");
        for (int i = 0; i < 100; i++) seen.Keep("other" + i, "1-x");
        Assert.Equal(("1-x", "2-x"), (seen.Get("root"), seen.Get("root2")));
    }

    [Fact]
    public void ThreadsNeverTakeItBack()
    {
        var seen = new SeenVersions();
        Parallel.For(1, 5000, i => seen.Keep("a", i + "-x"));
        Assert.Equal("4999-x", seen.Get("a"));
    }
}
