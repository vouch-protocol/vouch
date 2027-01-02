using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// .NET guards on two servers count one job card at one vitals service (a Python
/// <c>vouch vitals --counter</c>), the way Python, TypeScript and Go guards do: one limit
/// across guards, one use of each signed call, one stop, every call refused while the
/// counter is down, and only the vitals service's own signed answer believed. A Python
/// guard shares the card. It runs packages/sdk-ts/tests/helpers/vitals_counter.py with
/// VOUCH_PYTHON (default python3); without the Python package it skips, and on CI it fails.
/// </summary>
[Collection("environment")]
public sealed class JobVitalsTests : IDisposable
{
    private const string Body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"run_tests"},
        {"action":"deploy","ask":true},
        {"action":"send_email","max":1,"where":{"to":{"value":"asha@acme.com"}}}]}
        """;

    private static readonly string Repo = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", ".."));

    private readonly JobTesting.VouchDir _dir = new();
    private PythonVitals? _vitals;

    public void Dispose()
    {
        _vitals?.Dispose();
        _dir.Dispose();
    }

    private static string Python => Environment.GetEnvironmentVariable("VOUCH_PYTHON") is { Length: > 0 } p ? p : "python3";

    /// <summary>Whether the Python vitals service can run here. On CI it must.</summary>
    private static bool CanRun()
    {
        var probe = new ProcessStartInfo(Python) { RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (string a in new[] { "-c", "import uvicorn, vouch.servers.vitals.count, vouch.job.vitals" }) probe.ArgumentList.Add(a);
        probe.Environment["PYTHONPATH"] = Repo;
        try
        {
            using Process p = Process.Start(probe)!;
            p.WaitForExit();
            if (p.ExitCode == 0) return true;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // No Python at all.
        }
        if (Environment.GetEnvironmentVariable("CI") == "true")
            Assert.Fail(Python + " cannot run a vitals counter: install the Python package with pip install -e \".[vitals]\"");
        return false;
    }

    /// <summary>The Python vitals service: one JSON command per line in, one answer out.</summary>
    private sealed class PythonVitals : IDisposable
    {
        private readonly Process _process;
        private readonly string _home = Directory.CreateTempSubdirectory("vouch-vitals-net-").FullName;
        internal readonly string Url, Vitals, StoreId;

        internal readonly string? Mldsa;

        // With both, owner is an agent line and the service signs and asks for both signatures.
        internal PythonVitals(string owner, bool both = false)
        {
            var start = new ProcessStartInfo(Python)
            {
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = false, UseShellExecute = false,
            };
            start.ArgumentList.Add(Path.Combine(Repo, "packages", "sdk-ts", "tests", "helpers", "vitals_counter.py"));
            start.ArgumentList.Add(owner);
            if (both) start.ArgumentList.Add("--both-signatures");
            start.Environment["PYTHONPATH"] = Repo;
            start.Environment["HOME"] = _home;
            start.Environment["VOUCH_DIR"] = Path.Combine(_home, ".vouch");
            foreach (string name in new[] { "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY" }) start.Environment.Remove(name);
            _process = Process.Start(start)!;
            JsonObject started = Line();
            Url = started["url"]!.GetValue<string>();
            Vitals = started["vitals"]!.GetValue<string>();
            StoreId = started["storeId"]!.GetValue<string>();
            Mldsa = started["mldsa"]?.GetValue<string>();
        }

        private JsonObject Line()
            => JobTesting.Obj(_process.StandardOutput.ReadLine() ?? throw new InvalidOperationException("the Python vitals service said nothing"));

        internal JsonObject Send(JsonObject command)
        {
            _process.StandardInput.WriteLine(command.ToJsonString());
            _process.StandardInput.Flush();
            return Line();
        }

        public void Dispose()
        {
            try
            {
                _process.StandardInput.Close();
                if (!_process.WaitForExit(15000)) _process.Kill(true);
            }
            finally
            {
                _process.Dispose();
                Directory.Delete(_home, true);
            }
        }
    }

    // Most of these tests are about counting at a vitals service, so their agents
    // hold the Ed25519 key alone and their guards take that alone. The tests with
    // both signatures are at the end.
    private static AgentIdentity Alone() => AgentIdentity.Create(postQuantumSuite: "");

    private sealed class Family
    {
        internal readonly AgentIdentity Owner = Alone();
        internal readonly AgentIdentity Agent = Alone();
        internal readonly PythonVitals Vitals;
        internal readonly string Card;
        internal readonly string CardId;

        internal Family(Func<string, PythonVitals> start)
        {
            Vitals = start(Owner.Did);
            Card = JobGuardTests.IssueCard(Owner, Agent.Did, Body, Vitals.StoreId);
            CardId = JobTesting.Text(JobTesting.Obj(Card)["credentialSubject"]!["intent"]!["resource"])["job:".Length..];
        }

        internal VitalsJobStore Store(string? vitals = null, string? storeId = null)
            => new(Vitals.Url, vitals ?? Vitals.Vitals, storeId ?? Vitals.StoreId, requirePostQuantum: false);

        internal Guard Server(IJobStore store, string? owner = null)
        {
            Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + (owner ?? Owner.Did) + "\"]},"
                + "\"checks\":{\"revocation\":false},\"credential\":{\"requirePostQuantum\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
            return new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = store });
        }

        internal string Sign(string action, string arguments)
            => Agent.Sign(action, "acme-dev", Job.CallResource(CardId, arguments), new SignOptions { PostQuantum = false, ParentCredential = Card });

        internal string At(Guard guard, string credential, string action, string arguments)
        {
            Decision d = guard.Check(credential, new Call(action, Job.CallResource(CardId, arguments)) { Arguments = arguments });
            return d.Allowed ? "allowed" : d.Code ?? d.Reason!;
        }

        internal string Run(Guard guard, string action, string arguments = "{}") => At(guard, Sign(action, arguments), action, arguments);

        internal string Python(string credential, string action, string arguments = "{}")
        {
            JsonObject said = Vitals.Send(new JsonObject
            {
                ["op"] = "check", ["credential"] = JobTesting.Obj(credential), ["action"] = action, ["arguments"] = JobTesting.Obj(arguments),
            });
            return said["allowed"]!.GetValue<bool>() ? "allowed" : said["code"]?.GetValue<string>() ?? "";
        }

        internal void Stop()
        {
            JsonObject said = Vitals.Send(new JsonObject
            {
                ["op"] = "stop", ["stop"] = JobTesting.Obj(Owner.SignJobStop(Card)), ["card"] = JobTesting.Obj(Card),
            });
            Assert.True(said["ok"]!.GetValue<bool>(), said.ToJsonString());
        }

        internal int Counted() => Vitals.Send(new JsonObject { ["op"] = "counts" })["lines"]!.AsArray().Count;

        internal void Op(string what) => Vitals.Send(new JsonObject { ["op"] = what });
    }

    private Family NewFamily() => new(owner => _vitals = new PythonVitals(owner));

    [Fact]
    public void KeepsOneLimitOneUseAndOneStopAcrossDotNetAndPythonGuards()
    {
        if (!CanRun()) return;
        Family f = NewFamily();
        Guard a = f.Server(f.Store()), b = f.Server(f.Store());
        const string c1 = """{"customer_id":"C1"}""", c2 = """{"customer_id":"C2"}""";
        Assert.Equal("allowed", f.Run(a, "crm_lookup", c1));
        Assert.Equal("allowed", f.Python(f.Sign("crm_lookup", c2), "crm_lookup", c2));
        Assert.Equal("allowed", f.Run(b, "crm_lookup", c1));
        Assert.Equal("job_full", f.Run(b, "crm_lookup", """{"customer_id":"C3"}"""));
        Assert.Equal("job_full", f.Run(a, "crm_lookup", """{"customer_id":"C4"}"""));
        string credential = f.Sign("crm_lookup", c1);
        Assert.Equal("allowed", f.At(a, credential, "crm_lookup", c1));
        Assert.Equal("job_already_used", f.At(b, credential, "crm_lookup", c1));
        Assert.Equal("job_already_used", f.Python(credential, "crm_lookup", c1));
        Assert.Equal("job_ask", f.Run(a, "deploy", """{"env":"prod"}"""));
        Assert.Equal("allowed", f.Run(b, "run_tests"));
        f.Stop();
        Assert.Equal("job_stopped", f.Run(a, "run_tests"));
        Assert.Equal("job_stopped", f.Run(b, "crm_lookup", c1));
        Assert.Equal("job_stopped", f.Python(f.Sign("run_tests", "{}"), "run_tests"));
        Assert.False(f.Store().StillAllowed(f.Sign("run_tests", "{}")));
    }

    [Fact]
    public void AfterAStopACallWithNoJobPassSaysTheJobWasStopped()
    {
        // The guard asks the counter's signed look first, so the refusal says the job was stopped,
        // the same at every guard. Before the stop it is the missing pass.
        if (!CanRun()) return;
        Family f = NewFamily();
        JsonObject made = f.Vitals.Send(new JsonObject { ["op"] = "vitalsCard", ["agent"] = f.Agent.Did });
        string card = made["card"]!.ToJsonString();
        string vitals = made["vitals"]!.GetValue<string>();
        Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + made["owner"]!.GetValue<string>() + "\"]},"
            + "\"checks\":{\"revocation\":false},\"credential\":{\"requirePostQuantum\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        var guard = new Guard(policy, new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { },
            JobStore = new VitalsJobStore(made["url"]!.GetValue<string>(), vitals, vitals, requirePostQuantum: false),
        });
        string cardId = made["card"]!["credentialSubject"]!["intent"]!["resource"]!.GetValue<string>()["job:".Length..];
        string RunTests()
        {
            string credential = f.Agent.Sign("run_tests", "acme-dev", Job.CallResource(cardId, "{}"), new SignOptions { PostQuantum = false, ParentCredential = card });
            Decision d = guard.Check(credential, new Call("run_tests", Job.CallResource(cardId, "{}")) { Arguments = "{}" });
            return d.Allowed ? "allowed" : d.Code ?? d.Reason!;
        }
        Assert.Equal("job_pass_missing", RunTests());
        Assert.True(f.Vitals.Send(new JsonObject { ["op"] = "stopVitalsCard" })["ok"]!.GetValue<bool>());
        Assert.Equal("job_stopped", RunTests());
    }

    [Fact]
    public void AGuardTheCardNamesReportsTriesInTheBackground()
    {
        // A guard the card names in watchedBy reports each try outside the card to the vitals service, in the
        // background: its answer comes at once, and the vitals service, checking each try again itself, pauses
        // the agent after three. A guard with a key but no vitals store does not start.
        if (!CanRun()) return;
        Family f = NewFamily();
        AgentIdentity watcher = Alone();
        JsonObject made = f.Vitals.Send(new JsonObject { ["op"] = "watchedTries", ["guard"] = watcher.Did, ["n"] = 3 });
        JsonArray tries = made["tries"]!.AsArray();
        Assert.Equal(3, tries.Count);
        string vitals = made["vitals"]!.GetValue<string>();
        string agent = made["agent"]!.GetValue<string>();
        Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + made["owner"]!.GetValue<string>() + "\"]},"
            // The watcher holds no ML-DSA key, so it signs its reports with one.
            + "\"signing\":{\"hybrid\":false},"
            + "\"checks\":{\"revocation\":false},\"credential\":{\"requirePostQuantum\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        Assert.Throws<PolicyException>(() => new Guard(policy, new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, Identity = watcher,
        }));
        // The guard's clock stands still, 2 seconds back: each report it sends carries that time.
        DateTimeOffset now = DateTimeOffset.UtcNow.AddSeconds(-2);
        DateTimeOffset fixedTime = new DateTimeOffset(now.Year, now.Month, now.Day, now.Hour, now.Minute, now.Second, TimeSpan.Zero);
        var guard = new Guard(policy, new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, Identity = watcher,
            JobStore = new VitalsJobStore(made["url"]!.GetValue<string>(), vitals, vitals, requirePostQuantum: false),
            Clock = () => fixedTime,
        });
        foreach (JsonNode? one in tries)
        {
            JsonObject t = one!.AsObject();
            string resource = t["credential"]!["credentialSubject"]!["intent"]!["resource"]!.GetValue<string>();
            Decision d = guard.Check(t["credential"]!.ToJsonString(), new Call("read_file", resource)
            {
                Arguments = t["arguments"]!.ToJsonString(), LivePass = t["livePass"]!.ToJsonString(),
                SessionProof = t["sessionProof"]!.ToJsonString(),
            });
            Assert.Equal("job_outside", d.Code);
        }
        var clock = Stopwatch.StartNew();
        while (true)
        {
            JsonArray paused = f.Vitals.Send(new JsonObject { ["op"] = "watchedPaused" })["paused"]!.AsArray();
            if (paused.Count == 1 && paused[0]!.GetValue<string>() == agent) break;
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(15),
                $"the agent was not paused after three reported tries: {paused.ToJsonString()} (reports sent: {guard.ReportsSent()})");
            System.Threading.Thread.Sleep(50);
        }
        Assert.True(guard.ReportsSent() >= 1, "the guard says it sent no report");
        JsonArray times = f.Vitals.Send(new JsonObject { ["op"] = "watchedReportTimes" })["times"]!.AsArray();
        Assert.NotEmpty(times);
        foreach (JsonNode? at in times) Assert.Equal(fixedTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture), at!.GetValue<string>());
    }

    [Fact]
    public void RefusesEveryCallWhileTheCounterIsDownAndCountsNothing()
    {
        if (!CanRun()) return;
        Family f = NewFamily();
        Guard a = f.Server(f.Store());
        Assert.Equal("allowed", f.Run(a, "run_tests"));
        f.Op("down");
        Assert.Equal("job_store_unavailable", f.Run(a, "run_tests"));
        Assert.Equal("job_store_unavailable", f.Run(a, "crm_lookup", """{"customer_id":"C1"}"""));
        f.Op("up");
        Assert.Equal(0, f.Counted());
        Assert.Equal("allowed", f.Run(a, "crm_lookup", """{"customer_id":"C1"}"""));
    }

    [Fact]
    public void BelievesOnlyTheVitalsServiceItWasGiven()
    {
        if (!CanRun()) return;
        Family f = NewFamily();
        Assert.Equal("job_store_unavailable", f.Run(f.Server(f.Store(vitals: AgentIdentity.Create().Did)), "run_tests"));
        Assert.NotEqual("allowed", f.Run(f.Server(f.Store(storeId: "st_other")), "run_tests"));
        Assert.Equal(0, f.Counted());
    }

    /// <summary>A counter elsewhere that counts every call and then says <c>look</c> at the last look.</summary>
    /// <summary>
    /// A call under a card that a vitals service counts carries the job pass and session proof of
    /// the agent's heartbeats: an MCP call, and a wrapped tool with a guard. Without them the guard
    /// refuses it.
    /// </summary>
    [Fact]
    public async Task ACallUnderAVitalsCardCarriesItsJobPassAndSessionProof()
    {
        if (!CanRun()) return;
        Family f = NewFamily();
        JsonObject made = f.Vitals.Send(new JsonObject { ["op"] = "vitalsCard", ["agent"] = f.Agent.Did });
        string url = made["url"]!.GetValue<string>(), vitals = made["vitals"]!.GetValue<string>();
        Guard guard = f.Server(new VitalsJobStore(url, vitals, vitals, requirePostQuantum: false), made["owner"]!.GetValue<string>());
        // The family's agent holds the Ed25519 key alone, so its helper and its calls sign with that key alone.
        AgentIdentity helper = f.Agent.Helper(new[] { "run_tests" }, new HelperOptions { ParentCredential = made["card"]!.ToJsonString(), PostQuantum = false });
        string? code = null;
        var session = new McpSession(
            _ => Task.FromResult("{\"tools\":[{\"name\":\"run_tests\",\"inputSchema\":{\"type\":\"object\"},"
                + "\"_meta\":{\"com.vouch-protocol/intent\":{\"arguments\":\"all\"}}}]}"),
            request =>
            {
                Decision d = guard.CheckToolCall("{\"name\":\"run_tests\",\"arguments\":" + request.Arguments + ",\"_meta\":" + request.Meta + "}",
                    inputSchema: "{\"type\":\"object\"}");
                code = d.Allowed ? "allowed" : d.Code ?? d.Reason;
                return Task.FromResult("{}");
            });
        async Task<string?> Call()
        {
            await helper.CallAsync(session, "run_tests", options: new CallOptions { PostQuantum = false });
            return code;
        }
        Assert.Equal("job_pass_missing", await Call());
        Assert.Null(helper.JobPass());
        var problems = new List<string>();
        var at = new HeartbeatsAtOptions { Every = 3600, OnProblem = problems.Add };
        helper.StartHeartbeatsAt(url, at);
        try
        {
            Assert.Equal("allowed", await Call());
            string? pass = helper.JobPass();
            Assert.NotNull(pass);
            Assert.Equal(pass, helper.JobPass());
            var tools = VouchTools.SignTools(helper, new Dictionary<string, Func<string, string, Task<string>>>
            {
                ["run_tests"] = (_, _) => Task.FromResult("done"),
            }, new SignToolsOptions { Guard = guard, PostQuantum = false });
            Assert.Equal("done", await tools["run_tests"]("{}"));
            // The next session goes on at once: it shows it follows the last one.
            helper.StopHeartbeats();
            helper.StartHeartbeatsAt(url, at);
            Assert.Equal("allowed", await Call());
        }
        finally
        {
            helper.StopHeartbeats();
        }
        Assert.Empty(problems);
        Assert.Throws<VouchException>(() => f.Owner.StartHeartbeatsAt(url, new HeartbeatsAtOptions { Card = f.Card }));
    }

    private sealed class TwoAnswers : IJobStore, ISignedCallCounter
    {
        private readonly string _look;
        internal int Counted, Looks;

        internal TwoAnswers(string look) => _look = look;

        public string StoreId { get; } = new MemoryJobStore().StoreId;

        public string Count(string credentialJson, string argumentsJson, string? livePassJson, string? sessionProofJson, string? now)
        {
            Counted++;
            return """{"answer":"allowed"}""";
        }

        public string LastLook(string credentialJson, string? now)
        {
            Looks++;
            return _look;
        }

        public string Take(string checkJson, string? argumentsJson, string? now = null) => "{}";

        public string Free(string checkJson) => "{}";

        public void Stop(string? stopJson = null, string? cardJson = null, string? now = null) { }

        public string Read() => "{}";

        public void Approve(long n, string approvalJson, string cardJson, string? now = null) { }
    }

    [Theory]
    [InlineData("allowed", "allowed")]
    [InlineData("stopped", "job_stopped")]
    [InlineData("unavailable", "job_store_unavailable")]
    [InlineData("something else", "job_store_unavailable")]
    public void TheLastLookDecides(string look, string expected)
    {
        var store = new TwoAnswers(look);
        var owner = Alone();
        var agent = Alone();
        string card = JobGuardTests.IssueCard(owner, agent.Did, Body, store.StoreId);
        string cardId = JobTesting.Text(JobTesting.Obj(card)["credentialSubject"]!["intent"]!["resource"])["job:".Length..];
        Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + owner.Did + "\"]},"
            + "\"checks\":{\"revocation\":false},\"credential\":{\"requirePostQuantum\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}");
        var guard = new Guard(policy, new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = store });
        const string args = """{"customer_id":"C1"}""";
        string credential = agent.Sign("crm_lookup", "acme-dev", Job.CallResource(cardId, args), new SignOptions { PostQuantum = false, ParentCredential = card });
        Decision d = guard.Check(credential, new Call("crm_lookup", Job.CallResource(cardId, args)) { Arguments = args });
        Assert.Equal(expected, d.Allowed ? "allowed" : d.Code ?? d.Reason);
        Assert.Equal((1, 1), (store.Counted, store.Looks));
    }

    [Fact]
    public void TakesOnlyAnAddressACountMayGoTo()
    {
        const string did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        foreach (string bad in new[] { "http://vitals.example.com", "ftp://127.0.0.1", "http://user:pw@127.0.0.1:1", "x" })
            Assert.Throws<ArgumentException>(() => new VitalsJobStore(bad, did, "st_1"));
        Assert.Throws<ArgumentException>(() => new VitalsJobStore("https://vitals.example.com", "did:web:x", "st_1"));
        var store = new VitalsJobStore("http://127.0.0.1:1", did, "st_1");
        Assert.Equal("unavailable", JobTesting.Obj(store.Take("{}", "{}"))["answer"]!.GetValue<string>());
        Assert.Equal("unavailable", JobTesting.Obj(store.Count("{}", "{}", null, null, null))["answer"]!.GetValue<string>());
        Assert.Throws<VouchException>(() => store.Stop());
    }

    // The policy of a guard that asks for both signatures, the default.
    private static string BothPolicy(AgentIdentity owner, string? vitalsDid = null, string? vitalsMldsa = null, bool oneSignatureReports = false)
    {
        static string Pin(string did, string mldsa)
            => "\"" + did + "\":{\"ed25519\":\"" + did["did:key:".Length..] + "\",\"mldsa\":\"" + mldsa + "\"}";
        string keys = Pin(owner.Did, HeartbeatCore.MldsaMultikey(owner));
        if (vitalsDid is not null) keys += "," + Pin(vitalsDid, vitalsMldsa!);
        return "{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + owner.Did + "\"],\"keys\":{" + keys + "}},"
            + (oneSignatureReports ? "\"signing\":{\"hybrid\":false}," : "")
            + "\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"*\",\"resource\":\"**\"}]}]}";
    }

    [Fact]
    public void CountsWithBothSignatures()
    {
        if (!CanRun()) return;
        AgentIdentity owner = AgentIdentity.Create(), agent = AgentIdentity.Create();
        var vitals = _vitals = new PythonVitals(owner.AgentLine(), both: true);
        Assert.NotNull(vitals.Mldsa);
        // The card names the agent's two keys.
        string card = JobGuardTests.IssueCard(owner, agent.AgentLine(), Body, vitals.StoreId);
        string cardId = JobTesting.Text(JobTesting.Obj(card)["credentialSubject"]!["intent"]!["resource"])["job:".Length..];
        VitalsJobStore Store(string? mldsa, bool require = true)
            => new(vitals.Url, vitals.Vitals, vitals.StoreId, mldsaKey: mldsa, requirePostQuantum: require);
        string Run(VitalsJobStore store, string policy)
        {
            var guard = new Guard(Policy.FromJson(policy), new GuardOptions { ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = store });
            string resource = Job.CallResource(cardId, "{}");
            string credential = agent.Sign("run_tests", "acme-dev", resource, new SignOptions { ParentCredential = card });
            Decision d = guard.Check(credential, new Call("run_tests", resource) { Arguments = "{}" });
            return d.Allowed ? "allowed" : d.Code ?? d.Reason!;
        }
        string plain = BothPolicy(owner);
        Assert.Equal("allowed", Run(Store(vitals.Mldsa), plain));
        Assert.Equal("job_store_unavailable", Run(Store(null), plain));
        Assert.Equal("allowed", Run(Store(null), BothPolicy(owner, vitals.Vitals, vitals.Mldsa)));
        Assert.Equal("job_store_unavailable", Run(Store(HeartbeatCore.MldsaMultikey(owner)), plain));
        Assert.Equal("allowed", Run(Store(null, false), plain));
    }

    [Fact]
    public void AReportingGuardNeedsBothKeys()
    {
        AgentIdentity owner = AgentIdentity.Create();
        const string did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        Guard Make(AgentIdentity identity, string policy) => new(Policy.FromJson(policy), new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, Identity = identity,
            JobStore = new VitalsJobStore("http://127.0.0.1:1", did, "st_1"),
        });
        var refused = Assert.Throws<PolicyException>(() => Make(Alone(), BothPolicy(owner)));
        Assert.Contains("vouch init --add-post-quantum-key", refused.Message);
        Make(Alone(), BothPolicy(owner, oneSignatureReports: true)).Dispose();
        Make(AgentIdentity.Create(), BothPolicy(owner)).Dispose();
    }

    // The guard takes the vitals service's ML-DSA key from the job card only when
    // its policy pins the card's owner.
    [Fact]
    public void AGuardReadsTheCountersKeyFromACardWhoseOwnerIsPinned()
    {
        AgentIdentity owner = AgentIdentity.Create(), agent = AgentIdentity.Create(), counter = AgentIdentity.Create();
        string counterKey = HeartbeatCore.MldsaMultikey(counter);
        const string body = """{"title":"Run the tests","endsIn":3600,"lines":[{"action":"run_tests"}]}""";
        JsonObject named = JobTesting.Obj(body);
        named["vitals"] = counter.Did + "=" + counterKey;
        string card = JobGuardTests.IssueCard(owner, agent.AgentLine(), named.ToJsonString(),
            JobTesting.Text(JobTesting.Obj(Job.Rule("job.newIds"))["storeId"])); // the vitals takes its place
        var store = new VitalsJobStore("http://127.0.0.1:1", counter.Did, "st_1");
        string? KeyRead(string pins)
            => KeyedStore.For(store, JobTesting.Obj(pins), JobTesting.Obj(card), checkedCard: false).MldsaKey;
        Assert.Equal(counterKey, KeyRead(JobTesting.Obj(BothPolicy(owner))["trust"]!["keys"]!.ToJsonString()));
        Assert.Null(KeyRead("{}"));
    }
}
