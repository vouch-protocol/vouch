using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>What the job card tests share: the vectors, JSON by value, and a temp VOUCH_DIR.</summary>
internal static class JobTesting
{
    private static readonly JsonDocumentOptions Deep = new() { MaxDepth = 256 };

    internal static JsonObject Load(string name)
        => Obj(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "job-" + name)));

    internal static JsonObject Obj(string text) => JsonNode.Parse(text, documentOptions: Deep)!.AsObject();

    internal static string Json(JsonNode? value) => value is null ? "null" : value.ToJsonString();

    /// <summary>One job rule, its members copied in.</summary>
    internal static JsonObject Rule(string fn, params (string Name, JsonNode? Value)[] members)
    {
        var request = new JsonObject();
        foreach ((string name, JsonNode? value) in members) request[name] = value?.DeepClone();
        return Obj(Job.Rule(fn, request.ToJsonString()));
    }

    /// <summary>The two values are the same JSON, compared by their JCS text.</summary>
    internal static void Same(JsonNode? expected, string actual, string what)
    {
        string want = Vouch.Canonicalize(Json(expected));
        string got = Vouch.Canonicalize(actual);
        if (want != got) Assert.Fail($"{what}\nexpected {want}\nactual   {got}");
    }

    internal static void Same(JsonNode? expected, JsonNode? actual, string what) => Same(expected, Json(actual), what);

    internal static JsonObject WithoutUsedApproval(string taken)
    {
        JsonObject said = Obj(taken);
        said.Remove("usedApproval");
        return said;
    }

    internal static JsonObject StripState(JsonNode? request)
    {
        var out_ = (JsonObject)request!.DeepClone();
        out_.Remove("approved");
        out_.Remove("used");
        return out_;
    }

    internal static JsonArray ByDid(JsonNode? members)
        => new(members!.AsArray().OrderBy(m => m!["did"]!.GetValue<string>(), StringComparer.Ordinal).Select(m => m!.DeepClone()).ToArray());

    internal static string Text(JsonNode? node) => node!.GetValue<string>();

    internal static string HexSeed(AgentIdentity identity) => Convert.ToHexString(Convert.FromBase64String(identity.SeedB64)).ToLowerInvariant();

    /// <summary>A temp folder as VOUCH_DIR for the life of a test, never ~/.vouch.</summary>
    internal sealed class VouchDir : IDisposable
    {
        private readonly string? _before = Environment.GetEnvironmentVariable("VOUCH_DIR");
        private readonly string? _home = Environment.GetEnvironmentVariable("HOME");

        internal VouchDir()
        {
            Root = Directory.CreateTempSubdirectory("vouch-job-").FullName;
            Environment.SetEnvironmentVariable("VOUCH_DIR", Root);
        }

        internal string Root { get; }

        public void Dispose()
        {
            Environment.SetEnvironmentVariable("VOUCH_DIR", _before);
            Environment.SetEnvironmentVariable("HOME", _home);
            try
            {
                Directory.Delete(Root, recursive: true);
            }
            catch (IOException)
            {
                // A temp folder left behind is no failure.
            }
        }
    }
}

/// <summary>
/// The job card vectors (test-vectors/job/), played in .NET: the suggester gives the
/// same bytes as Python, TypeScript and Rust, the card text round trips, the card,
/// call resource, call digest and job step are the core's, and a memory counter and
/// a folder counter play the counter vector step by step.
/// </summary>
public class JobVectorsTests
{
    private static JsonObject Load(string name) => JobTesting.Load(name);

    private static JsonObject Rule(string fn, params (string Name, JsonNode? Value)[] members) => JobTesting.Rule(fn, members);

    private static string Json(JsonNode? value) => JobTesting.Json(value);

    // -- the suggester ------------------------------------------------------------

    [Fact]
    public void TheSuggesterGivesTheCardInTheVector()
    {
        foreach (JsonNode? one in Load("suggest.json")["cases"]!.AsArray())
        {
            JsonObject got = JobTesting.Obj(Job.Rule("job.suggest", Json(one!["request"])));
            string prompt = JobTesting.Text(one["request"]!["prompt"]);
            JobTesting.Same(one["body"], got["body"], prompt);
            JobTesting.Same(one["why"], got["why"], prompt);
            Assert.Equal(JobTesting.Text(one["text"]), JobTesting.Text(Rule("job.toText", ("body", one["body"]))["text"]));
        }
    }

    [Fact]
    public void TheSuggesterGivesTheSameBytesInAnyToolOrder()
    {
        JsonObject request = Load("suggest.json")["cases"]![0]!["request"]!.AsObject();
        string first = Vouch.Canonicalize(Job.Rule("job.suggest", Json(request)));
        for (int i = 0; i < 50; i++) Assert.Equal(first, Vouch.Canonicalize(Job.Rule("job.suggest", Json(request))));
        var random = new Random(20261228);
        for (int round = 0; round < 20; round++)
        {
            var shuffled = (JsonObject)request.DeepClone();
            JsonNode?[] tools = request["tools"]!.AsArray().Select(t => t?.DeepClone()).OrderBy(_ => random.Next()).ToArray();
            shuffled["tools"] = new JsonArray(tools);
            Assert.Equal(first, Vouch.Canonicalize(Job.Rule("job.suggest", Json(shuffled))));
        }
    }

    // -- the card text --------------------------------------------------------------

    [Fact]
    public void TheCardTextRoundTrips()
    {
        JsonObject text = Load("text.json");
        foreach (JsonNode? one in text["cases"]!.AsArray())
        {
            var request = new JsonObject { ["body"] = one!["body"]!.DeepClone() };
            if (one.AsObject().ContainsKey("target")) request["target"] = one["target"]?.DeepClone();
            Assert.Equal(JobTesting.Text(one["text"]), JobTesting.Text(JobTesting.Obj(Job.Rule("job.toText", request.ToJsonString()))["text"]));
            JobTesting.Same(one["body"], Rule("job.fromText", ("text", one["text"]))["body"], "read back");
        }
        foreach (JsonNode? one in text["refused"]!.AsArray())
        {
            VouchException refused = Assert.Throws<VouchException>(() => Rule("job.fromText", ("text", one!["text"])));
            if (one!["line"] is JsonNode line) Assert.Contains("line " + line.ToJsonString(), refused.Message);
        }
    }

    [Fact]
    public void TheScreenSaysWhetherTheFenceIsOnAndTheKeyLocked()
    {
        JsonNode body = Load("suggest.json")["cases"]![0]!["body"]!;
        string on = JobTesting.Text(Rule("job.show", ("body", body), ("agentDid", "did:key:z6Mkagent"), ("labels", new JsonObject()),
            ("fence", "on"), ("keyLocked", true))["text"]);
        Assert.Contains("Fence: on (Linux)", on);
        Assert.DoesNotContain("Your key is not locked", on);
        string off = JobTesting.Text(Rule("job.show", ("body", body), ("agentDid", "did:key:z6Mkagent"), ("labels", new JsonObject()),
            ("fence", "off"), ("keyLocked", false))["text"]);
        Assert.Contains("Fence: off. Your agent's own code could reach anything you can.", off);
        Assert.Contains("Your key is not locked. An agent that reads it can sign as you.", off);
    }

    [Fact]
    public void ARuleRequestMustBeAnObjectWithoutItsOwnFn()
    {
        Assert.Throws<ArgumentException>(() => Job.Rule("job.newIds", "[]"));
        Assert.Throws<ArgumentException>(() => Job.Rule("job.newIds", "{\"fn\":\"job.check\"}"));
        Assert.Throws<ArgumentException>(() => Job.Rule("", null));
        Assert.Throws<VouchException>(() => Job.Rule("job.nothing", null));
        Assert.StartsWith("st_", JobTesting.Text(JobTesting.Obj(Job.Rule("job.newIds"))["storeId"]));
    }

    // -- the card on the wire -------------------------------------------------------

    [Fact]
    public void TheCardOnTheWireIsAsTheVectorSays()
    {
        JsonObject wire = Load("wire.json");
        foreach (JsonNode? one in wire["issue"]!.AsArray())
            JobTesting.Same(one!["answer"], Job.Rule("job.issue", Json(one["request"])), "issue");
        foreach (JsonNode? one in wire["callResource"]!.AsArray())
            Assert.Equal(JobTesting.Text(one!["resource"]), Job.CallResource(JobTesting.Text(one["cardId"]), Json(one["arguments"])));
        foreach (JsonNode? one in wire["callDigest"]!.AsArray())
        {
            Assert.Equal(JobTesting.Text(one!["callDigest"]), JobTesting.Text(Rule("job.callDigest", ("action", one["action"]),
                ("target", one["target"]), ("resource", one["resource"]))["callDigest"]));
        }
        foreach (JsonNode? one in wire["check"]!.AsArray())
        {
            JobTesting.Same(one!["check"], Rule("job.check", ("credential", one["credential"]), ("call", one["call"]),
                ("storeId", one["storeId"])), "check");
        }
    }

    [Fact]
    public void ArgumentsThatHoldTheCredentialNameAreRefused()
    {
        Assert.Throws<VouchException>(() => Job.CallResource("CsFXbjXghw9E3bxgTZwZkQ", "{\"credential\":\"x\"}"));
        Assert.Throws<ArgumentException>(() => Job.CallResource("CsFXbjXghw9E3bxgTZwZkQ", "[1]"));
    }

    // -- the family counter ---------------------------------------------------------

    /// <summary>Play counter.json on a store: every step's answer at its time, the yes, the stop and the end.</summary>
    internal static void PlayCounter(IJobStore store)
    {
        JsonObject counter = Load("counter.json");
        JsonNode card = counter["card"]!;
        JsonArray steps = counter["steps"]!.AsArray();
        for (int i = 0; i < steps.Count; i++)
        {
            foreach (JsonNode? e in counter["events"]!.AsArray())
            {
                if (e!["after"]!.GetValue<int>() != i) continue;
                if (JobTesting.Text(e["kind"]) == "stop")
                {
                    store.Stop();
                    continue;
                }
                long n = e["n"]!.GetValue<long>();
                JsonNode? request = JobTesting.Obj(store.Read())["requests"]![(int)n - 1];
                JsonNode? approval = Rule("approval.build", ("card", card), ("request", JobTesting.StripState(request)), ("now", e["now"]),
                    ("seconds", e["seconds"]), ("seed", e["seed"]), ("mldsaSecretKey", e["mldsaSecretKey"]))["approval"];
                store.Approve(n, Json(approval), Json(card), JobTesting.Text(e["now"]));
            }
            JsonNode step = steps[i]!;
            JsonNode check = step["check"]!;
            string taken = JobTesting.Text(check["kind"]) == "free"
                ? store.Free(Json(check))
                : store.Take(Json(check), Json(step["arguments"]), step["now"]?.GetValue<string>());
            string what = $"{i}: {step["what"]}";
            JobTesting.Same(step["taken"], JobTesting.WithoutUsedApproval(taken), what);
            JobTesting.Same(step["answer"], Rule("job.answer", ("check", check), ("taken", JobTesting.Obj(taken))), what);
        }
        JsonNode end = counter["end"]!;
        JsonObject held = JobTesting.Obj(store.Read());
        JobTesting.Same(end["lines"], held["lines"], "lines");
        var requests = new JsonArray();
        foreach (JsonNode? r in held["requests"]!.AsArray())
        {
            var one = (JsonObject)r!.DeepClone();
            one.Remove("requestId");
            requests.Add(one);
        }
        JobTesting.Same(end["requests"], requests, "requests");
        JobTesting.Same(JobTesting.ByDid(end["members"]), JobTesting.ByDid(held["members"]), "members");
        JobTesting.Same(end["family"], Rule("job.family", ("members", held["members"])), "family");
    }

    [Fact]
    public void TheCounterVectorOnAMemoryCounter() => PlayCounter(new MemoryJobStore(JobTesting.Text(Load("counter.json")["storeId"])));

    [Fact]
    public void TheCounterVectorOnAFolderCounter()
    {
        string temp = Directory.CreateTempSubdirectory("vouch-job-").FullName;
        try
        {
            string id = JobTesting.Text(Load("counter.json")["storeId"]);
            string folder = Path.Combine(temp, "jobs", id);
            var store = new FileJobStore(id, folder, create: true);
            Assert.Equal(folder, store.Folder);
            PlayCounter(store);
            Assert.True(Directory.Exists(folder));
        }
        finally
        {
            Directory.Delete(temp, recursive: true);
        }
    }

    [Fact]
    public void AFolderStoreThatIsNotThereIsUnavailable()
    {
        string temp = Directory.CreateTempSubdirectory("vouch-job-").FullName;
        try
        {
            JsonNode step = Load("counter.json")["steps"]![0]!;
            var missing = new FileJobStore("st_nothere", Path.Combine(temp, "none"));
            JsonObject said = JobTesting.Obj(missing.Take(Json(step["check"]), Json(step["arguments"]), step["now"]?.GetValue<string>()));
            Assert.Equal("unavailable", JobTesting.Text(said["answer"]));
            Assert.Equal("unavailable", JobTesting.Text(JobTesting.Obj(missing.Free(Json(step["check"])))["answer"]));
            Assert.False(Directory.Exists(Path.Combine(temp, "none")));
        }
        finally
        {
            Directory.Delete(temp, recursive: true);
        }
    }

    [Fact]
    public void ACallCountedAtAnotherStoreIsRefused()
    {
        JsonNode step = Load("counter.json")["steps"]![0]!;
        var store = new MemoryJobStore();
        string taken = store.Take(Json(step["check"]), Json(step["arguments"]));
        JobTesting.Same(new JsonObject { ["answer"] = "wrong_store" }, taken, "wrong store");
        Assert.Equal("job_wrong_store", JobTesting.Text(Rule("job.answer", ("check", step["check"]),
            ("taken", new JsonObject { ["answer"] = "wrong_store" }))["code"]));
    }

    private static JsonNode FirstAsk(JsonObject counter)
        => counter["steps"]!.AsArray().First(s => JobTesting.Text(s!["check"]!["kind"]) == "ask")!;

    private static JsonNode? Build(JsonObject counter, JsonNode request, string seed, long seconds)
        => Rule("approval.build", ("card", counter["card"]), ("request", request), ("now", counter["owner"]!["now"]),
            ("seconds", seconds), ("seed", seed), ("mldsaSecretKey", counter["owner"]!["mldsaSecretKey"]))["approval"];

    private static JsonNode? Request(IJobStore store, int index) => JobTesting.Obj(store.Read())["requests"]![index];

    [Fact]
    public void AYesThatIsNotTheOwnersOrNotForThisRequestIsRefused()
    {
        JsonObject counter = Load("counter.json");
        string now = JobTesting.Text(counter["owner"]!["now"]);
        string seed = JobTesting.Text(counter["owner"]!["seed"]);
        string card = Json(counter["card"]);
        var store = new MemoryJobStore(JobTesting.Text(counter["storeId"]));
        JsonNode ask = FirstAsk(counter);
        store.Take(Json(ask["check"]), Json(ask["arguments"]), now);
        JsonObject request = JobTesting.StripState(Request(store, 0));
        // Another key cannot even make one.
        VouchException other = Assert.Throws<VouchException>(() => Build(counter, request, string.Concat(Enumerable.Repeat("11", 32)), 300));
        Assert.Contains("do not both verify", other.Message);
        // The owner's yes to another request is not a yes to this one.
        var elsewhere = (JsonObject)request.DeepClone();
        elsewhere["requestId"] = "AAAAAAAAAAAAAAAAAAAAAA";
        string wrong = Json(Build(counter, elsewhere, seed, 300));
        Assert.Throws<VouchException>(() => store.Approve(1, wrong, card, now));
        Assert.False(Request(store, 0)!["approved"]!.GetValue<bool>());
        store.Approve(1, Json(Build(counter, request, seed, 300)), card, now);
        Assert.True(Request(store, 0)!["approved"]!.GetValue<bool>());
        VouchException again = Assert.Throws<VouchException>(() => store.Approve(1, Json(Build(counter, request, seed, 300)), card, now));
        Assert.Contains("approved already", again.Message);
        Assert.Throws<VouchException>(() => store.Approve(2, wrong, card, now));
    }

    [Fact]
    public void AYesThatRanOutIsNoYes()
    {
        JsonObject counter = Load("counter.json");
        string now = JobTesting.Text(counter["owner"]!["now"]);
        string seed = JobTesting.Text(counter["owner"]!["seed"]);
        var store = new MemoryJobStore(JobTesting.Text(counter["storeId"]));
        JsonNode ask = FirstAsk(counter);
        Assert.Equal(1, JobTesting.Obj(store.Take(Json(ask["check"]), Json(ask["arguments"]), now))["request"]!.GetValue<long>());
        JsonObject request = JobTesting.StripState(Request(store, 0));
        store.Approve(1, Json(Build(counter, request, seed, 60)), Json(counter["card"]), now);
        // Two minutes on, the yes ran out: the call is asked about again.
        JsonObject late = JobTesting.Obj(store.Take(Json(ask["check"]), Json(ask["arguments"]), "2026-12-28T12:07:00Z"));
        Assert.Equal("need_approval", JobTesting.Text(late["answer"]));
        Assert.Equal(2, late["request"]!.GetValue<long>());
        Assert.False(Request(store, 0)!["used"]!.GetValue<bool>());
    }

    [Fact]
    public void AYesCannotBeUsedByAnotherAgentAskingForTheSameCall()
    {
        JsonObject counter = Load("counter.json");
        string now = JobTesting.Text(counter["owner"]!["now"]);
        string seed = JobTesting.Text(counter["owner"]!["seed"]);
        var store = new MemoryJobStore(JobTesting.Text(counter["storeId"]));
        List<JsonNode> asks = counter["steps"]!.AsArray().Where(s => JobTesting.Text(s!["check"]!["kind"]) == "ask").Select(s => s!).ToList();
        JsonNode lead = asks[0];
        JsonNode other = asks.First(s => JobTesting.Text(s["check"]!["caller"]) != JobTesting.Text(lead["check"]!["caller"]));
        Assert.Equal(JobTesting.Text(lead["check"]!["callDigest"]), JobTesting.Text(other["check"]!["callDigest"]));
        store.Take(Json(lead["check"]), Json(lead["arguments"]), now);
        JsonObject request = JobTesting.StripState(Request(store, 0));
        store.Approve(1, Json(Build(counter, request, seed, 300)), Json(counter["card"]), now);
        Assert.Equal("need_approval", JobTesting.Text(JobTesting.Obj(store.Take(Json(other["check"]), Json(other["arguments"]), now))["answer"]));
        Assert.Equal("allowed", JobTesting.Text(JobTesting.Obj(store.Take(Json(lead["check"]), Json(lead["arguments"]), now))["answer"]));
    }

    [Fact]
    public void OneStoreCanBeUsedFromManyThreads()
    {
        JsonObject counter = Load("counter.json");
        JsonNode ask = FirstAsk(counter);
        var store = new MemoryJobStore(JobTesting.Text(counter["storeId"]));
        string check = Json(ask["check"]), arguments = Json(ask["arguments"]);
        string now = JobTesting.Text(counter["owner"]!["now"]);
        System.Threading.Tasks.Parallel.For(0, 16, _ => store.Take(check, arguments, now));
        // The same call asks once: one request, however many threads asked.
        Assert.Single(JobTesting.Obj(store.Read())["requests"]!.AsArray());
    }

    // -- devices that count on their own ----------------------------------------------

    [Fact]
    public void TheEdgeVectorOnMemoryCounters()
    {
        JsonObject edge = Load("edge.json");
        string card = Json(edge["card"]);
        var stores = new Dictionary<string, MemoryJobStore>(StringComparer.Ordinal);
        // Boot text "": the vector's request ids are the ones with no boot text.
        MemoryJobStore At(string id) => stores.TryGetValue(id, out MemoryJobStore? had) ? had : stores[id] = new MemoryJobStore(id, "");
        JsonArray steps = edge["steps"]!.AsArray();
        for (int i = 0; i < steps.Count; i++)
        {
            foreach (JsonNode? e in edge["events"]!.AsArray())
            {
                if (e!["after"]!.GetValue<int>() != i) continue;
                MemoryJobStore store = At(JobTesting.Text(e["store"]));
                if (JobTesting.Text(e["kind"]) == "approve")
                    store.Approve(e["n"]!.GetValue<long>(), Json(e["approval"]), card, JobTesting.Text(e["now"]));
                else // a stop is checked against the event's own card, when it has one
                    store.Stop(Json(e["stop"]), e["card"] is JsonNode own ? Json(own) : card, JobTesting.Text(e["now"]));
            }
            JsonNode step = steps[i]!;
            string what = $"step {i}: {step["what"]}";
            JsonObject checkedCall = Rule("job.check", ("credential", step["credential"]), ("call", step["call"]), ("storeId", step["store"]));
            JobTesting.Same(step["check"], checkedCall, what);
            JsonObject taken;
            if (checkedCall.ContainsKey("refusal"))
                taken = new JsonObject { ["answer"] = "unavailable" };
            else if (JobTesting.Text(checkedCall["kind"]) == "free")
                taken = JobTesting.Obj(At(JobTesting.Text(step["store"])).Free(Json(checkedCall)));
            else
                taken = JobTesting.WithoutUsedApproval(At(JobTesting.Text(step["store"])).Take(Json(checkedCall), Json(step["call"]!["arguments"]),
                    step["now"]?.GetValue<string>()));
            JobTesting.Same(step["taken"], taken, what);
            JobTesting.Same(step["answer"], Rule("job.answer", ("check", checkedCall), ("taken", taken)), what);
        }
        JsonNode end = edge["end"]!;
        foreach (JsonNode? id in edge["alone"]!.AsArray())
            JobTesting.Same(end[JobTesting.Text(id)], At(JobTesting.Text(id)).Read(), "end at " + id);
        string hub = JobTesting.Text(edge["hub"]);
        JobTesting.Same(end[hub]!["lines"], JobTesting.Obj(At(hub).Read())["lines"], "hub lines");
    }

    [Fact]
    public void AStopFileThatIsNotTheOwnersOrForACardNotCountedHereIsRefused()
    {
        JsonObject edge = Load("edge.json");
        JsonNode stop = edge["events"]!.AsArray().Last(e => JobTesting.Text(e!["kind"]) == "stop" && e["card"] is null)!["stop"]!;
        var forged = (JsonObject)stop.DeepClone();
        forged["credentialSubject"]!["job"] = "uEiAnother";
        string card = Json(edge["card"]);
        var device = new MemoryJobStore(JobTesting.Text(edge["alone"]![0]));
        Assert.Throws<VouchException>(() => device.Stop(Json(forged), card, "2026-12-28T10:30:00Z"));
        Assert.Throws<VouchException>(() => new MemoryJobStore(JobTesting.Text(edge["other"])).Stop(Json(stop), card, "2026-12-28T10:30:00Z"));
        Assert.False(JobTesting.Obj(device.Read())["stopped"]!.GetValue<bool>());
    }

    [Fact]
    public void AStrangersStopForACardOfTheirOwnStopsOnlyThatCard()
    {
        JsonObject edge = Load("edge.json");
        JsonNode stranger = edge["events"]!.AsArray().First(e => JobTesting.Text(e!["kind"]) == "stop" && e["card"] is not null)!;
        string deviceId = JobTesting.Text(edge["alone"]![0]);
        JsonNode free = edge["steps"]!.AsArray().First(s => JobTesting.Text(s!["what"]) == "device B, a free line")!;
        string temp = Directory.CreateTempSubdirectory("vouch-job-").FullName;
        IJobStore[] devices = { new MemoryJobStore(deviceId, ""), new FileJobStore(deviceId, Path.Combine(temp, "stranger"), create: true) };
        try
        {
        foreach (IJobStore device in devices)
        {
            device.Stop(Json(stranger["stop"]), Json(stranger["card"]), JobTesting.Text(stranger["now"]));
            JsonObject held = JobTesting.Obj(device.Read());
            Assert.False(held["stopped"]!.GetValue<bool>());
            Assert.Single(held["stoppedCards"]!.AsArray());
            JsonObject checkedCall = Rule("job.check", ("credential", free["credential"]), ("call", free["call"]), ("storeId", deviceId));
            JobTesting.Same(JobTesting.Obj("""{"answer":"allowed"}"""), JobTesting.Obj(device.Free(Json(checkedCall))), "the owner's card goes on");
            Assert.Throws<VouchException>(() => device.Stop(Json(stranger["stop"]), Json(edge["card"]), JobTesting.Text(stranger["now"])));
        }
        }
        finally
        {
            Directory.Delete(temp, recursive: true);
        }
    }

    [Fact]
    public void EachStartOfAMemoryStoreGivesItsOwnRequestIds()
    {
        JsonObject edge = Load("edge.json");
        JsonNode asked = edge["steps"]!.AsArray().First(s => JobTesting.Text(s!["what"]) == "device A asks the owner")!;
        var ids = new List<string>();
        for (int i = 0; i < 2; i++)
        {
            var device = new MemoryJobStore(JobTesting.Text(edge["alone"]![0]));
            device.Take(Json(asked["check"]), Json(asked["call"]!["arguments"]), JobTesting.Text(asked["now"]));
            ids.Add(JobTesting.Text(JobTesting.Obj(device.Read())["requests"]![0]!["requestId"]));
        }
        Assert.NotEqual(ids[0], ids[1]);
    }

    // -- two proofs: Ed25519 and ML-DSA-44 ----------------------------------------------

    [Fact]
    public void EveryPostQuantumCaseInTheVector()
    {
        JsonArray cases = Load("edge.json")["postQuantum"]!["cases"]!.AsArray();
        Assert.True(cases.Count >= 20, $"only {cases.Count} cases");
        foreach (JsonNode? one in cases)
        {
            var request = (JsonObject)one!["request"]!.DeepClone();
            string fn = JobTesting.Text(request["fn"]);
            request.Remove("fn");
            string what = JobTesting.Text(one["what"]);
            if (one["error"] is JsonNode error)
            {
                VouchException refused = Assert.Throws<VouchException>(() => Job.Rule(fn, request.ToJsonString()));
                Assert.Contains(JobTesting.Text(error), refused.Message);
            }
            else
            {
                JobTesting.Same(one["answer"], Job.Rule(fn, request.ToJsonString()), what);
            }
        }
    }

    // -- AgentIdentity.JobCard -------------------------------------------------------------

    internal const string Tools = """[{"name":"crm_lookup","arguments":["customer_id"]},{"name":"deploy"}]""";

    private static JsonNode CardJob(string card) => JobTesting.Obj(card)["credentialSubject"]!["intent"]!["policy"]!["job"]!;

    [Fact]
    public void JobCardSignsOnlyOnAYes()
    {
        AgentIdentity owner = AgentIdentity.Create();
        AgentIdentity agent = AgentIdentity.Create();
        var store = new MemoryJobStore();
        JobCardOptions Base(Func<string, string, bool>? approve) => new() { To = agent.Did, Tools = JobVectorsTests.Tools, Target = "acme-dev", Store = store, Approve = approve };
        VouchException nobody = Assert.Throws<VouchException>(() => owner.JobCard("Look up 20 customers", Base(null)));
        Assert.Contains("run: vouch job", nobody.Message);
        VouchException no = Assert.Throws<VouchException>(() => owner.JobCard("Look up 20 customers", Base((_, _) => false)));
        Assert.Contains("said no", no.Message);
        string? screen = null, body = null;
        string card = owner.JobCard("Look up 20 customers", Base((s, b) =>
        {
            screen = s;
            body = b;
            return true;
        }));
        Assert.Contains("Your key is not locked", screen);
        Assert.True(JobTesting.Obj(body!).ContainsKey("lines"));
        Assert.Equal(owner.Did, JobTesting.Text(JobTesting.Obj(card)["issuer"]));
        JobTesting.Same(new JsonObject { ["store"] = store.StoreId }, CardJob(card)["countedAt"], "countedAt");
        Assert.True(owner.Verify(card));
    }

    internal const string Ceiling = """{"version":1,"target":"acme","trust":{"issuers":["did:web:acme.com"]},"rules":[{"did":"*","allow":[{"action":"read_sales","resource":"**"},{"action":"read_salaries","resource":"**","tier":"critical"}]}]}""";

    /// <summary>{action: free, limited or ask} of a drafted card body.</summary>
    internal static Dictionary<string, string> Groups(string body)
    {
        var out_ = new Dictionary<string, string>();
        foreach (JsonNode? line in JobTesting.Obj(body)["lines"]!.AsArray())
        {
            JsonObject l = line!.AsObject();
            string action = JobTesting.Text(l["action"])!;
            out_[action] = l["ask"]?.GetValue<bool>() == true ? "ask" : l.ContainsKey("max") || l.ContainsKey("total") ? "limited" : "free";
        }
        return out_;
    }

    [Fact]
    public void JobCardDraftNeverGoesPastTheOwnersPolicy()
    {
        AgentIdentity owner = AgentIdentity.Create();
        AgentIdentity agent = AgentIdentity.Create();
        string? body = null;
        owner.JobCard("Compare sales and salaries this year", new JobCardOptions
        {
            To = agent.Did, Tools = """[{"name":"run_sql"},{"name":"read_sales"},{"name":"read_salaries"},{"name":"deploy"}]""", Target = "acme", Store = new MemoryJobStore(), Policy = Ceiling,
            Approve = (_, b) => { body = b; return true; },
        });
        Assert.Equal(new Dictionary<string, string> { ["read_sales"] = "free", ["read_salaries"] = "ask" }, Groups(body!));
        // Adversarial: a policy that does not load is refused, not ignored.
        Assert.Throws<VouchException>(() => owner.JobCard("Compare sales", new JobCardOptions
        {
            To = agent.Did, Tools = """[{"name":"run_sql"},{"name":"read_sales"},{"name":"read_salaries"},{"name":"deploy"}]""", Target = "acme", Store = new MemoryJobStore(), Policy = """{"version":9}""",
            Approve = (_, _) => true,
        }));
    }

    [Fact]
    public void JobCardTakesTheOwnersModelThroughTheFloorAndItsEndsIn()
    {
        AgentIdentity owner = AgentIdentity.Create();
        AgentIdentity agent = AgentIdentity.Create();
        string? asked = null;
        string card = owner.JobCard("Look up 20 customers", new JobCardOptions
        {
            To = agent.Did,
            Tools = Tools,
            Target = "acme-dev",
            Store = new MemoryJobStore(),
            EndsIn = 600,
            Suggest = request =>
            {
                asked = request;
                return """{"title":"Look up customers","endsIn":3600,"lines":[{"action":"crm_lookup"},{"action":"deploy"}]}""";
            },
            Approve = (_, _) => true,
        });
        Assert.Equal("Look up 20 customers", JobTesting.Text(JobTesting.Obj(asked!)["prompt"]));
        JsonObject parsed = JobTesting.Obj(card);
        Assert.True(owner.Verify(card));
        TimeSpan lasts = DateTimeOffset.Parse(JobTesting.Text(parsed["validUntil"]), System.Globalization.CultureInfo.InvariantCulture)
            - DateTimeOffset.Parse(JobTesting.Text(parsed["validFrom"]), System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(600, lasts.TotalSeconds);
        // The floor put deploy back behind a yes.
        Assert.Contains("\"ask\":true", parsed["credentialSubject"]!.ToJsonString());
    }

    [Fact]
    public void JobCardSignsWithAKeyHeldElsewhere()
    {
        // The key held elsewhere signs with Ed25519 alone, so the identity has no other key.
        AgentIdentity local = AgentIdentity.Create(postQuantumSuite: "");
        AgentIdentity held = AgentIdentity.FromBackend(local.Did, Jwk(local.PublicKeyB64), input => Convert.FromBase64String(HeartbeatCore.Ed25519Sign(local.SeedB64, input)));
        JobCardOptions Options() => new()
        {
            To = AgentIdentity.Create().Did, Tools = Tools, Target = "acme-dev", Store = new MemoryJobStore(), Approve = (_, _) => true,
        };
        Assert.True(local.Verify(held.JobCard("Look up 20 customers", Options()), StatusCheck.ByCaller, requirePostQuantum: false).Valid);
        string stranger = AgentIdentity.Create().SeedB64;
        AgentIdentity wrong = AgentIdentity.FromBackend(local.Did, Jwk(local.PublicKeyB64), input => Convert.FromBase64String(HeartbeatCore.Ed25519Sign(stranger, input)));
        Assert.Throws<VouchException>(() => wrong.JobCard("Look up 20 customers", Options()));
    }

    [Fact]
    public void JobCardRefusesToolsThatAreNotAList()
    {
        AgentIdentity owner = AgentIdentity.Create();
        Assert.Throws<VouchException>(() => owner.JobCard("Look up", new JobCardOptions
        {
            To = AgentIdentity.Create().Did, Tools = "{}", Target = "acme-dev", Store = new MemoryJobStore(), Approve = (_, _) => true,
        }));
    }

    internal static string Jwk(string publicB64)
        => "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + Convert.ToBase64String(Convert.FromBase64String(publicB64)).TrimEnd('=').Replace('+', '-').Replace('/', '_') + "\"}";

    // -- one call signed under a card, and read at the guard ----------------------

    [Fact]
    public void SigningAndReadingACallAreAsTheVectorSays()
    {
        JsonObject calls = Load("calls.json");
        int ran = 0;
        foreach (JsonNode? one in calls["callIntent"]!.AsArray())
        {
            var request = (JsonObject)one!["request"]!.DeepClone();
            request.Remove("fn");
            if (one["refused"] is JsonValue refused && refused.GetValue<bool>())
                Assert.Throws<VouchException>(() => Job.Rule("job.callIntent", request.ToJsonString()));
            else
                JobTesting.Same(one["answer"], Job.Rule("job.callIntent", request.ToJsonString()), "callIntent");
            ran++;
        }
        foreach (string name in new[] { "readCall", "requests", "lookAlike" })
        {
            foreach (JsonNode? one in calls[name]!.AsArray())
            {
                var request = (JsonObject)one!["request"]!.DeepClone();
                string fn = JobTesting.Text(request["fn"]);
                request.Remove("fn");
                JobTesting.Same(one["answer"], Job.Rule(fn, request.ToJsonString()), name);
                ran++;
            }
        }
        foreach (JsonNode? one in calls["replicaRule"]!.AsArray())
        {
            JsonObject answer = AgentIdentity.GrantRule(new JsonObject { ["fn"] = "replicaRuleBroken", ["intents"] = one!["intents"]!.DeepClone() });
            JobTesting.Same(one["answer"], answer["ok"], "replicaRule");
            ran++;
        }
        Assert.True(ran >= 26, $"only {ran} cases ran");
    }
}

/// <summary>Where a folder store is by default, and a card signed with no store. These set VOUCH_DIR, so nothing else runs beside them.</summary>
[Collection("environment")]
public class JobFolderTests
{
    [Fact]
    public void TheDefaultFolderIsUnderVouchDir()
    {
        using var dir = new JobTesting.VouchDir();
        Assert.Equal(Path.Combine(dir.Root, "jobs", "st_x"), new FileJobStore("st_x").Folder);
        Environment.SetEnvironmentVariable("VOUCH_DIR", "");
        Environment.SetEnvironmentVariable("HOME", Path.Combine(dir.Root, "home"));
        Assert.Equal(Path.Combine(dir.Root, "home", ".vouch", "jobs", "st_x"), new FileJobStore("st_x").Folder);
        Environment.SetEnvironmentVariable("VOUCH_DIR", "~/elsewhere");
        Assert.Equal(Path.Combine(dir.Root, "home", "elsewhere", "jobs", "st_x"), new FileJobStore("st_x").Folder);
    }

    [Fact]
    public void JobCardWithoutAStoreMakesAFolderAndKeepsTheCardThere()
    {
        using var dir = new JobTesting.VouchDir();
        AgentIdentity owner = AgentIdentity.Create();
        string card = owner.JobCard("Look up 20 customers", new JobCardOptions
        {
            To = AgentIdentity.Create().Did, Tools = JobVectorsTests.Tools, Target = "acme-dev", Approve = (_, _) => true,
        });
        string storeId = JobTesting.Text(JobTesting.Obj(card)["credentialSubject"]!["intent"]!["policy"]!["job"]!["countedAt"]!["store"]);
        string folder = Path.Combine(dir.Root, "jobs", storeId);
        Assert.Equal(card, File.ReadAllText(Path.Combine(folder, "card.json")));
        Assert.False(JobTesting.Obj(new FileJobStore(storeId).Read())["stopped"]!.GetValue<bool>());
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.Combine(dir.Root, "jobs")));
    }

    [Fact]
    public void JobCardKeepsTheCardInAFolderStoreItIsGiven()
    {
        using var dir = new JobTesting.VouchDir();
        string storeId = JobTesting.Text(JobTesting.Obj(Job.Rule("job.newIds"))["storeId"]);
        var store = new FileJobStore(storeId, null, create: true);
        string card = AgentIdentity.Create().JobCard("Look up 20 customers", new JobCardOptions
        {
            To = AgentIdentity.Create().Did, Tools = JobVectorsTests.Tools, Target = "acme-dev", Store = store, Approve = (_, _) => true,
        });
        Assert.Equal(card, File.ReadAllText(Path.Combine(store.Folder, "card.json")));
    }
}
