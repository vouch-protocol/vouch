using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

// Every case of test-vectors/pacing/<part>.json, played through the public pacing
// functions. A case the typed inputs cannot hold (a wrong kind of value, say) goes
// to the plain rule call instead.
public partial class PacingRulesTests
{
    private static readonly string[] Parts =
    {
        "ordering", "recursion", "fuse", "dissent", "prereg", "redline", "disclosure", "oversight", "custody",
        "restraint", "post_quantum", "released_5_0_0",
    };

    private static readonly AgentIdentity Key = AgentIdentity.Create();

    // Reads a request's members as the types of a public function.
    private sealed class Read
    {
        private readonly JsonElement _request;
        private readonly HashSet<string> _used = new() { "fn" };
        private bool _fits = true;

        internal Read(JsonElement request) => _request = request;

        internal bool Fits => _fits && _request.EnumerateObject().All(p => _used.Contains(p.Name));

        private JsonElement? Member(string name)
        {
            _used.Add(name);
            return _request.TryGetProperty(name, out JsonElement found) ? found : null;
        }

        private T Lost<T>(T instead)
        {
            _fits = false;
            return instead;
        }

        // A signer under the DID the case names, holding a key of the test's own.
        internal AgentIdentity? Signer(string name)
        {
            string did = Text(name);
            try
            {
                return AgentIdentity.FromBackend(did, LimitShared.Key(Key), Key.SignBytes);
            }
            catch (VouchException)
            {
                return Lost<AgentIdentity?>(null);
            }
        }

        internal string Text(string name)
            => Member(name) is { ValueKind: JsonValueKind.String } found ? found.GetString()! : Lost("");

        // A JSON null cannot be given as a text, so such a case goes to the plain rule.
        internal string Json(string name)
            => Member(name) is { ValueKind: not JsonValueKind.Null } found ? found.GetRawText() : Lost("null");

        private List<JsonElement> List(string name)
            => Member(name) is { ValueKind: JsonValueKind.Array } found
                ? found.EnumerateArray().ToList()
                : Lost(new List<JsonElement>());

        internal List<string> Records(string name)
            => List(name).Select(e => e.ValueKind == JsonValueKind.Null ? Lost("null") : e.GetRawText()).ToList();

        internal List<string> Texts(string name)
            => List(name).Select(e => e.ValueKind == JsonValueKind.String ? e.GetString()! : Lost("")).ToList();

        internal List<long> Wholes(string name)
            => List(name).Select(e => e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out long n) ? n : Lost(0L))
                .ToList();

        internal long Whole(string name)
            => Member(name) is { ValueKind: JsonValueKind.Number } found && found.TryGetInt64(out long n)
                ? n
                : Lost(0L);

        internal double Number(string name)
            => Member(name) is { ValueKind: JsonValueKind.Number } found ? found.GetDouble() : Lost(0.0);

        internal bool Flag(string name)
            => Member(name) is { ValueKind: JsonValueKind.True or JsonValueKind.False } found
                ? found.GetBoolean()
                : Lost(false);

        internal DateTimeOffset Time(string name)
        {
            string text = Text(name);
            return DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal,
                    out DateTimeOffset at) && Pacing.RuleTime(at) == text
                ? at
                : Lost(default(DateTimeOffset));
        }

        // A time the SDK fills with "now" when left out, which a case cannot expect.
        internal DateTimeOffset? Stamped(string name) => Time(name);

        internal Dictionary<string, string> Map(string name)
        {
            if (Member(name) is not { ValueKind: JsonValueKind.Object } found
                || found.EnumerateObject().Any(p => p.Value.ValueKind != JsonValueKind.String))
                return Lost(new Dictionary<string, string>());
            return found.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
        }

        // How the case reads its proofs, as a check's last argument takes it.
        internal string? PostQuantum()
        {
            var given = new JsonObject();
            foreach (string name in new[] { "mldsaKeys", "requirePostQuantum" })
            {
                if (Member(name) is JsonElement found) given[name] = JsonNode.Parse(found.GetRawText());
            }
            return given.Count == 0 ? null : given.ToJsonString();
        }

        private bool Has(string name) => Member(name) is not null;

        internal string? MaybeText(string name) => Has(name) ? Text(name) : null;
        internal string? MaybeJson(string name) => Has(name) ? Json(name) : null;
        internal List<string>? MaybeRecords(string name) => Has(name) ? Records(name) : null;
        internal List<string>? MaybeTexts(string name) => Has(name) ? Texts(name) : null;
        internal List<long>? MaybeWholes(string name) => Has(name) ? Wholes(name) : null;
        internal long? MaybeWhole(string name) => Has(name) ? Whole(name) : null;
        internal double? MaybeNumber(string name) => Has(name) ? Number(name) : null;
        internal bool? MaybeFlag(string name) => Has(name) ? Flag(name) : null;
        internal DateTimeOffset? MaybeTime(string name) => Has(name) ? Time(name) : null;
        internal Dictionary<string, string>? MaybeMap(string name) => Has(name) ? Map(name) : null;
    }

    private static readonly JsonDocumentOptions Deep = new() { MaxDepth = 256 };

    private static JsonObject Parsed(string text) => JsonNode.Parse(text, documentOptions: Deep)!.AsObject();

    private static JsonObject One(string name, JsonNode? value) => new() { [name] = value };
    private static JsonObject OfText(string name, string? value) => One(name, value is null ? null : JsonValue.Create(value));
    private static JsonObject OfJson(string name, string? value)
        => One(name, value is null ? null : JsonNode.Parse(value, documentOptions: Deep));
    private static JsonObject OfFlag(string name, bool value) => One(name, JsonValue.Create(value));
    private static JsonObject OfWhole(string name, long? value) => One(name, value is null ? null : JsonValue.Create(value.Value));
    private static JsonObject OfNumber(string name, double value) => One(name, JsonValue.Create(value));
    private static JsonObject OfTexts(string name, IReadOnlyList<string> value) => One(name, LimitRules.Texts(value));

    // A signed record without its proof, which must be there.
    private static JsonNode Unsigned(JsonNode signed)
    {
        var copy = (JsonObject)signed.DeepClone();
        Assert.True(copy.Remove("proof"), "the record was not signed");
        return copy;
    }

    private static JsonObject OfRecord(string signed) => One("credential", Unsigned(Parsed(signed)));

    private static JsonObject UnsignedWithin(string answer, string name)
    {
        JsonObject o = Parsed(answer);
        if (o[name] is JsonNode record) o[name] = Unsigned(record);
        return o;
    }

    private static JsonObject OfCensus(CensusAnswer got)
    {
        JsonObject? census = got.Census?.ToJson();
        if (census is not null) census["commitment"] = JsonNode.Parse(got.Census!.CommitmentJson);
        return new JsonObject { ["census"] = census, ["reasons"] = LimitRules.Texts(got.Reasons) };
    }

    private static QuorumPolicy Quorum(string policy)
    {
        JsonObject o = Parsed(policy);
        return new QuorumPolicy(LimitRules.Strings(o["holders"]), o["minimum"]!.GetValue<int>());
    }

    // The census, the pace and permission to load, which only the cases with two proofs reach.
    private static readonly Dictionary<string, Func<Read, JsonObject?>> QuorumCalls = new()
    {
        ["pacing.census.buildCensus"] = read => OfCensus(Pacing.BuildCensus(read.Text("operator"),
            read.Records("enrollments"), read.Map("publicKeys"), read.PostQuantum())),
        ["pacing.census.chainCensus"] = read => OfCensus(Pacing.ChainCensus(new Census(Parsed(read.Json("prior"))),
            read.Text("period"), read.Records("enrollments"), read.Records("decommissions"),
            read.Records("priorEnrollments"), read.Map("publicKeys"), read.PostQuantum())),
        ["pacing.pace.verifyEpoch"] = read => OfTexts("reasons", Pacing.VerifyEpoch(read.Json("record"),
            read.Records("endorsements"), Quorum(read.Json("policy")), read.Map("holderPublicKeys"), read.PostQuantum())),
        ["pacing.loadAuth.checkLoad"] = read =>
        {
            LoadDecision got = LoadAuth.CheckLoad(new LoadRequest(read.Json("record"), read.Records("endorsements"),
                Quorum(read.Json("policy")), read.Map("holderPublicKeys"),
                JsonNode.Parse(read.Json("tensors"))!.AsArray().ToDictionary(t => t!["name"]!.GetValue<string>(),
                    t => Convert.FromBase64String(t!["bytes"]!.GetValue<string>())),
                read.Text("deploymentClass"))
            { At = read.Time("at"), PostQuantumJson = read.PostQuantum() });
            return new JsonObject
            {
                ["admitted"] = got.Admitted,
                ["envelope"] = got.Envelope is null ? null : JsonNode.Parse(got.Envelope),
                ["reasons"] = LimitRules.Texts(got.Reasons),
                ["standing"] = got.Standing,
            };
        },
    };

    // The same JSON, whatever the order of its members and the form of its numbers.
    private static bool Same(JsonNode? a, JsonElement b)
    {
        using var document = JsonDocument.Parse(a?.ToJsonString() ?? "null", Deep);
        return Same(document.RootElement, b);
    }

    private static bool Same(JsonElement a, JsonElement b)
    {
        if (a.ValueKind != b.ValueKind) return false;
        switch (a.ValueKind)
        {
            case JsonValueKind.Object:
                return a.EnumerateObject().Count() == b.EnumerateObject().Count()
                    && a.EnumerateObject().All(p => b.TryGetProperty(p.Name, out JsonElement other) && Same(p.Value, other));
            case JsonValueKind.Array:
                return a.GetArrayLength() == b.GetArrayLength()
                    && a.EnumerateArray().Zip(b.EnumerateArray()).All(p => Same(p.First, p.Second));
            case JsonValueKind.String:
                return a.GetString() == b.GetString();
            case JsonValueKind.Number:
                if (a.TryGetInt64(out long x) && b.TryGetInt64(out long y)) return x == y;
                return a.GetDouble() == b.GetDouble();
            default:
                return true;
        }
    }

    private static string? Unsealed(JsonNode? sealedConcern, string key)
        => Pacing.UnsealConcern(sealedConcern!.ToJsonString(), key);

    [Fact]
    public void EveryPacingCaseHoldsThroughThePublicFunctions()
    {
        var answered = new HashSet<string>();
        var failures = new List<string>();
        int cases = 0;
        foreach (string part in Parts)
        {
            JsonElement file = LimitShared.Vector("pacing", part + ".json");
            foreach (JsonElement one in file.GetProperty("cases").EnumerateArray())
            {
                cases++;
                JsonElement request = one.GetProperty("request");
                string rule = request.GetProperty("fn").GetString()!;
                string name = part + ": " + one.GetProperty("name").GetString();
                bool wantsError = one.TryGetProperty("error", out _);
                JsonObject? got;
                bool publicCall = true;
                try
                {
                    got = (QuorumCalls.GetValueOrDefault(rule) ?? Calls[rule])(new Read(request));
                    if (got is null)
                    {
                        publicCall = false;
                        got = LimitRules.Ask(Parsed(request.GetRawText()));
                    }
                }
                catch (Exception e) when (e is VouchException or ArgumentException or InvalidOperationException
                    or JsonException or LimitRefusedException)
                {
                    if (!wantsError) failures.Add($"{name}: {e.Message}");
                    continue;
                }
                if (wantsError)
                {
                    failures.Add($"{name}: answered where an error was expected");
                    continue;
                }
                if (publicCall) answered.Add(rule);
                JsonObject want = Parsed(one.GetProperty("answer").GetRawText());
                // A sealed concern is new each time: open it, and leave out what covers it.
                if (want["sealed"] is JsonNode wantSealed)
                {
                    string key = file.GetProperty("escrowPrivateKey").GetString()!;
                    Assert.Equal(Unsealed(wantSealed, key), Unsealed(got["sealed"], key));
                    foreach (string covered in new[] { "sealed", "entryDigest" })
                    {
                        want.Remove(covered);
                        got.Remove(covered);
                    }
                }
                using var wanted = JsonDocument.Parse(want.ToJsonString(), Deep);
                if (!Same(got, wanted.RootElement))
                    failures.Add($"{name}: got {got.ToJsonString()} want {want.ToJsonString()}");
            }
        }

        // The rules that draw something new, which no case can spell out.
        JsonObject pair = Parsed(Pacing.EscrowKeypair());
        string concern = "{\"subjectDescriptor\":\"s\"}";
        string shut = Pacing.SealConcern(concern, pair["publicKey"]!.GetValue<string>());
        Assert.Equal(concern, Pacing.UnsealConcern(shut, pair["privateKey"]!.GetValue<string>()));
        answered.Add("pacing.dissent.escrowKeypair");
        Assert.NotEqual(Pacing.NewSampleSeed(), Pacing.NewSampleSeed());
        answered.Add("pacing.restraint.newSampleSeed");

        // A signed record from a real signer carries a proof.
        JsonObject review = Parsed(Pacing.HumanReview(Key, "uArtifact"));
        Assert.Equal(Key.Did, review["issuer"]!.GetValue<string>());
        Assert.Equal("eddsa-jcs-2022", review["proof"]!["cryptosuite"]!.GetValue<string>());

        failures.AddRange(Calls.Keys.Except(answered).Select(rule => $"{rule}: its public function never answered a case"));
        Assert.True(failures.Count == 0, $"{failures.Count} failures\n" + string.Join("\n", failures.Take(40)));
        Assert.True(cases > 1000);
    }
}
