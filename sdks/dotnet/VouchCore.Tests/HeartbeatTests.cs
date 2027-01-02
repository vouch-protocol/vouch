using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

internal static class Heartbeats
{
    internal const string Elsewhere = "did:web:vitals.example.com";

    internal static JsonObject Load(string file)
        => (JsonObject)JsonNode.Parse(File.ReadAllText(file), documentOptions: new JsonDocumentOptions { MaxDepth = 256 })!;

    internal static JsonObject Rules(JsonObject request) => HeartbeatCore.Rules(request);

    internal static JsonNode? Copy(JsonNode? value) => value?.DeepClone();

    internal static string Str(JsonNode? value) => value!.GetValue<string>();

    // One value as text with keys in order and numbers as written.
    internal static string Exact(JsonNode? value)
    {
        if (value is null) return "null";
        using var document = JsonDocument.Parse(value.ToJsonString(TrustNative.Writing), new JsonDocumentOptions { MaxDepth = 256 });
        var text = new StringBuilder();
        Write(document.RootElement, text);
        return text.ToString();
    }

    private static void Write(JsonElement value, StringBuilder text)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                text.Append('{');
                foreach (var member in value.EnumerateObject().OrderBy(m => m.Name, StringComparer.Ordinal))
                {
                    text.Append(JsonSerializer.Serialize(member.Name)).Append(':');
                    Write(member.Value, text);
                    text.Append(',');
                }
                text.Append('}');
                break;
            case JsonValueKind.Array:
                text.Append('[');
                foreach (var item in value.EnumerateArray())
                {
                    Write(item, text);
                    text.Append(',');
                }
                text.Append(']');
                break;
            case JsonValueKind.String:
                text.Append(JsonSerializer.Serialize(value.GetString()));
                break;
            default:
                text.Append(value.GetRawText());
                break;
        }
    }

    internal static string Base64OfHex(string hex) => Convert.ToBase64String(Convert.FromHexString(hex));
}

/// <summary>The shared heartbeat vectors, step by step through the core entry.</summary>
public class HeartbeatVectorTests
{
    private static JsonNode? ReasonKind(JsonNode? reason)
    {
        string text = Heartbeats.Str(reason);
        foreach (string prefix in new[] { "schema_invalid:", "canary_chain_error:", "behavioral_digest_invalid:" })
            if (text.StartsWith(prefix, StringComparison.Ordinal)) return JsonValue.Create(prefix);
        return JsonValue.Create(text);
    }

    private static JsonArray Reasons(JsonNode? list) => new(((JsonArray)list!).Select(ReasonKind).ToArray());

    private static JsonNode? Sha(JsonNode? value)
        => value is JsonValue v && v.TryGetValue(out string? text)
            ? JsonValue.Create(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant())
            : Heartbeats.Copy(value);

    private static JsonNode? SessionView(JsonNode? state)
    {
        if (state is not JsonObject kept) return null;
        var view = new JsonObject();
        foreach (var (name, value) in kept)
        {
            if (name == "last_heartbeat") view["last_heartbeat_sha256"] = Sha(value);
            else if (name == "evidence")
                view["evidence_sha256"] = new JsonArray((value as JsonArray ?? new JsonArray()).Select(Sha).ToArray());
            else view[name] = Heartbeats.Copy(value);
        }
        return view;
    }

    private static JsonObject LineageView(JsonObject view)
    {
        JsonNode? head = null;
        if (view["head"] is JsonObject h)
            head = new JsonObject
            {
                ["session"] = Heartbeats.Copy(h["session"]),
                ["key"] = Heartbeats.Copy(h["key"]),
                ["opening_sha256"] = Sha(h["opening"]),
            };
        var seen = new JsonObject { ["head"] = head, ["frozenKeys"] = Heartbeats.Copy(view["frozenKeys"]) };
        if (view["authority"] is JsonArray { Count: > 0 } authority) seen["authority"] = authority.DeepClone();
        return seen;
    }

    private static JsonObject AnswerView(JsonObject answer, bool quorum)
    {
        JsonNode? pass = Heartbeats.Copy(answer["livePass"]);
        if (!quorum && pass is JsonObject p) p.Remove("id");
        return new JsonObject
        {
            ["ok"] = Heartbeats.Copy(answer["ok"]),
            ["reasons"] = Reasons(answer["reasons"]),
            ["warnings"] = Heartbeats.Copy(answer["warnings"]),
            ["evidence"] = new JsonArray(((JsonArray)answer["evidence"]!)
                .Select(e => (JsonNode?)JsonValue.Create(Vouch.Canonicalize(e!.ToJsonString(TrustNative.Writing)))).ToArray()),
            ["equivocation"] = Heartbeats.Copy(answer["equivocation"]),
            ["lineageHead"] = Heartbeats.Copy(answer["lineageHead"]),
            ["livePass"] = pass,
        };
    }

    private static JsonNode ExpectView(JsonNode expect, bool quorum)
    {
        var want = (JsonObject)expect.DeepClone();
        want["reasons"] = Reasons(expect["reasons"]);
        if (!quorum && want["livePass"] is JsonObject p) p.Remove("id");
        return want;
    }

    private static void Play(JsonObject scenario)
    {
        string name = Heartbeats.Str(scenario["name"]);
        bool quorum = scenario["settings"]!["quorumMembers"] is JsonArray { Count: > 0 };
        var settings = (JsonObject)scenario["settings"]!.DeepClone();
        settings["agentKeys"] = Heartbeats.Copy(scenario["agentKeys"]);
        settings["revoked"] = Heartbeats.Copy(scenario["revoked"]);
        var steps = (JsonArray)scenario["steps"]!;
        var start = new JsonObject
        {
            ["fn"] = "vitalsStart",
            ["settings"] = settings,
            ["now"] = Heartbeats.Copy(steps[0]!["now"]),
            ["asText"] = true,
        };
        if (scenario.ContainsKey("journal")) start["journal"] = Heartbeats.Copy(scenario["journal"]);
        string vitals = Heartbeats.Str(Heartbeats.Rules(start)["vitals"]);

        JsonObject Step(string now, JsonNode request)
        {
            var result = Heartbeats.Rules(new JsonObject
            {
                ["fn"] = "vitalsStep",
                ["vitals"] = vitals,
                ["now"] = now,
                ["event"] = request.DeepClone(),
            });
            vitals = Heartbeats.Str(result["vitals"]);
            return (JsonObject)result["answer"]!;
        }

        for (int number = 0; number < steps.Count; number++)
        {
            var step = (JsonObject)steps[number]!;
            string now = Heartbeats.Str(step["now"]);
            var request = (JsonObject)step["event"]!;
            var got = new JsonObject();
            var want = new JsonObject();
            foreach (string key in new[] { "expect", "session", "lineage" })
                if (step.ContainsKey(key)) want[key] = Heartbeats.Copy(step[key]);
            // What the service keeps for the job pass, which the view leaves out.
            if (want["session"] is JsonObject kept)
                foreach (string own in new[] { "session_key", "session_mldsa_key", "job_restart_commitment", "job_clean" })
                    kept.Remove(own);
            JsonNode Session(string did, string sid)
                => Step(now, new JsonObject { ["type"] = "session", ["did"] = did, ["sessionId"] = sid });
            JsonObject Lineage(string did) => Step(now, new JsonObject { ["type"] = "lineage", ["did"] = did });
            switch (Heartbeats.Str(request["type"]))
            {
                case "heartbeat":
                    got["expect"] = AnswerView(Step(now, request), quorum);
                    want["expect"] = ExpectView(step["expect"]!, quorum);
                    string? subject = null, session = null;
                    try
                    {
                        var body = JsonNode.Parse(Heartbeats.Str(request["request"]),
                            documentOptions: new JsonDocumentOptions { MaxDepth = 256 })!;
                        (body["subject_did"] as JsonValue)?.TryGetValue(out subject);
                        (body["session_id"] as JsonValue)?.TryGetValue(out session);
                    }
                    catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
                    {
                        // A request that cannot be read leaves no state to compare.
                        subject = null;
                    }
                    if (subject is not null && session is not null)
                    {
                        got["session"] = SessionView(Session(subject, session)["session"]);
                        got["lineage"] = LineageView(Lineage(subject));
                    }
                    break;
                case "authorityState":
                    got["expect"] = Step(now, request).DeepClone();
                    break;
                case "reset":
                    got["expect"] = Step(now, request).DeepClone();
                    string agent = Heartbeats.Str(request["did"]);
                    if (request["sessionId"] is JsonValue reset)
                        got["session"] = SessionView(Session(agent, Heartbeats.Str(reset))["session"]);
                    got["lineage"] = LineageView(Lineage(agent));
                    break;
                default:
                    Assert.Fail($"{name}: unknown event");
                    break;
            }
            string g = Heartbeats.Exact(got), w = Heartbeats.Exact(want);
            Assert.True(g == w, $"{name}, step {number}\n got: {g}\nwant: {w}");
        }
    }

    [Theory]
    [InlineData("heartbeat-vitals-vector.json")]
    [InlineData("heartbeat-vitals-random.json")]
    [InlineData("heartbeat-vitals-both-signatures.json")]
    public void TheVitalsServiceAnswersAsTheReference(string file)
    {
        var cases = (JsonArray)Heartbeats.Load(file)["cases"]!;
        Assert.NotEmpty(cases);
        foreach (var scenario in cases) Play((JsonObject)scenario!);
    }

    private static void PlayAgent(JsonObject vector, JsonObject scenario)
    {
        string name = Heartbeats.Str(scenario["name"]);
        var spec = (JsonObject)scenario["agent"]!;
        var key = vector["keys"]![Heartbeats.Str(spec["key"])]!;
        string seed = Heartbeats.Base64OfHex(Heartbeats.Str(key["seed"]));
        var start = new JsonObject
        {
            ["fn"] = "agentStart",
            ["publicKey"] = Heartbeats.Copy(key["publicKey"]),
            ["asText"] = true,
        };
        foreach (string field in new[] { "did", "sessionId", "audience", "earlierReveals", "predecessor", "authorityState", "postQuantum" })
            start[field] = Heartbeats.Copy(spec[field]);
        string? store = scenario["lineageStore"]?.GetValue<string>();
        if (store is not null)
            start["lineage"] = new JsonObject
            {
                ["file"] = store == "file" ? Heartbeats.Copy(scenario["lineageFileAtStart"]) : null,
                ["create"] = store == "create",
            };
        string agent = Heartbeats.Str(Heartbeats.Rules(start)["agent"]);
        string? kept = null;
        var secrets = ((JsonArray)scenario["secrets"]!).Select(Heartbeats.Str).ToArray();
        int used = 0;

        JsonObject Step(JsonObject request)
            => Heartbeats.Rules(new JsonObject { ["fn"] = "agentStep", ["agent"] = agent, ["event"] = request });

        JsonNode? Signed(JsonObject request, bool good)
        {
            JsonObject result = Step(request);
            if (result["sign"] is not JsonObject sign)
            {
                agent = Heartbeats.Str(result["agent"]);
                return null;
            }
            string signature = good
                ? HeartbeatCore.Ed25519Sign(seed, Convert.FromBase64String(Heartbeats.Str(sign["signingInput"])))
                : Convert.ToBase64String(new byte[64]);
            JsonObject done = Heartbeats.Rules(new JsonObject
            {
                ["fn"] = "agentStep",
                ["agent"] = Heartbeats.Str(result["agent"]),
                ["event"] = new JsonObject { ["type"] = "signed", ["signature"] = signature },
            });
            agent = Heartbeats.Str(done["agent"]);
            return done["request"]!.DeepClone();
        }

        JsonNode? Build(JsonNode now, bool good)
        {
            string fresh = secrets[used++];
            JsonNode? sent = Signed(new JsonObject
            {
                ["type"] = "build",
                ["now"] = now.DeepClone(),
                ["commitment"] = HeartbeatCore.CanaryCommitment(fresh),
                ["reveal"] = kept,
            }, good);
            if (good) kept = fresh;
            return sent;
        }

        var steps = (JsonArray)scenario["steps"]!;
        for (int number = 0; number < steps.Count; number++)
        {
            var step = (JsonObject)steps[number]!;
            string action = Heartbeats.Str(step["do"]);
            if (action == "record")
            {
                agent = Heartbeats.Str(Step(new JsonObject
                {
                    ["type"] = "record",
                    ["actions"] = Heartbeats.Copy(step["actions"]),
                    ["calls"] = Heartbeats.Copy(step["calls"]),
                    ["now"] = Heartbeats.Copy(step["now"]),
                })["agent"]);
                continue;
            }
            JsonObject result;
            try
            {
                switch (action)
                {
                    case "build":
                        result = new JsonObject { ["request"] = Build(step["now"]!, true) };
                        break;
                    case "buildFails":
                        bool failed = false;
                        try { Build(step["now"]!, false); }
                        catch (VouchException) { failed = true; }
                        result = new JsonObject { ["error"] = failed };
                        break;
                    case "resend":
                    case "openingResend":
                        result = new JsonObject
                        {
                            ["request"] = Signed(new JsonObject { ["type"] = action, ["now"] = Heartbeats.Copy(step["now"]) }, true),
                        };
                        break;
                    case "newSession":
                        var next = new JsonObject { ["type"] = "newSession", ["sessionId"] = Heartbeats.Copy(step["sessionId"]) };
                        if (step.ContainsKey("follow")) next["follow"] = Heartbeats.Copy(step["follow"]);
                        JsonObject opened = Step(next);
                        agent = Heartbeats.Str(opened["agent"]);
                        kept = null;
                        result = new JsonObject { ["sessionId"] = Heartbeats.Copy(opened["sessionId"]) };
                        break;
                    case "follow":
                    case "confirm":
                        agent = Heartbeats.Str(Step(new JsonObject { ["type"] = action, ["sessionId"] = Heartbeats.Copy(step["sessionId"]) })["agent"]);
                        result = new JsonObject { ["error"] = false };
                        break;
                    case "dropAudience":
                    case "adoptAudience":
                        JsonObject moved = Step(new JsonObject { ["type"] = action, ["audience"] = Heartbeats.Copy(step["audience"]) });
                        agent = Heartbeats.Str(moved["agent"]);
                        result = new JsonObject { ["changed"] = Heartbeats.Copy(moved["changed"]) };
                        break;
                    case "authorityState":
                        agent = Heartbeats.Str(Step(new JsonObject { ["type"] = action, ["state"] = Heartbeats.Copy(step["state"]) })["agent"]);
                        result = new JsonObject { ["error"] = false };
                        break;
                    default:
                        throw new InvalidOperationException($"{name}: unknown step {action}");
                }
            }
            catch (VouchException e)
            {
                result = new JsonObject { ["error"] = true, ["message"] = e.Message };
            }
            var view = (JsonObject)JsonNode.Parse(agent)!;
            var got = new JsonObject { ["expect"] = result, ["intervalIndex"] = Heartbeats.Copy(view["intervalIndex"]) };
            if (store is not null) got["lineageFile"] = Heartbeats.Copy(view["lineage"]?["text"]);
            var want = new JsonObject();
            foreach (string field in new[] { "expect", "lineageFile", "intervalIndex" })
                if (step.ContainsKey(field)) want[field] = Heartbeats.Copy(step[field]);
            string g = Heartbeats.Exact(got), w = Heartbeats.Exact(want);
            Assert.True(g == w, $"{name}, step {number} ({action})\n got: {g}\nwant: {w}");
        }
        Assert.Equal(secrets.Length, used);
    }

    [Fact]
    public void TheAgentSignsAsTheReference()
    {
        var vector = Heartbeats.Load("heartbeat-agent-vector.json");
        var cases = (JsonArray)vector["cases"]!;
        Assert.NotEmpty(cases);
        foreach (var scenario in cases) PlayAgent(vector, (JsonObject)scenario!);
    }
}

/// <summary>What an agent's heartbeat timer does about a vitals service's answer.</summary>
public class HeartbeatAnswerTests
{
    private static readonly JsonObject Keys = (JsonObject)Heartbeats.Load("heartbeat-agent-vector.json")["keys"]!;
    private static readonly string Seed = Heartbeats.Base64OfHex(Heartbeats.Str(Keys["agent-1"]!["seed"]));
    private static readonly string PublicKey = Heartbeats.Str(Keys["agent-1"]!["publicKey"]);
    private static readonly string Did = "did:key:" + PublicKey;

    private static string Sid(int n) => $"urn:uuid:00000000-0000-4000-8000-{n:x12}";

    private static JsonObject Start(string session, string? predecessor = null, string? did = null, string? publicKey = null)
    {
        var request = new JsonObject
        {
            ["fn"] = "agentStart",
            ["did"] = did ?? Did,
            ["publicKey"] = publicKey ?? PublicKey,
            ["sessionId"] = session,
            ["audience"] = Heartbeats.Elsewhere,
            ["postQuantum"] = false,
        };
        if (predecessor == "genesis") request["predecessor"] = "genesis";
        else if (predecessor is not null) request["predecessor"] = new JsonObject { ["session"] = predecessor };
        return (JsonObject)Heartbeats.Rules(request)["agent"]!.DeepClone();
    }

    private static JsonObject Step(JsonNode agent, JsonObject request)
        => Heartbeats.Rules(new JsonObject { ["fn"] = "agentStep", ["agent"] = agent.DeepClone(), ["event"] = request });

    // The agent after it built and signed its next heartbeat, and that heartbeat.
    private static (JsonNode Agent, JsonNode Heartbeat) Beat(JsonNode agent, string? seed = null)
    {
        var built = Step(agent, new JsonObject
        {
            ["type"] = "build",
            ["now"] = "2026-03-01T12:00:00Z",
            ["commitment"] = HeartbeatCore.CanaryCommitment(HeartbeatCore.CanarySecret()),
        });
        string signature = HeartbeatCore.Ed25519Sign(seed ?? Seed,
            Convert.FromBase64String(Heartbeats.Str(built["sign"]!["signingInput"])));
        var done = Step(built["agent"]!, new JsonObject { ["type"] = "signed", ["signature"] = signature });
        return (done["agent"]!.DeepClone(), done["request"]!.DeepClone());
    }

    private static JsonObject Answer(JsonNode agent, JsonObject given)
        => Step(agent, new JsonObject { ["type"] = "answer", ["answer"] = given, ["newSessionId"] = Sid(99) });

    private static JsonObject Refusal(params string[] reasons)
        => new() { ["ok"] = false, ["reasons"] = new JsonArray(reasons.Select(r => (JsonNode?)JsonValue.Create(r)).ToArray()) };

    private static JsonObject Head(string reason, JsonObject head)
    {
        var said = Refusal(reason);
        said["lineageHead"] = head;
        return said;
    }

    private static JsonObject HeadOf(int session, JsonNode? opening = null)
    {
        var head = new JsonObject { ["session"] = Sid(session) };
        if (opening is not null) head["opening"] = opening.DeepClone();
        return head;
    }

    private static string Outcome(JsonObject answer) => Heartbeats.Str(answer["outcome"]);

    private static bool Resend(JsonObject answer) => answer["resend"]!.GetValue<bool>();

    private static string Session(JsonObject answer) => Heartbeats.Str(answer["sessionId"]);

    private static string Problem(JsonObject answer) => Heartbeats.Str(answer["problem"]);

    private static string PredecessorAfter(JsonObject answer)
        => Heartbeats.Str(Beat(answer["agent"]!).Heartbeat["predecessor"]!["session"]);

    [Fact]
    public void AnAcceptedHeartbeatIsAPass()
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var result = Answer(agent, new JsonObject { ["ok"] = true, ["livePass"] = new JsonObject() });
        Assert.Equal("pass", Outcome(result));
        Assert.False(Resend(result));
        Assert.Equal(Sid(1), Session(result));
    }

    [Fact]
    public void AnOkAnswerWithNoLivePassIsNotAPass()
    {
        var (agent, _) = Beat(Start(Sid(1)));
        Assert.Equal("refused", Outcome(Answer(agent, new JsonObject { ["ok"] = true })));
        var renamed = new JsonObject { ["ok"] = true, ["live_pass"] = new JsonObject() };
        Assert.Equal("refused", Outcome(Answer(agent, renamed)));
    }

    [Theory]
    [InlineData("canary_chain_broken", "chainBroken")]
    [InlineData("agent_frozen", "frozen")]
    public void ABrokenChainOrAFrozenAgentStartsNothing(string reason, string outcome)
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var result = Answer(agent, Refusal(reason));
        Assert.Equal(outcome, Outcome(result));
        Assert.True(Resend(result));
        Assert.Equal(Sid(1), Session(result));
        Assert.Contains(reason, Problem(result));
    }

    [Theory]
    [InlineData("session_lapsed")]
    [InlineData("missed_heartbeats:3>2")]
    [InlineData("missed_heartbeats_unverifiable")]
    [InlineData("session_superseded")]
    public void ALapseStartsANewSessionThatFollowsThisOne(string reason)
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var result = Answer(agent, Refusal(reason));
        Assert.Equal("newSession", Outcome(result));
        Assert.False(Resend(result));
        Assert.Equal(Sid(99), Session(result));
        Assert.Equal(Sid(1), PredecessorAfter(result));
    }

    [Fact]
    public void AnotherRefusalSendsTheSameHeartbeatAgain()
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var said = Refusal("request_too_old");
        said["words"] = "Too old.";
        var result = Answer(agent, said);
        Assert.Equal("refused", Outcome(result));
        Assert.True(Resend(result));
        Assert.Equal("Too old.", Problem(result));
    }

    [Fact]
    public void ASessionWithNoPredecessorFollowsTheChainHead()
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var result = Answer(agent, Head("lineage_required", HeadOf(5)));
        Assert.Equal("newSession", Outcome(result));
        Assert.Equal(Sid(5), PredecessorAfter(result));
    }

    [Fact]
    public void ASessionThatNamedItsPredecessorSendsItsOpeningsInstead()
    {
        var (agent, _) = Beat(Start(Sid(2), Sid(1)));
        var result = Answer(agent, Head("lineage_required", HeadOf(5)));
        Assert.Equal("refused", Outcome(result));
        Assert.True(Resend(result));
        Assert.Equal(Sid(2), Session(result));
        Assert.True(result["agent"]!["attachLineage"]!.GetValue<bool>());
    }

    [Fact]
    public void AChainHeadThisAgentNeverSignedIsAKeyCopy()
    {
        // Another holder of the same key opened a session first.
        var theirs = Beat(Start(Sid(7), "genesis")).Heartbeat;
        var (agent, _) = Beat(Start(Sid(1), "genesis"));
        var result = Answer(agent, Head("predecessor_mismatch", HeadOf(7, theirs)));
        Assert.Equal("keyCopy", Outcome(result));
        Assert.Equal(Sid(1), Session(result));
        // Its own opening as the head is no key copy.
        var (mine, own) = Beat(Start(Sid(8), "genesis"));
        Assert.NotEqual("keyCopy", Outcome(Answer(mine, Head("predecessor_mismatch", HeadOf(8, own)))));
    }

    [Fact]
    public void ASupersededSessionIsFollowedByANewOne()
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var result = Answer(agent, Refusal("session_superseded"));
        Assert.Equal("newSession", Outcome(result));
        Assert.Equal(Sid(99), Session(result));
        Assert.Contains("session_superseded", Problem(result));
        Assert.Equal(Sid(1), PredecessorAfter(result));
    }

    [Theory]
    [InlineData("lineage_required")]
    [InlineData("predecessor_mismatch")]
    [InlineData("predecessor_lapsed")]
    public void ALineageRefusalWithNoHeadSendsTheOpenings(string reason)
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var result = Answer(agent, Refusal(reason));
        Assert.Equal("refused", Outcome(result));
        Assert.True(Resend(result));
        Assert.Equal(Sid(1), Session(result));
        Assert.True(result["agent"]!["attachLineage"]!.GetValue<bool>());
    }

    [Fact]
    public void AHeadSignedByAnUnknownKeyIsNoKeyCopy()
    {
        var other = Keys["vitals-1"]!;
        var stranger = Start(Sid(7), "genesis", "did:web:agent.example.com", Heartbeats.Str(other["publicKey"]));
        var theirs = Beat(stranger, Heartbeats.Base64OfHex(Heartbeats.Str(other["seed"]))).Heartbeat;
        var (agent, _) = Beat(Start(Sid(1), "genesis"));
        Assert.NotEqual("keyCopy", Outcome(Answer(agent, Head("predecessor_mismatch", HeadOf(7, theirs)))));
    }

    [Fact]
    public void AHeadSignedUnderAnotherKeyNameIsAKeyCopy()
    {
        var theirs = (JsonObject)Beat(Start(Sid(7), "genesis")).Heartbeat;
        theirs.Remove("proof");
        var renamed = JsonNode.Parse(Vouch.AttachProof(theirs.ToJsonString(), Seed, Did + "#second", "2026-03-01T12:00:00Z"))!;
        var (agent, _) = Beat(Start(Sid(1), "genesis"));
        Assert.Equal("keyCopy", Outcome(Answer(agent, Head("predecessor_mismatch", HeadOf(7, renamed)))));
    }

    private static JsonObject Proof(JsonNode? a, JsonNode? b) => new()
    {
        ["type"] = "VouchHeartbeatEquivocation",
        ["agent"] = Did,
        ["heartbeats"] = new JsonArray(a?.DeepClone(), b?.DeepClone()),
    };

    private static string Frozen(JsonNode agent, JsonNode? proof)
    {
        var said = Refusal("agent_frozen");
        said["equivocation"] = proof?.DeepClone();
        return Problem(Answer(agent, said));
    }

    [Fact]
    public void OnlyAProvenFreezeSaysToRotateTheKey()
    {
        var (mine, one) = Beat(Start(Sid(1), Sid(0)));
        var theirsA = Beat(Start(Sid(7), Sid(0))).Heartbeat;
        var theirsB = Beat(Start(Sid(8), Sid(0))).Heartbeat;
        Assert.EndsWith("(proven): rotate the key", Frozen(mine, Proof(theirsA, theirsB)));

        var next = Step(mine, new JsonObject { ["type"] = "newSession", ["sessionId"] = Sid(2), ["follow"] = Sid(0) });
        var (again, two) = Beat(next["agent"]!);
        Assert.Contains("both openings in the proof are this agent's own", Frozen(again, Proof(one, two)));

        string said = Frozen(Start(Sid(3)), Proof(theirsA, theirsB));
        Assert.Contains("keeps no record of the openings", said);
        Assert.DoesNotContain("rotate", said);

        foreach (var bad in new JsonNode?[] { null, Proof(theirsA, theirsA), new JsonObject { ["agent"] = Did } })
            Assert.EndsWith("shows no proof that holds under this agent's key", Frozen(again, bad));
    }

    [Fact]
    public void ABrokenChainClaimSaysWhetherItWasProven()
    {
        var (agent, own) = Beat(Start(Sid(1)));
        var theirs = Beat(Start(Sid(1))).Heartbeat;
        string Broken(JsonNode? evidence)
        {
            var said = Refusal("canary_chain_broken");
            said["evidence"] = evidence?.DeepClone();
            var result = Answer(agent, said);
            Assert.Equal("chainBroken", Outcome(result));
            return Problem(result);
        }
        Assert.Contains("never signed: a second copy", Broken(new JsonArray(theirs.DeepClone())));
        var changed = (JsonObject)own.DeepClone();
        changed["interval_index"] = 5;
        foreach (var unchecked_ in new JsonNode?[]
        {
            new JsonArray(own.DeepClone()), new JsonArray(changed), new JsonArray(), null, new JsonArray("x"),
        })
            Assert.Contains("could not be checked", Broken(unchecked_));
    }

    [Fact]
    public void WhatAServiceSaysIsCutAndEscaped()
    {
        var (agent, _) = Beat(Start(Sid(1)));
        var said = Refusal("a\nb\u202e");
        said["words"] = new string('x', 500);
        Assert.Equal(new string('x', 200), Problem(Answer(agent, said)));
        Assert.EndsWith(@"canary_chain_broken, a\nb\u202e", Problem(Answer(agent, Refusal("canary_chain_broken", "a\nb\u202e"))));
    }
}

/// <summary>Heartbeats through the SDK, and what an attacker tries.</summary>
public class HeartbeatSdkTests : IDisposable
{
    private readonly List<AgentIdentity> _made = new();

    private AgentIdentity Agent()
    {
        var agent = AgentIdentity.Create();
        _made.Add(agent);
        return agent;
    }

    public void Dispose()
    {
        foreach (var agent in _made) agent.StopHeartbeats();
    }

    // A service that knows the second key of the agent.
    private Vitals Knowing(AgentIdentity agent, double? every = null, JsonObject? settings = null)
    {
        var vitals = new Vitals(Agent(), every, settings);
        vitals.TrustAgent(agent);
        return vitals;
    }

    private static HeartbeatRefused Refused(Vitals vitals, JsonObject heartbeat)
        => Assert.Throws<HeartbeatRefused>(() => vitals.Check(heartbeat));

    [Fact]
    public void AHeartbeatGetsALivePassAndSoDoesTheNext()
    {
        var a = Agent();
        var vitals = Knowing(a);
        var pass = vitals.Check(a.Heartbeat(vitals.Did));
        Assert.Contains("LivePass", pass["type"]!.ToJsonString());
        Assert.Equal(a.Did, pass["credentialSubject"]!["id"]!.GetValue<string>());
        Assert.NotNull(pass["proof"]);
        vitals.Check(a.Heartbeat(vitals.Did).ToJsonString());
        vitals.Check(a.Heartbeat(vitals.Did, retry: false));
    }

    [Fact]
    public void AChangedOrUnsignedHeartbeatIsRefused()
    {
        var a = Agent();
        var vitals = Knowing(a);
        var hb = a.Heartbeat(vitals.Did);
        var changed = (JsonObject)hb.DeepClone();
        changed["behavioralDigest"]!["apiCalls"] = 99;
        Assert.Equal(new[] { "signature_invalid" }, Refused(vitals, changed).Reasons);
        var unsigned = (JsonObject)hb.DeepClone();
        unsigned.Remove("proof");
        Assert.Equal(new[] { "signature_missing" }, Refused(vitals, unsigned).Reasons);
    }

    [Fact]
    public void TheSameHeartbeatTwiceIsRefused()
    {
        var a = Agent();
        var vitals = Knowing(a);
        var hb = a.Heartbeat(vitals.Did);
        vitals.Check(hb);
        var refused = Refused(vitals, hb);
        Assert.StartsWith("stale_interval_index", refused.Reasons[0]);
        Assert.Contains("already has a later heartbeat", refused.Message);
        Assert.False(refused.Answer["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void AnotherAgentsNameIsRefused()
    {
        AgentIdentity a = Agent(), b = Agent();
        var vitals = Knowing(a);
        var hb = a.Heartbeat(vitals.Did);
        hb["subject_did"] = b.Did;
        Assert.StartsWith("signature_", Refused(vitals, hb).Reasons[0]);
    }

    [Fact]
    public void AHeartbeatForAnotherServiceIsRefused()
    {
        var a = Agent();
        Vitals one = Knowing(a), two = Knowing(a);
        Assert.Equal(new[] { "audience_mismatch" }, Refused(two, a.Heartbeat(one.Did)).Reasons);
        var moved = Assert.Throws<VouchException>(() => a.Heartbeat(two.Did));
        Assert.Contains("already sends its heartbeats to", moved.Message);
    }

    [Fact]
    public void AHeartbeatToItselfIsRefused()
    {
        var a = Agent();
        var own = Assert.Throws<VouchException>(() => a.Heartbeat(a.Did));
        Assert.Contains("cannot be its own vitals service", own.Message);
        Assert.Throws<VouchException>(() => a.StartHeartbeats(new Vitals(a)));
        // A heartbeat made by hand under the service's own DID and key.
        var vitals = new Vitals(a, requirePostQuantum: false);
        var start = Heartbeats.Rules(new JsonObject
        {
            ["fn"] = "agentStart",
            ["asText"] = true,
            ["did"] = a.Did,
            ["publicKey"] = a.Did.Substring("did:key:".Length),
            ["sessionId"] = "urn:uuid:00000000-0000-4000-8000-000000000001",
            ["audience"] = vitals.Did,
            ["postQuantum"] = false,
        });
        var (commitment, reveal) = new CanaryChain().Next();
        var built = Heartbeats.Rules(new JsonObject
        {
            ["fn"] = "agentStep",
            ["agent"] = start["agent"]!.DeepClone(),
            ["event"] = new JsonObject
            {
                ["type"] = "build", ["now"] = HeartbeatCore.Now(), ["commitment"] = commitment, ["reveal"] = reveal,
            },
        });
        byte[] signature = a.SignBytes(Convert.FromBase64String(built["sign"]!["signingInput"]!.GetValue<string>()));
        var done = Heartbeats.Rules(new JsonObject
        {
            ["fn"] = "agentStep",
            ["agent"] = built["agent"]!.DeepClone(),
            ["event"] = new JsonObject { ["type"] = "signed", ["signature"] = Convert.ToBase64String(signature) },
        });
        Assert.Equal(new[] { "subject_is_vitals" }, Refused(vitals, (JsonObject)done["request"]!).Reasons);
    }

    [Fact]
    public void HeartbeatsOutOfOrderAreRefused()
    {
        var a = Agent();
        var vitals = Knowing(a);
        var session = new HeartbeatSession(a, vitals.Did);
        JsonObject first = session.Build(), second = session.Build(), third = session.Build();
        vitals.Check(first);
        vitals.Check(third);
        Assert.StartsWith("stale_interval_index", Refused(vitals, second).Reasons[0]);
    }

    [Fact]
    public void ALapsedSessionIsRefused()
    {
        var a = Agent();
        var vitals = Knowing(a, settings: new JsonObject { ["maxMissed"] = 0 });
        var session = new HeartbeatSession(a, vitals.Did);
        var first = session.Build();
        session.Build();
        var third = session.Build();
        vitals.Check(first);
        Assert.Equal(new[] { "missed_heartbeats:1>0" }, Refused(vitals, third).Reasons);
        Assert.Equal(new[] { "session_lapsed" }, Refused(vitals, session.Build()).Reasons);
    }

    [Fact]
    public void TheServiceKeepsSessionsAndTheOperatorCanResetThem()
    {
        var a = Agent();
        var vitals = Knowing(a, every: 30);
        var session = new HeartbeatSession(a, new[] { vitals.Did });
        session.RecordAction("submit_claim:HC-001");
        session.RecordApiCall("claims", tokens: 12, resource: "claims/1");
        var first = session.Build();
        Assert.Contains("\"lastCallAt\":\"", first.ToJsonString());
        Assert.DoesNotContain("intentDriftScore", first.ToJsonString());
        vitals.Check(first);
        session.Confirm(session.SessionId);
        session.CheckTo(vitals.Did);
        Assert.NotEmpty(vitals.KnownSessions());
        Assert.NotNull(vitals.SessionState(a.Did, session.SessionId));
        Assert.NotNull(vitals.Lineage(a.Did)["head"]);
        Assert.False(vitals.ResetSession(a.Did, session.SessionId));
        Assert.Equal(0, vitals.ResetAuthority(a.Did));
        Assert.False(vitals.RotateAgentKey(a.Did, HeartbeatCore.Multikey(Agent())));
        Assert.False(vitals.PushAuthorityState(new JsonObject()).Kept);
        Assert.Throws<VouchException>(() => vitals.RotateAgentKey(a.Did, "not a key"));
        string before = session.SessionId;
        Assert.NotEqual(before, session.StartNewSession());
        Assert.Equal(0, session.IntervalIndex);
    }

    [Fact]
    public void AVitalsServiceRefusesSettingsItCannotUse()
    {
        var me = Agent();
        Assert.Throws<VouchException>(() => new Vitals(me, every: 0));
        Assert.Throws<VouchException>(() => new Vitals(me, every: double.NaN));
        Assert.Throws<VouchException>(() => new Vitals(me, settings: new JsonObject { ["refuseOwn"] = false }));
        Assert.Throws<VouchException>(() => me.StartHeartbeats(Heartbeats.Elsewhere, h => h, every: -1));
    }

    [Fact]
    public void ASignerThatFailsMovesNothing()
    {
        var key = Heartbeats.Load("heartbeat-agent-vector.json")["keys"]!["agent-1"]!;
        string seed = Heartbeats.Base64OfHex(Heartbeats.Str(key["seed"]));
        string publicKey = Heartbeats.Str(key["publicKey"]);
        bool fail = false;
        var a = AgentIdentity.FromBackend("did:key:" + publicKey, publicKey, input =>
            fail ? throw new InvalidOperationException("locked")
                : Convert.FromBase64String(HeartbeatCore.Ed25519Sign(seed, input)));
        var vitals = new Vitals(Agent(), requirePostQuantum: false);
        var refused = Assert.Throws<VouchException>(() => new HeartbeatSession(a, vitals.Did));
        Assert.Contains("postQuantum: false", refused.Message);
        var session = new HeartbeatSession(a, vitals.Did, postQuantum: false);
        vitals.Check(session.Build());
        fail = true;
        Assert.Throws<VouchException>(() => session.Build());
        Assert.Equal(1, session.IntervalIndex);
        fail = false;
        // The chain did not move either: the service accepts the next one.
        vitals.Check(session.Build());
    }

    [Fact]
    public void ACanaryStepThatDoesNotFollowTheChainIsRefused()
    {
        var session = new HeartbeatSession(Agent(), Heartbeats.Elsewhere);
        session.Build();
        typeof(HeartbeatSession)
            .GetField("_chain", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .SetValue(session, new CanaryChain());
        var refused = Assert.Throws<VouchException>(() => session.Build());
        Assert.Contains("must show the canary secret", refused.Message);
        Assert.Equal(1, session.IntervalIndex);
    }

    [Fact]
    public void TheCanaryChainShowsWhatItPromised()
    {
        var chain = new CanaryChain();
        var first = chain.Peek();
        Assert.Null(first.Reveal);
        Assert.False(chain.HasPendingReveal);
        chain.Keep(first.Fresh);
        Assert.True(chain.HasPendingReveal);
        Assert.Equal(first.Fresh, chain.Next().Reveal);
    }

    [Fact]
    public void TheTimerKeepsALivePassAndTellsProblems()
    {
        var a = Agent();
        var vitals = Knowing(a);
        a.StartHeartbeats(vitals);
        Assert.NotNull(a.LivePass);
        var running = Assert.Throws<VouchException>(() => a.Heartbeat(vitals.Did));
        Assert.Contains("run on a timer", running.Message);
        Assert.Throws<VouchException>(() => a.StartHeartbeats(vitals));
        a.StopHeartbeats();
        Assert.Null(a.LivePass);

        var problems = new List<string>();
        Agent().StartHeartbeats(Heartbeats.Elsewhere, _ => throw new IOException("no network here"), onProblem: problems.Add);
        Assert.Contains("not delivered", Assert.Single(problems));
    }

    [Fact]
    public void AHandlerThatFailsOrStopsTheTimerDoesNoHarm()
    {
        var a = Agent();
        int told = 0;
        a.StartHeartbeats(Heartbeats.Elsewhere, _ => new JsonObject { ["ok"] = false }, every: 0.02,
            onProblem: _ =>
            {
                if (Interlocked.Increment(ref told) == 3) a.StopHeartbeats();
                throw new InvalidOperationException("handler");
            });
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref told) >= 3, TimeSpan.FromSeconds(30)));
        a.Heartbeat(Heartbeats.Elsewhere);
    }

    // A timer against a service that always gives `answer`: the session id and
    // interval of each heartbeat it was sent.
    private List<(string Session, int Index)> BeatsAgainst(Func<JsonObject> answer)
    {
        var a = Agent();
        var seen = new List<(string, int)>();
        var problems = new List<string>();
        a.StartHeartbeats(Heartbeats.Elsewhere, h =>
        {
            lock (seen) seen.Add((h["session_id"]!.GetValue<string>(), h["interval_index"]!.GetValue<int>()));
            return answer();
        }, every: 0.02, onProblem: problems.Add);
        Assert.True(SpinWait.SpinUntil(() => { lock (seen) return seen.Count >= 3; }, TimeSpan.FromSeconds(30)));
        a.StopHeartbeats();
        Assert.Equal(seen.Count, problems.Count);
        return seen;
    }

    private static JsonObject Refusal(string reason) => new() { ["ok"] = false, ["reasons"] = new JsonArray(reason) };

    [Fact]
    public void AnOkAnswerWithNoLivePassIsSentAgain()
    {
        var seen = BeatsAgainst(() => new JsonObject { ["ok"] = true, ["words"] = new JsonObject { ["toString"] = 1 } });
        Assert.All(seen, s => Assert.Equal(seen[0], s));
    }

    [Fact]
    public void OddWordsAndReasonsStopNothing()
    {
        var seen = BeatsAgainst(() => new JsonObject
        {
            ["ok"] = false,
            ["words"] = new JsonArray(1),
            ["reasons"] = new JsonObject { ["a"] = 1 },
        });
        Assert.All(seen, s => Assert.Equal(seen[0], s));
    }

    [Fact]
    public void AVeryLongIntervalKeepsTheFirstLivePass()
    {
        var a = Agent();
        int sent = 0;
        a.StartHeartbeats(
            Heartbeats.Elsewhere,
            _ =>
            {
                Interlocked.Increment(ref sent);
                return new JsonObject { ["ok"] = true, ["livePass"] = new JsonObject { ["id"] = "p", ["validUntil"] = "2999-01-01T00:00:00Z" } };
            },
            every: 1e12);
        Assert.Equal("p", a.LivePass!["id"]!.GetValue<string>());
        Thread.Sleep(300);
        Assert.Equal(1, Volatile.Read(ref sent));
        a.StopHeartbeats();
    }

    [Fact]
    public void ABrokenCanaryChainStartsNoNewSession()
    {
        var seen = BeatsAgainst(() => Refusal("canary_chain_broken"));
        Assert.All(seen, s => Assert.Equal(seen[0], s));
    }

    [Fact]
    public void ALapsedSessionIsFollowedByANewOne()
    {
        var seen = BeatsAgainst(() => Refusal("session_lapsed"));
        Assert.NotEqual(seen[0].Session, seen[1].Session);
        Assert.All(seen, s => Assert.Equal(0, s.Index));
    }

    [Fact]
    public void ARefusedHeartbeatIsSentAgain()
    {
        var seen = BeatsAgainst(() => Refusal("request_too_old"));
        Assert.All(seen, s => Assert.Equal(seen[0], s));
    }

    [Fact]
    public void AnUnreadableAnswerSendsTheSameHeartbeatAgain()
    {
        var seen = BeatsAgainst(() => new JsonObject { ["ok"] = false, ["score"] = double.NaN });
        Assert.All(seen, s => Assert.Equal(seen[0], s));
    }
}

public class LiveBothSignaturesTests : IDisposable
{
    private readonly AgentIdentity _agent = AgentIdentity.Create();
    private readonly AgentIdentity _service = AgentIdentity.Create();

    public void Dispose() => _agent.StopHeartbeats();

    private static HeartbeatRefused Refused(Vitals vitals, JsonObject heartbeat)
        => Assert.Throws<HeartbeatRefused>(() => vitals.Check(heartbeat));

    [Fact]
    public void AHeartbeatAndItsLivePassHaveTwoSignatures()
    {
        var vitals = new Vitals(_service);
        vitals.TrustAgent(_agent.AgentLine());
        JsonObject hb = _agent.Heartbeat(vitals.Did);
        Assert.Equal(2, hb["proof"]!.AsArray().Count);

        var one = (JsonObject)hb.DeepClone();
        one["proof"] = hb["proof"]![0]!.DeepClone();
        Assert.Contains("post_quantum_required", Refused(vitals, one).Reasons);
        var changed = (JsonObject)hb.DeepClone();
        char[] value = changed["proof"]![1]!["proofValue"]!.GetValue<string>().ToCharArray();
        value[10] = value[10] == '2' ? '3' : '2';
        changed["proof"]![1]!["proofValue"] = new string(value);
        Refused(vitals, changed);

        JsonObject pass = vitals.Check(hb);
        Assert.Equal(2, pass["proof"]!.AsArray().Count);
        string json = pass.ToJsonString(), did = vitals.Did, key = HeartbeatCore.MldsaMultikey(_service);
        Assert.True(LivePass.Verify(json, did, vitalsMldsaKey: key).Ok);
        Assert.Contains("mldsa_key_missing", LivePass.Verify(json, did).Reason);
        Assert.False(LivePass.Verify(json, did, vitalsMldsaKey: HeartbeatCore.MldsaMultikey(_agent)).Ok);
        Assert.True(LivePass.VerifyQuorum(json, new[] { did }, 1, mldsaKeys: new Dictionary<string, string> { [did] = key }).Ok);
    }

    [Fact]
    public void AnAgentNobodyNamedOrNamedWronglyIsRefused()
    {
        var unknown = new Vitals(_service);
        Assert.Contains("mldsa_key_missing", Refused(unknown, _agent.Heartbeat(unknown.Did)).Reasons);
        _agent.StopHeartbeats();
        var wrong = new Vitals(_service);
        wrong.TrustAgent(_agent.Did, HeartbeatCore.MldsaMultikey(_service));
        Refused(wrong, _agent.Heartbeat(wrong.Did));
        _agent.StopHeartbeats();
        var listed = new Vitals(_service, agentKeys: new[] { _agent.AgentLine() });
        listed.Check(_agent.Heartbeat(listed.Did));
        var kept = Assert.Throws<VouchException>(() => _agent.Heartbeat(listed.Did, postQuantum: false));
        Assert.Contains("StopHeartbeats", kept.Message);
    }

    [Fact]
    public void TheOptOutOnBothSidesGivesOneSignature()
    {
        var vitals = new Vitals(_service, postQuantum: false, requirePostQuantum: false);
        JsonObject hb = _agent.Heartbeat(vitals.Did, postQuantum: false);
        Assert.IsType<JsonObject>(hb["proof"]);
        JsonObject pass = vitals.Check(hb);
        Assert.IsType<JsonObject>(pass["proof"]);
        Assert.True(LivePass.Verify(pass.ToJsonString(), vitals.Did, requirePostQuantum: false).Ok);
    }

    [Fact]
    public void AnIdentityWithNoMlDsaKeyIsRefusedNamingTheFix()
    {
        AgentIdentity bare = AgentIdentity.Create(postQuantumSuite: "");
        foreach (var make in new Action[] { () => bare.Heartbeat(_service.Did), () => new Vitals(bare) })
            Assert.Contains("vouch init --add-post-quantum-key", Assert.Throws<VouchException>(make).Message);
    }
}
