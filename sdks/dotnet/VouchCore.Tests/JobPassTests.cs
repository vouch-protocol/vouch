using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Job passes and session proofs: a call under a card counted at a vitals service
/// needs that card's job pass and a proof by the session key it names. The rules
/// are the core's; these tests play the shared vectors (test-vectors/job/) and the
/// guard.
/// </summary>
public sealed class JobPassTests
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern IntPtr vouch_guard_session_refusal([MarshalAs(UnmanagedType.LPUTF8Str)] string request, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    private static readonly DateTimeOffset Now = new(2026, 12, 28, 10, 0, 0, TimeSpan.Zero);

    private static string Text(JsonNode? node) => JobTesting.Text(node);

    private static List<JsonObject> Cases()
        => JobTesting.Load("pass.json")["cases"]!.AsArray().Select(c => c!.AsObject()).ToList();

    private static JsonObject Request(string what)
        => Cases().Single(c => Text(c["what"]) == what)["request"]!.AsObject();

    private static JsonObject SessionRefusal(JsonNode request)
    {
        IntPtr result = vouch_guard_session_refusal(request.ToJsonString(), out IntPtr err);
        IntPtr given = result == IntPtr.Zero ? err : result;
        string text = Marshal.PtrToStringUTF8(given) ?? "";
        vouch_string_free(given);
        Assert.True(result != IntPtr.Zero, text);
        return JobTesting.Obj(text);
    }

    [Fact]
    public void TheCoreGivesEachVectorItsCode()
    {
        Assert.NotEmpty(Cases());
        foreach (JsonObject c in Cases())
        {
            JsonNode? refusal = SessionRefusal(c["request"]!)["refusal"];
            string? code = refusal is null ? null : Text(refusal["code"]);
            string? expected = c["code"] is null ? null : Text(c["code"]);
            Assert.True(expected == code, $"{Text(c["what"])}: expected {expected}, got {code}");
        }
    }

    [Fact]
    public void TheSessionProofIsMadeAsTheVectorSays()
    {
        JsonObject v = JobTesting.Load("session-proof.json");
        byte[] seed = Convert.FromHexString(Text(v["sessionSeed"]));
        string call = JobTesting.Json(v["call"]);
        string secret = Text(v["mldsaSecretKey"]), shown = Text(v["mldsaPublicKey"]), second = Text(v["sessionMldsaKey"]);
        // An ML-DSA signature differs from run to run, so the second proof is checked by verifying it.
        string made = Job.SessionProof(call, seed, Text(v["created"]), secret, shown);
        var proofs = JsonNode.Parse(made)!.AsArray();
        Assert.Equal(2, proofs.Count);
        JobTesting.Same(v["sessionProof"]![0], proofs[0]!.ToJsonString(), "the Ed25519 proof");
        Assert.Null(Job.SessionProofProblem(made, call, Text(v["sessionKey"]), Text(v["created"]), second));
        JobTesting.Same(v["oneSignature"], Job.SessionProof(call, seed, Text(v["created"]), postQuantum: false), "one signature");
        var alone = Assert.Throws<VouchException>(() => Job.SessionProof(call, seed));
        Assert.Contains("postQuantum: false", alone.Message);
        // A proof made with another ML-DSA key is not this session's.
        var other = JsonNode.Parse(Vouch.GenerateMldsa())!;
        string theirs = Job.SessionProof(call, seed, Text(v["created"]), Text(other["secret_b64"]), Text(other["public_b64"]));
        Assert.NotNull(Job.SessionProofProblem(theirs, call, Text(v["sessionKey"]), Text(v["created"]), second));
        Assert.Equal(Text(v["sessionKey"]), Job.SessionKeyOf(seed));
        Assert.Throws<ArgumentException>(() => Job.SessionProof(call, seed[..31], null, secret, shown));
        Assert.Throws<ArgumentException>(() => Job.SessionKeyOf(seed[..31]));
    }

    [Fact]
    public void EachSessionProofCheck()
    {
        JsonObject v = JobTesting.Load("session-proof.json");
        foreach (JsonNode? check in v["checks"]!.AsArray())
        {
            JsonObject one = check!.AsObject();
            string? second = one.ContainsKey("sessionMldsaKey") ? one["sessionMldsaKey"]?.GetValue<string>() : Text(v["sessionMldsaKey"]);
            bool required = one["requirePostQuantum"]?.GetValue<bool>() ?? true;
            string? problem = Job.SessionProofProblem(JobTesting.Json(check["sessionProof"]), JobTesting.Json(check["call"]),
                Text(v["sessionKey"]), Text(check["now"]), second, required);
            Assert.True(check["ok"]!.GetValue<bool>() == (problem is null), $"{Text(check["what"])}: {problem}");
        }
    }

    [Fact]
    public void ThePassContextNamesTheCardsVitals()
    {
        JsonObject request = Request("the call has its job pass and a session proof");
        string? context = Job.PassContext(JobTesting.Json(request["call"]));
        Assert.NotNull(context);
        Assert.Equal(Text(request["job"]!["vitals"]), Text(JobTesting.Obj(context!)["vitals"]));
        Assert.Equal(Text(request["job"]!["cardDigest"]), Text(JobTesting.Obj(context!)["cardDigest"]));
        Assert.Null(Job.PassContext("{}"));
    }

    // A guard of its own each time, so no check is a replay of another. The
    // shared vectors sign with the Ed25519 key alone.
    private static Guard NewGuard(JsonNode credential)
    {
        JsonNode issuer = credential["credentialSubject"]!["delegationChain"]![0]!["parentCredential"]!["issuer"]!;
        string owner = Text(issuer is JsonObject named ? named["id"] : issuer);
        Policy policy = Policy.FromJson("{\"version\":1,\"target\":\"acme-dev\",\"trust\":{\"roots\":[\"" + owner + "\"]},\"credential\":{\"requirePostQuantum\":false},"
            + "\"checks\":{\"revocation\":false},\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"run_tests\",\"resource\":\"job:*/*\"}]}]}");
        return new Guard(policy, new GuardOptions
        {
            ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, JobStore = new MemoryJobStore(), Clock = () => Now,
        });
    }

    private static string Code(Decision d) => d.Allowed ? "allowed" : d.Code ?? d.Reason!;

    private static string GuardCode(JsonNode credential, JsonNode? livePass, JsonNode? proof)
    {
        var call = new Call("run_tests", Text(credential["credentialSubject"]!["intent"]!["resource"]))
        {
            Arguments = "{}",
            LivePass = livePass?.ToJsonString(),
            SessionProof = proof?.ToJsonString(),
        };
        return Code(NewGuard(credential).Check(credential.ToJsonString(), call));
    }

    private static string ToolCode(JsonNode credential, JsonNode? livePass, JsonNode? proof)
    {
        var meta = new JsonObject { ["com.vouch-protocol/credential"] = credential.DeepClone() };
        if (livePass is not null) meta["com.vouch-protocol/live-pass"] = livePass.DeepClone();
        if (proof is not null) meta[Job.SessionProofMetaKey] = proof.DeepClone();
        var parameters = new JsonObject { ["name"] = "run_tests", ["arguments"] = new JsonObject(), ["_meta"] = meta };
        return Code(NewGuard(credential).CheckToolCall(parameters.ToJsonString()));
    }

    [Fact]
    public void TheGuardWantsTheJobPassAndTheSessionProof()
    {
        JsonObject request = Request("the call has its job pass and a session proof");
        JsonNode credential = request["call"]!, pass = request["livePass"]!, proof = request["sessionProof"]!;

        // With both, the session step passes, and the job step goes on to the
        // counter: here a memory store, not the card's vitals.
        Assert.Equal("job_wrong_store", GuardCode(credential, pass, proof));
        Assert.Equal("job_session_proof_missing", GuardCode(credential, pass, null));
        Assert.Equal("job_pass_missing", GuardCode(credential, null, proof));
        Assert.Equal("job_pass_wrong_vitals", GuardCode(credential, Request("a pass from another vitals service")["livePass"], proof));
        Assert.Equal("job_session_proof_invalid", GuardCode(credential, pass, Request("a session proof by another key")["sessionProof"]));

        Assert.Equal("com.vouch-protocol/session-proof", Job.SessionProofMetaKey);
        Assert.Equal("job_wrong_store", ToolCode(credential, pass, proof));
        Assert.Equal("job_session_proof_missing", ToolCode(credential, pass, null));
    }
}
