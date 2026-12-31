using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>
/// Post-quantum by default for calls, signed functions, fleets, roots of
/// trust, media identities and the rules: both proofs are made, both are
/// needed, and each place has its opt-out.
/// </summary>
public class PqGapsTests
{
    [DllImport("vouch_core_uniffi")] private static extern IntPtr vouch_ed25519_sign(string seedB64, string messageB64, out IntPtr err);

    private static int Proofs(JsonNode credential) => credential["proof"] is JsonArray set ? set.Count : 1;

    // An identity whose Ed25519 key is held elsewhere: here a seed the test keeps.
    private static AgentIdentity HeldElsewhere()
    {
        var pair = JsonNode.Parse(Vouch.GenerateEd25519())!;
        string seed = pair["seed_b64"]!.GetValue<string>();
        string did = pair["did_key"]!.GetValue<string>();
        return AgentIdentity.FromBackend(did, did.Substring(8), input =>
            Convert.FromBase64String(Marshal.PtrToStringAnsi(vouch_ed25519_sign(seed, Convert.ToBase64String(input), out _))!));
    }

    private const string Pages = "[[{\"name\":\"read\",\"inputSchema\":{\"type\":\"object\"},\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers\"}}}]]";

    [Fact]
    public async Task CallsCarryBothProofsAndSayHowToOptOut()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        var sent = new List<ToolRequest>();
        var session = new McpSession(
            _ => Task.FromResult("{\"tools\":" + JsonNode.Parse(Pages)![0]!.ToJsonString() + "}"),
            request => { sent.Add(request); return Task.FromResult("{}"); });
        int SentProofs() => Proofs(JsonNode.Parse(sent[^1].Meta)!["com.vouch-protocol/credential"]!);
        var crm = new CallOptions { Target = "crm" };
        var classical = new CallOptions { Target = "crm", PostQuantum = false };

        var agent = AgentIdentity.Create();
        await agent.CallAsync(session, "read", "{}", crm);
        Assert.Equal(2, SentProofs());
        await agent.CallAsync(session, "read", "{}", classical);
        Assert.Equal(1, SentProofs());

        foreach (AgentIdentity who in new[] { AgentIdentity.Create(postQuantumSuite: ""), HeldElsewhere() })
        {
            int before = sent.Count;
            var refused = await Assert.ThrowsAsync<CallNotSentException>(() => who.CallAsync(session, "read", "{}", crm));
            Assert.Contains("PostQuantum = false", refused.Message);
            Assert.Equal(before, sent.Count);
            await who.CallAsync(session, "read", "{}", classical);
            Assert.Equal(1, SentProofs());
        }

        // Signed functions: the same rule, and a refused call does not run.
        int ran = 0;
        string? credential = null;
        IReadOnlyDictionary<string, Func<string, Task<string>>> Tools(AgentIdentity who, bool postQuantum)
            => VouchTools.SignTools(who, new Dictionary<string, Func<string, string, Task<string>>>
            {
                ["read"] = (_, signed) => { ran++; credential = signed; return Task.FromResult(""); },
            }, new SignToolsOptions { Target = "crm", Resource = "customers", PostQuantum = postQuantum });
        await Tools(agent, true)["read"]("{}");
        Assert.Equal(2, Proofs(JsonNode.Parse(credential!)!));
        await Tools(agent, false)["read"]("{}");
        Assert.Equal(1, Proofs(JsonNode.Parse(credential!)!));
        foreach (AgentIdentity who in new[] { AgentIdentity.Create(postQuantumSuite: ""), HeldElsewhere() })
        {
            int before = ran;
            var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => Tools(who, true)["read"]("{}"));
            Assert.Contains("PostQuantum = false", refused.Message);
            Assert.Equal(before, ran);
            await Tools(who, false)["read"]("{}");
            Assert.Equal(before + 1, ran);
        }
    }

    [Fact]
    public void FleetChainsNeedTheirPinnedMldsaKeys()
    {
        AgentIdentity root = AgentIdentity.Create();
        AgentIdentity device = AgentIdentity.Create();
        string grant = VouchFleet.EnrollDevice(root, device.Did, "read", "depot", "shelves");
        string action = device.Sign("read", "depot", "shelves/3", new SignOptions { ParentCredential = grant });
        Assert.Equal(2, Proofs(JsonNode.Parse(grant)!));
        Assert.Equal(2, Proofs(JsonNode.Parse(action)!));
        var roots = new Dictionary<string, string> { [root.Did] = root.PublicKeyB64 };
        var pins = new Dictionary<string, string> { [root.Did] = root.MldsaPublicKeyB64!, [device.Did] = device.MldsaPublicKeyB64! };
        VouchFleet.ChainResult Check(string a, string b, IReadOnlyDictionary<string, string>? keys, bool require = true)
            => VouchFleet.VerifyDelegatedChain(new[] { a, b },
                new VerifyDelegatedChainOptions { TrustedRoot = roots, MldsaKeys = keys, RequirePostQuantum = require });

        var good = Check(grant, action, pins);
        Assert.True(good.Ok, good.Reason);
        Assert.Equal("credential 0 needs an ML-DSA key", Check(grant, action, null).Reason);
        Assert.False(Check(grant, action, null, require: false).Ok);
        // The wrong ML-DSA key for the device.
        Assert.False(Check(grant, action, new Dictionary<string, string>(pins) { [device.Did] = root.MldsaPublicKeyB64! }).Ok);
        // The ML-DSA proof stripped from the action: refused while the
        // device's key is known, with the opt-out too.
        JsonNode cut = JsonNode.Parse(action)!;
        cut["proof"] = cut["proof"]![0]!.DeepClone();
        Assert.False(Check(grant, cut.ToJsonString(), pins).Ok);
        Assert.False(Check(grant, cut.ToJsonString(), pins, require: false).Ok);
        // A pin that is not an ML-DSA key is the caller's mistake.
        Assert.ThrowsAny<Exception>(() => Check(grant, action, new Dictionary<string, string> { [root.Did] = "AAAA" }));

        // Ed25519 alone: refused by default, accepted with the opt-out.
        string grant1 = VouchFleet.EnrollDevice(root, device.Did, "read", "depot", "shelves", postQuantum: false);
        string action1 = device.Sign("read", "depot", "shelves/3", new SignOptions { ParentCredential = grant1, PostQuantum = false });
        Assert.Equal(1, Proofs(JsonNode.Parse(grant1)!));
        Assert.False(Check(grant1, action1, null).Ok);
        Assert.True(Check(grant1, action1, null, require: false).Ok);

        // A root that cannot add the ML-DSA proof is told how to opt out.
        foreach (AgentIdentity who in new[] { AgentIdentity.Create(postQuantumSuite: ""), HeldElsewhere() })
        {
            var refused = Assert.Throws<VouchException>(() => VouchFleet.EnrollDevice(who, device.Did, "read", "depot", "shelves"));
            Assert.Contains("postQuantum: false", refused.Message);
        }
        AgentIdentity plain = AgentIdentity.Create(postQuantumSuite: "");
        Assert.Equal(1, Proofs(JsonNode.Parse(VouchFleet.EnrollDevice(plain, device.Did, "read", "depot", "shelves", postQuantum: false))!));
    }

    [Fact]
    public void RulesPinEachKeyOnce()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        AgentIdentity boss = AgentIdentity.Create();
        AgentIdentity helper = AgentIdentity.Create();
        string ml = Multikey.EncodeMldsaPublic(Convert.FromBase64String(boss.MldsaPublicKeyB64!));
        string ed = boss.Did.Substring("did:key:".Length);
        JsonNode pin = JsonNode.Parse(new Rules(target: "crm").TrustKey(boss.Did, ed, ml).ToJson())!["trust"]!["keys"]![boss.Did]!;
        Assert.Equal(ed, pin["ed25519"]!.GetValue<string>());
        Assert.Equal(ml, pin["mldsa"]!.GetValue<string>());
        Assert.True(JsonNode.DeepEquals(pin,
            JsonNode.Parse(new Rules(target: "crm").TrustKey(boss).ToJson())!["trust"]!["keys"]![boss.Did]));
        Assert.Null(JsonNode.Parse(new Rules(target: "crm").TrustKey(boss.Did, ed).ToJson())!["trust"]!["keys"]![boss.Did]!["mldsa"]);
        var twice = Assert.Throws<PolicyException>(() => new Rules(target: "crm").TrustKey(boss.Did, ed, ml).TrustKey(boss));
        Assert.Equal($"the keys of {boss.Did} are pinned twice: pin them once", twice.Message);

        // The README's guard: the caller's ML-DSA key pinned, the call runs.
        var gate = new Guard(new Rules(target: "crm", issuers: helper.Did).TrustKey(helper).Allow("read_customer", resource: "customers/**"));
        Decision allowed = gate.Check(helper.Sign("read_customer", "crm", "customers/7"), new Call("read_customer", "customers/7"));
        Assert.True(allowed.Allowed, allowed.Reason);
        // Without the pin the post-quantum proof cannot be checked.
        var bare = new Guard(new Rules(target: "crm", issuers: helper.Did).Allow("read_customer", resource: "customers/**"));
        Assert.False(bare.Check(helper.Sign("read_customer", "crm", "customers/7"), new Call("read_customer", "customers/7")).Allowed);
        // A grant from a trusted root: both keys pinned.
        string grant = boss.Delegate(helper.Did, "read_customer", "crm", "customers");
        string asked = helper.Sign("read_customer", "crm", "customers/7", new SignOptions { ParentCredential = grant });
        var rooted = new Guard(new Rules(target: "crm", trustedRoot: boss.Did).TrustKey(boss).TrustKey(helper)
            .Allow("read_customer", resource: "customers/**"));
        Decision under = rooted.Check(asked, new Call("read_customer", "customers/7"));
        Assert.True(under.Allowed, under.Reason);
        // The root's ML-DSA key pinned wrong: refused.
        string wrong = Multikey.EncodeMldsaPublic(Convert.FromBase64String(helper.MldsaPublicKeyB64!));
        var crossed = new Guard(new Rules(target: "crm", trustedRoot: boss.Did).TrustKey(boss.Did, ed, wrong).TrustKey(helper)
            .Allow("read_customer", resource: "customers/**"));
        string again = helper.Sign("read_customer", "crm", "customers/7", new SignOptions { ParentCredential = grant });
        Assert.False(crossed.Check(again, new Call("read_customer", "customers/7")).Allowed);
    }

    private static JsonObject Members() => new()
    {
        ["displayName"] = "Asha",
        ["media"] = "audio",
        ["claimSigner"] = "sha256:" + new string('0', 64),
        ["title"] = "voice",
    };

    private static int AssertionProofs(JsonObject bound)
        => Proofs(JsonNode.Parse(bound["assertion"]!.GetValue<string>())!["data"]!["vouch_credential"]!);

    [Fact]
    public void MediaIdentitiesBindBothProofsAndChecksNeedThem()
    {
        AgentIdentity agent = AgentIdentity.Create();
        Assert.Equal(2, AssertionProofs(VouchMedia.BindMediaIdentity(agent, Members())));
        Assert.Equal(1, AssertionProofs(VouchMedia.BindMediaIdentity(agent, Members(), postQuantum: false)));
        // An identity with no ML-DSA key: refused, and told how to opt out.
        AgentIdentity plain = AgentIdentity.Create(postQuantumSuite: "");
        var alone = Assert.Throws<VouchException>(() => VouchMedia.BindMediaIdentity(plain, Members()));
        Assert.Contains("holds no post-quantum key", alone.Message);
        Assert.Contains("\"postQuantum\": false", alone.Message);
        Assert.Equal(1, AssertionProofs(VouchMedia.BindMediaIdentity(plain, Members(), postQuantum: false)));
        // A key held elsewhere signs the Ed25519 proof alone: it needs the
        // opt-out, and then its key signs where it is held.
        AgentIdentity held = HeldElsewhere();
        var elsewhere = Assert.Throws<VouchException>(() => VouchMedia.BindMediaIdentity(held, Members()));
        Assert.Contains("post_quantum: false", elsewhere.Message);
        Assert.Equal(1, AssertionProofs(VouchMedia.BindMediaIdentity(held, Members(), postQuantum: false)));

        // The members by hand: the seed alone is refused, half a key too.
        var keys = JsonNode.Parse(Vouch.GenerateEd25519())!;
        JsonObject bySeed = Members();
        bySeed["did"] = keys["did_key"]!.GetValue<string>();
        bySeed["seedB64"] = keys["seed_b64"]!.GetValue<string>();
        Assert.Contains("\"postQuantum\": false", Assert.Throws<VouchException>(() => VouchMedia.BindMediaIdentity(bySeed)).Message);
        JsonObject half = (JsonObject)bySeed.DeepClone();
        half["mldsaPublicKey"] = agent.MldsaPublicKeyB64;
        Assert.Throws<VouchException>(() => VouchMedia.BindMediaIdentity(half));

        // The check takes the post-quantum rule and the pinned keys, strictly.
        var step = new JsonObject
        {
            ["report"] = null, ["readError"] = "unreadable", ["mime"] = "audio/wav", ["media"] = "audio",
            ["canFetch"] = false, ["checkStatus"] = true, ["answers"] = new JsonObject(),
        };
        VouchMedia.C2paStep((JsonObject)step.DeepClone());
        JsonObject pinned = (JsonObject)step.DeepClone();
        pinned["requirePostQuantum"] = false;
        pinned["mldsaKeys"] = new JsonObject { [agent.Did] = Multikey.EncodeMldsaPublic(Convert.FromBase64String(agent.MldsaPublicKeyB64!)) };
        VouchMedia.C2paStep(pinned);
        foreach (var (name, value) in new (string, JsonNode)[]
        {
            ("requirePostQuantum", JsonValue.Create("no")!),
            ("mldsaKeys", new JsonArray()),
            ("mldsaKeys", new JsonObject { [agent.Did] = agent.Did.Substring(8) }),
        })
        {
            JsonObject bad = (JsonObject)step.DeepClone();
            bad[name] = value.DeepClone();
            Assert.Throws<VouchException>(() => VouchMedia.C2paStep(bad));
        }
    }
}
