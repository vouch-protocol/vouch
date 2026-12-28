using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>The trust data calls against the shared answers, and what they refuse.</summary>
public class TrustTests
{
    private static JsonNode Load(string name)
        => JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, name)), null, new() { MaxDepth = 512 })!;

    private static readonly JsonNode Vectors = Load("trust-wrappers-vector.json");

    private static string Text(JsonNode? node) => node!.GetValue<string>();

    private static byte[] Bytes(JsonNode? node) => Convert.FromBase64String(Text(node));

    private static DateTimeOffset At(JsonNode? node) => ProtocolTime.ParseProtocolTime(Text(node));

    private static void Same(string expected, Action run)
        => Assert.Equal(expected, Assert.ThrowsAny<Exception>(run).Message);

    [Fact]
    public void KeysReadAsTheReferenceWritesThem()
    {
        JsonNode multikey = Vectors["multikey"]!;
        var encoders = new Dictionary<string, Func<byte[], string>>
        {
            ["ed25519"] = Multikey.EncodeEd25519Public,
            ["mldsa"] = Multikey.EncodeMldsaPublic,
            ["slhdsa128"] = Multikey.EncodeSlhdsa128Public,
        };
        foreach (var (name, encode) in encoders)
        {
            string text = encode(Bytes(multikey[name]!["publicKey"]));
            Assert.Equal(Text(multikey[name]!["text"]), text);
            Assert.Equal(Bytes(multikey[name]!["publicKey"]), Multikey.Decode(text).PublicKey);
        }
        foreach (JsonNode? refused in multikey["refused"]!.AsArray())
            Same(Text(refused!["error"]), () => Multikey.Decode(Text(refused["text"])));

        JsonNode didKey = Vectors["did_key"]!;
        Assert.Equal(Text(didKey["did"]), DidKey.DidKeyFromEd25519Public(Bytes(didKey["publicKey"])));
        Assert.Equal(Bytes(didKey["publicKey"]), DidKey.Ed25519PublicFromDidKey(Text(didKey["did"])));
        Assert.Throws<VouchException>(() => DidKey.DidKeyFromEd25519Public(new byte[32]));
        Same("Ed25519 public key must be 32 bytes", () => DidKey.DidKeyFromEd25519Public(new byte[31]));
        Same("not a did:key identifier", () => DidKey.Ed25519PublicFromDidKey("did:web:a.example"));
    }

    [Fact]
    public void TimesReadOneWay()
    {
        JsonNode time = Load("time-vector.json");
        foreach (JsonNode? c in time["parse"]!.AsArray())
        {
            string input = Text(c!["input"]);
            bool valid = c["valid"]!.GetValue<bool>();
            Assert.Equal(valid, ProtocolTime.IsProtocolTime(input));
            if (!valid) continue;
            ProtocolInstant at = ProtocolTime.ParseProtocolTimeNs(input);
            Assert.Equal(c["epoch_seconds"]!.GetValue<long>(), at.EpochSeconds);
            Assert.Equal(c["nanos"]!.GetValue<int>(), at.Nanos);
        }
        foreach (JsonNode? c in time["window"]!.AsArray())
        {
            Assert.Equal(Text(c!["expected"]), ProtocolTime.WindowState(
                Text(c["now"]), c["validFrom"]?.GetValue<string>(), c["validUntil"]?.GetValue<string>(),
                c["clockSkewSeconds"]?.GetValue<long>() ?? 0));
        }
        Assert.Equal("1970-01-01T00:00:00Z", ProtocolTime.FormatProtocolTime(DateTimeOffset.UnixEpoch));
        Assert.Throws<ProtocolTimeException>(() => ProtocolTime.CheckClockSkew(121));
        Assert.Throws<ProtocolTimeException>(() => ProtocolTime.ParseProtocolTime("2026-01-01T00:00:00Z\n"));
    }

    [Fact]
    public void StatusListsMatchAndRefuse()
    {
        JsonNode v = Vectors["status_list"]!;
        string id = Text(v["id"]);
        var list = new StatusList(id);
        foreach (JsonNode? i in v["set"]!.AsArray()) list.Revoke(i!.GetValue<long>());
        foreach (JsonNode? i in v["allocated"]!.AsArray()) Assert.Equal(i!.GetValue<long>(), list.AllocateIndex());
        Assert.True(JsonNode.DeepEquals(v["state"], JsonNode.Parse(list.ToStateDict())));
        string issuer = Text(v["credential"]!["issuer"]);
        string built = StatusList.BuildStatusListCredential(issuer, list, validFrom: At(v["validFrom"]));
        Assert.True(JsonNode.DeepEquals(v["credential"], JsonNode.Parse(built)));
        string entry = StatusList.BuildStatusListEntry(id, 7);
        Assert.True(JsonNode.DeepEquals(v["entry"], JsonNode.Parse(entry)));

        StatusList again = StatusList.FromStateDict(v["state"]!.ToJsonString());
        Assert.True(again.IsSet(131071));
        Assert.False(again.IsSet(131070));
        Assert.Equal(3, again.AllocateIndex());
        again.Reinstate(0);
        Assert.False(again.GetStatus(0));

        JsonNode e = v["errors"]!;
        Same(Text(e["purpose"]), () => new StatusList(id, "other"));
        Same(Text(e["short"]), () => new StatusList(id, "revocation", 8));
        Same(Text(e["odd"]), () => new StatusList(id, "revocation", 131073));
        Same(Text(e["noId"]), () => new StatusList(""));
        Same(Text(e["index"]), () => list.Revoke(131072));
        Same(Text(e["negative"]), () => list.Revoke(-1));
        Same(Text(e["entryIndex"]), () => StatusList.BuildStatusListEntry(id, -1));
        Same(Text(e["entryUrl"]), () => StatusList.BuildStatusListEntry("", 1));
        Same(Text(e["validSeconds"]), () => StatusList.BuildStatusListCredential(issuer, list, 0));
        Assert.Throws<StatusListException>(() => StatusList.Decode("junk", id));
        Same("state must be a dict", () => StatusList.FromStateDict("[]"));

        JsonNode shared = Load("status-list-vector.json");
        var other = new StatusList(Text(shared["status_list_id"]));
        foreach (JsonNode? i in shared["revoked_indices"]!.AsArray()) other.Revoke(i!.GetValue<long>());
        Assert.Equal(Text(shared["expected_encoded_list"]), other.Encode());
    }

    [Fact]
    public void LivePassesMatchTheReference()
    {
        JsonNode v = Vectors["livePass"]!;
        foreach (JsonNode? c in v["cases"]!.AsArray())
        {
            string key = Text(c!["key"]);
            var got = LivePass.Verify(c["livePass"]!.ToJsonString(), key.Length == 0 ? null : key, At(c["now"]));
            Assert.Equal(c["ok"]!.GetValue<bool>(), got.Ok);
            Assert.Equal(Text(c["reason"]), got.Reason);
        }
        JsonNode q = v["quorum"]!;
        List<string> dids = q["vitals"]!.AsArray().Select(Text).ToList();
        string livePass = q["livePass"]!.ToJsonString();
        var short1 = LivePass.VerifyQuorum(livePass, dids, 2, At(q["now"]));
        Assert.False(short1.Ok);
        Assert.Equal(Text(q["reason"]), short1.Reason);
        Assert.True(LivePass.VerifyQuorum(livePass, dids, 1, At(q["now"])).Ok);
        Same("threshold must be a whole number from 1 to 2", () => LivePass.VerifyQuorum(livePass, dids, 3));
        Assert.Equal("live_pass_malformed:not plain JSON", LivePass.Verify("{", dids[0]).Reason);

        JsonNode t = v["trust"]!;
        var trust = LivePass.EvaluateTrust(t["livePass"]!.ToJsonString(), 0.5, At(t["now"]));
        Assert.Equal(t["trust"]!.GetValue<double>(), trust.Trust, 12);
        Assert.Equal(t["passed"]!.GetValue<bool>(), trust.Passed);
        Assert.Throws<TrustEntropyException>(() => LivePass.EvaluateTrust("{}", 0.5));
        Assert.Throws<TrustEntropyException>(() => LivePass.EvaluateTrust(t["livePass"]!.ToJsonString(), -1));
    }

    [Fact]
    public void NarrowingGivesTheSharedVerdicts()
    {
        foreach (JsonNode? c in Load("attenuation-vector.json")["cases"]!.AsArray())
        {
            if (c!["inflate"] is not null) continue;
            string request = c["requestJson"]?.GetValue<string>() ?? c["request"]!.ToJsonString();
            JsonNode got = JsonNode.Parse(Attenuation.ValidateChainJson(request))!;
            foreach (var want in c["expect"]!.AsObject())
                Assert.True(JsonNode.DeepEquals(want.Value, got[want.Key]), $"{Text(c["name"])}: {want.Key}");
        }
        var options = new Attenuation.Options { NowIso = "2026-07-01T00:00:00Z" };
        Assert.False(Attenuation.ValidateChain(Array.Empty<string>(), options).Valid);
        Assert.Equal("malformed_delegation", Attenuation.ValidateChain(new[] { "{\"a\":1},{\"b\":2}" }, options).Code);
        Assert.Equal("malformed_delegation", Attenuation.ValidateChain(new[] { "{\"issuer\":\"a\",\"issuer\":\"b\"}" }, options).Code);
    }

    [Fact]
    public void TheRootOfTrustChainHoldsAndAnActionIsUsedOnce()
    {
        JsonNode v = Load("root-of-trust-vector.json");
        string root = Text(v["trustedRoot"]);
        string identity = v["agentIdentity"]!.ToJsonString();
        string recognized = v["recognizedIssuer"]!.ToJsonString();
        var got = RootOfTrust.VerifyIdentityChain(identity, recognized, root);
        Assert.True(got.Ok, got.Reason);
        Assert.Equal(root, got.RootDid);
        Assert.False(RootOfTrust.VerifyIdentityChain(identity, recognized, "did:key:z6Mkother").Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(identity, recognized, "").Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(recognized, identity, root).Ok);
        Assert.Equal("malformed_request", RootOfTrust.VerifyIdentityChain("{", recognized, root).Reason);
        Assert.False(RootOfTrust.VerifyIdentityChain(identity.Replace("shopping", "shipping"), recognized, root).Ok
            && identity.Contains("shopping"));

        var rootKey = RootOfTrust.GenerateDidKeyIdentity();
        var issuer = RootOfTrust.GenerateDidKeyIdentity();
        var agent = RootOfTrust.GenerateDidKeyIdentity();
        Assert.Contains("proof", RootOfTrust.BuildRootOfTrust(rootKey, "Test root"));
        string rec = RootOfTrust.BuildRecognizedIssuer(rootKey, issuer.Did);
        string id = RootOfTrust.BuildAgentIdentityCredential(issuer, agent.Did, "{\"owner\":\"Acme\"}");
        var options = new RootOfTrust.ChainOptions { ActionCredential = agent.Sign("read", "crm", "customers/1") };
        // The action is checked as verify checks a credential: post-quantum by
        // default, so an action with the Ed25519 proof alone is refused.
        Assert.Equal("action_proof_invalid", RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, options).Reason);
        var first = RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did);
        Assert.True(first.Ok, first.Reason);
        Assert.Equal(agent.Did, first.AgentDid);
        Assert.Equal(issuer.Did, first.IssuerDid);
        var others = options with { ActionCredential = issuer.Sign("read", "crm", "customers/1") };
        Assert.False(RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, others).Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did,
            new RootOfTrust.ChainOptions { IsRevoked = c => c == id }).Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(id, rec, agent.Did).Ok);
        Assert.Throws<VouchException>(() => RootOfTrust.BuildRecognizedIssuer(
            rootKey, issuer.Did, null, new RootOfTrust.BuildOptions { ValidSeconds = 0 }));
        Assert.Throws<VouchException>(() => RootOfTrust.BuildAgentIdentityCredential(issuer, issuer.Did, "{\"a\":1}"));
        Assert.Throws<VouchException>(() => RootOfTrust.BuildAgentIdentityCredential(issuer, agent.Did, "{}"));
    }
}
