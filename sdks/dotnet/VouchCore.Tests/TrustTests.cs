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
            // The vectors carry the Ed25519 signature alone.
            var got = LivePass.Verify(c["livePass"]!.ToJsonString(), key.Length == 0 ? null : key, At(c["now"]), requirePostQuantum: false);
            Assert.Equal(c["ok"]!.GetValue<bool>(), got.Ok);
            Assert.Equal(Text(c["reason"]), got.Reason);
        }
        JsonNode q = v["quorum"]!;
        List<string> dids = q["vitals"]!.AsArray().Select(Text).ToList();
        string livePass = q["livePass"]!.ToJsonString();
        var short1 = LivePass.VerifyQuorum(livePass, dids, 2, At(q["now"]), requirePostQuantum: false);
        Assert.False(short1.Ok);
        Assert.Equal(Text(q["reason"]), short1.Reason);
        Assert.True(LivePass.VerifyQuorum(livePass, dids, 1, At(q["now"]), requirePostQuantum: false).Ok);
        // By default both signatures are needed.
        Assert.False(LivePass.VerifyQuorum(livePass, dids, 1, At(q["now"])).Ok);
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

    private static int Proofs(string credential)
        => JsonNode.Parse(credential)!["proof"] is JsonArray set ? set.Count : 1;

    // The shared identity-chain pinned-keys vector: a pinned key finds a DID's
    // key and never makes that DID a starting point for the action's grants.
    [Fact]
    public void APinnedKeyFindsAKeyAndNeverStartsAChain()
    {
        JsonNode v = Load("identity-chain-pins-vector.json");
        var pins = v["pinnedKeysBase64"]!.AsObject().ToDictionary(e => e.Key, e => Text(e.Value));
        var cases = v["cases"]!.AsArray();
        Assert.Equal(5, cases.Count);
        foreach (JsonNode? c in cases)
        {
            string root = Text(c!["trustedRoot"]);
            string recognized = c["recognized"]!.ToJsonString();
            string identity = c["identity"]!.ToJsonString();
            var options = new RootOfTrust.ChainOptions
            {
                ActionCredential = c["action"]!.ToJsonString(),
                PinnedKeys = pins,
                RequirePostQuantum = false,
                Replay = false,
            };
            var got = RootOfTrust.VerifyIdentityChain(identity, recognized, root, options);
            Assert.True(c["expected"]!["ok"]!.GetValue<bool>() == got.Ok, Text(c["name"]) + ": " + got.Reason);
            Assert.Equal(c["expected"]!["reason"]?.GetValue<string>(), got.Reason);
            if (Text(c["name"]) == "did_web_agent_pinned_key_no_chain_passes")
            {
                var unpinned = pins.Where(e => e.Key != "did:web:agent.example").ToDictionary(e => e.Key, e => e.Value);
                Assert.False(RootOfTrust.VerifyIdentityChain(identity, recognized, root, options with { PinnedKeys = unpinned }).Ok);
                var wrong = new Dictionary<string, string>(pins) { ["did:web:agent.example"] = pins["did:web:pinned.example"] };
                Assert.False(RootOfTrust.VerifyIdentityChain(identity, recognized, root, options with { PinnedKeys = wrong }).Ok);
            }
            if (Text(c["name"]) == "pinned_did_web_root_named_as_trusted_root_passes")
            {
                var unpinned = pins.Where(e => e.Key != "did:web:root.example").ToDictionary(e => e.Key, e => e.Value);
                Assert.False(RootOfTrust.VerifyIdentityChain(identity, recognized, root, options with { PinnedKeys = unpinned }).Ok);
            }
        }
    }

    [Fact]
    public void TheRootOfTrustChainHoldsAndAnActionIsUsedOnce()
    {
        JsonNode v = Load("root-of-trust-vector.json");
        string root = Text(v["trustedRoot"]);
        string identity = v["agentIdentity"]!.ToJsonString();
        string recognized = v["recognizedIssuer"]!.ToJsonString();
        // The shared chain carries the Ed25519 proof alone.
        var classical = new RootOfTrust.ChainOptions { RequirePostQuantum = false };
        var got = RootOfTrust.VerifyIdentityChain(identity, recognized, root, classical);
        Assert.True(got.Ok, got.Reason);
        Assert.Equal(root, got.RootDid);
        Assert.Equal("recognized_issuer_post_quantum_required", RootOfTrust.VerifyIdentityChain(identity, recognized, root).Reason);
        Assert.False(RootOfTrust.VerifyIdentityChain(identity, recognized, "did:key:z6Mkother", classical).Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(identity, recognized, "", classical).Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(recognized, identity, root, classical).Ok);
        Assert.Equal("malformed_request", RootOfTrust.VerifyIdentityChain("{", recognized, root, classical).Reason);
        Assert.False(RootOfTrust.VerifyIdentityChain(identity.Replace("shopping", "shipping"), recognized, root, classical).Ok
            && identity.Contains("shopping"));

        // Build the whole chain here, with both proofs, act under it, and use
        // the action once.
        var rootKey = RootOfTrust.GenerateDidKeyIdentity();
        var issuer = RootOfTrust.GenerateDidKeyIdentity();
        var agent = RootOfTrust.GenerateDidKeyIdentity();
        string rootCredential = RootOfTrust.BuildRootOfTrust(rootKey, "Test root");
        string rec = RootOfTrust.BuildRecognizedIssuer(rootKey, issuer.Did);
        string id = RootOfTrust.BuildAgentIdentityCredential(issuer, agent.Did, "{\"owner\":\"Acme\"}");
        Assert.Equal(2, Proofs(rootCredential));
        Assert.Equal(2, Proofs(rec));
        Assert.Equal(2, Proofs(id));
        // A did:key names only its Ed25519 key: the ML-DSA keys are pinned.
        var pins = new[] { rootKey, issuer, agent }.ToDictionary(a => a.Did, a => a.MldsaPublicKeyB64!);
        var pinned = new RootOfTrust.ChainOptions { MldsaKeys = pins, RootCredential = rootCredential };
        var first = RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, pinned);
        Assert.True(first.Ok, first.Reason);
        Assert.Equal(agent.Did, first.AgentDid);
        Assert.Equal(issuer.Did, first.IssuerDid);
        // No pins: the ML-DSA proofs cannot be checked, with the opt-out too.
        Assert.Equal("recognized_issuer_mldsa_key_missing", RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did).Reason);
        Assert.Equal("recognized_issuer_mldsa_key_missing", RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, classical).Reason);
        // The wrong ML-DSA key for the issuer.
        var crossed = new Dictionary<string, string>(pins) { [issuer.Did] = agent.MldsaPublicKeyB64! };
        Assert.Equal("identity_proof_invalid",
            RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, pinned with { MldsaKeys = crossed }).Reason);
        // The ML-DSA proof stripped from the identity: refused while its key is
        // pinned, even with the opt-out.
        JsonNode cut = JsonNode.Parse(id)!;
        cut["proof"] = cut["proof"]![0]!.DeepClone();
        foreach (bool require in new[] { true, false })
        {
            Assert.Equal("identity_post_quantum_required", RootOfTrust.VerifyIdentityChain(
                cut.ToJsonString(), rec, rootKey.Did, pinned with { RequirePostQuantum = require }).Reason);
        }
        // A pin that is not an ML-DSA key is the caller's mistake.
        Assert.ThrowsAny<Exception>(() => RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did,
            pinned with { MldsaKeys = new Dictionary<string, string>(pins) { [issuer.Did] = "AAAA" } }));

        // The opt-out builds Ed25519-only credentials, which the opt-out accepts.
        var ed25519Only = new RootOfTrust.BuildOptions { PostQuantum = false };
        string rec1 = RootOfTrust.BuildRecognizedIssuer(rootKey, issuer.Did, null, ed25519Only);
        string id1 = RootOfTrust.BuildAgentIdentityCredential(issuer, agent.Did, "{\"owner\":\"Acme\"}", ed25519Only);
        Assert.Equal(1, Proofs(rec1));
        Assert.True(RootOfTrust.VerifyIdentityChain(id1, rec1, rootKey.Did, classical).Ok);
        Assert.Equal("recognized_issuer_post_quantum_required", RootOfTrust.VerifyIdentityChain(id1, rec1, rootKey.Did).Reason);
        // A signer with no ML-DSA key: refused by default, and told how to opt out.
        AgentIdentity plain = AgentIdentity.Create(postQuantumSuite: "");
        var said = Assert.Throws<VouchException>(() => RootOfTrust.BuildRecognizedIssuer(plain, issuer.Did));
        Assert.Contains("holds no post-quantum key", said.Message);
        Assert.Contains("PostQuantum = false", said.Message);
        Assert.Equal(1, Proofs(RootOfTrust.BuildRecognizedIssuer(plain, issuer.Did, null, ed25519Only)));

        // The action: checked as verify checks a credential, post-quantum by
        // default, with the agent's pinned ML-DSA key.
        var options = pinned with { ActionCredential = agent.Sign("read", "crm", "customers/1", new SignOptions { PostQuantum = false }) };
        Assert.Equal("action_proof_invalid", RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, options).Reason);
        options = pinned with { ActionCredential = agent.Sign("read", "crm", "customers/1") };
        var acted = RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, options);
        Assert.True(acted.Ok, acted.Reason);
        Assert.Equal("this credential was already used", RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, options).Reason);
        var unpinned = new Dictionary<string, string>(pins);
        unpinned.Remove(agent.Did);
        Assert.Equal("action_proof_invalid", RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did,
            pinned with { MldsaKeys = unpinned, ActionCredential = agent.Sign("read", "crm", "customers/1") }).Reason);
        var others = options with { ActionCredential = issuer.Sign("read", "crm", "customers/1") };
        Assert.False(RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, others).Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(id, rec, rootKey.Did, pinned with { IsRevoked = c => c == id }).Ok);
        Assert.False(RootOfTrust.VerifyIdentityChain(id, rec, agent.Did, pinned).Ok);
        Assert.Throws<VouchException>(() => RootOfTrust.BuildRecognizedIssuer(
            rootKey, issuer.Did, null, new RootOfTrust.BuildOptions { ValidSeconds = 0 }));
        Assert.Throws<VouchException>(() => RootOfTrust.BuildAgentIdentityCredential(issuer, issuer.Did, "{\"a\":1}"));
        Assert.Throws<VouchException>(() => RootOfTrust.BuildAgentIdentityCredential(issuer, agent.Did, "{}"));
    }
}
