using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Post-quantum by default, through the public .NET API: the shared vector
/// test-vectors/pq-default/vector.json, then attacks on real credentials.
/// </summary>
public class PqDefaultTests
{
    private static JsonObject Vector()
    {
        var at = new DirectoryInfo(AppContext.BaseDirectory);
        while (at is not null && !Directory.Exists(Path.Combine(at.FullName, "test-vectors"))) at = at.Parent;
        return JsonNode.Parse(File.ReadAllText(Path.Combine(at!.FullName, "test-vectors", "pq-default", "vector.json")))!.AsObject();
    }

    // The core's verdict on one vector case, in the vector's shape.
    private static string Verdict(JsonNode c, bool optOut)
    {
        var request = new JsonObject
        {
            ["credential"] = c["credential"]!.ToJsonString(),
            ["now"] = c["now"]!.DeepClone(),
            ["publicKey"] = c["keys"]!["ed25519"]!.DeepClone(),
        };
        if (c["keys"]!["mldsa"] is JsonNode ml) request["mldsaPublicKey"] = ml.DeepClone();
        if (optOut) request["requirePostQuantum"] = false;
        try
        {
            JsonNode answer = JsonNode.Parse(Vouch.VerifyDecision(request.ToJsonString()))!;
            var out_ = new JsonObject { ["valid"] = answer["valid"]!.DeepClone() };
            if (!answer["valid"]!.GetValue<bool>()) out_["reason"] = answer["reason"]!.DeepClone();
            return out_.ToJsonString();
        }
        catch (VouchException e)
        {
            string said = e.Message.Contains("missing_mldsa_key") ? "missing_mldsa_key" : e.Message;
            return new JsonObject { ["error"] = said }.ToJsonString();
        }
    }

    [Fact]
    public void EveryCaseOfTheSharedVectorGetsItsVerdict()
    {
        JsonArray cases = Vector()["cases"]!.AsArray();
        Assert.True(cases.Count >= 23);
        var wrong = new List<string>();
        foreach (JsonNode? c in cases)
        {
            foreach (string which in new[] { "default", "optOut" })
            {
                string got = Verdict(c!, which == "optOut");
                string want = c!["expect"]![which]!.ToJsonString();
                if (got != want) wrong.Add($"{c["name"]} ({which}): got {got}, want {want}");
            }
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));

        // An ML-DSA key in the retired base58btc ("z") spelling is no Multikey here.
        string z = cases.First(c => c!["name"]!.GetValue<string>() == "z-ml-dsa-key")!["keys"]!["mldsa"]!.GetValue<string>();
        Assert.StartsWith("z", z);
        Assert.Throws<VouchException>(() => Multikey.Decode(z));
    }

    // A verifier that pinned these identities' keys, made new for each check
    // so that no refusal is only the replay check.
    private static bool Accepted(string credential, params AgentIdentity[] pinned)
    {
        AgentIdentity fresh = AgentIdentity.Create();
        foreach (AgentIdentity each in pinned) fresh.Trust(each.Did, each.PublicKeyB64, each.MldsaPublicKeyB64);
        VerifyOutcome said = fresh.Verify(credential, StatusCheck.NoLists);
        Assert.NotEqual("this credential was already used", said.Reason);
        return said.Valid;
    }

    private static string WithProof(JsonObject credential, JsonNode proof)
    {
        var out_ = credential.DeepClone().AsObject();
        out_["proof"] = proof.DeepClone();
        return out_.ToJsonString();
    }

    private static JsonArray ListOf(params JsonNode[] proofs) => new(proofs.Select(p => p.DeepClone()).ToArray());

    private static JsonNode Relabel(JsonNode proof, string suite)
    {
        JsonNode out_ = proof.DeepClone();
        out_["cryptosuite"] = suite;
        return out_;
    }

    private static int Bytes(string b64) => Convert.FromBase64String(b64).Length;

    [Fact]
    public void AProofSetIsMadeByDefaultAndEveryAttackOnItIsRefused()
    {
        AgentIdentity issuer = AgentIdentity.Create();
        AgentIdentity other = AgentIdentity.Create();
        string good = issuer.Sign("read", "files", "a");
        JsonObject credential = JsonNode.Parse(good)!.AsObject();
        JsonArray proofs = credential["proof"]!.AsArray();
        Assert.Equal(new[] { "eddsa-jcs-2022", "mldsa44-jcs-2024" },
            proofs.Select(p => p!["cryptosuite"]!.GetValue<string>()).ToArray());
        Assert.True(Accepted(good, issuer));
        JsonNode ed = proofs[0]!, ml = proofs[1]!;

        // Strip a proof, as a list of one and as one object.
        Assert.False(Accepted(WithProof(credential, ListOf(ed)), issuer));
        Assert.False(Accepted(WithProof(credential, ed), issuer));
        Assert.False(Accepted(WithProof(credential, ListOf(ml)), issuer));
        Assert.False(Accepted(WithProof(credential, ml), issuer));

        // Swap proofs between two credentials of the same issuer.
        JsonArray second = JsonNode.Parse(issuer.Sign("read", "files", "b"))!["proof"]!.AsArray();
        Assert.False(Accepted(WithProof(credential, ListOf(ed, second[1]!)), issuer));
        Assert.False(Accepted(WithProof(credential, ListOf(second[0]!, ml)), issuer));

        // A tampered byte, in the document or in either proof.
        Assert.False(Accepted(good.Replace("\"files\"", "\"filez\""), issuer));
        for (int at = 0; at < 2; at++)
        {
            JsonArray both = proofs.DeepClone().AsArray();
            string value = both[at]!["proofValue"]!.GetValue<string>();
            int mid = value.Length / 2;
            both[at]!["proofValue"] = value[..mid] + (value[mid] == 'A' ? 'B' : 'A') + value[(mid + 1)..];
            Assert.False(Accepted(WithProof(credential, both), issuer));
        }

        // The wrong ML-DSA key pinned.
        AgentIdentity misled = AgentIdentity.Create();
        misled.Trust(issuer.Did, issuer.PublicKeyB64, other.MldsaPublicKeyB64);
        Assert.False(misled.Verify(good));
        Assert.False(AgentIdentity.VerifyWith(good, issuer.PublicKeyB64, other.MldsaPublicKeyB64));
        Assert.True(AgentIdentity.VerifyWith(good, issuer.PublicKeyB64, issuer.MldsaPublicKeyB64));

        // The old composite suite, in the set and alone.
        Assert.False(Accepted(WithProof(credential, ListOf(ed, Relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026"))), issuer));
        Assert.False(Accepted(WithProof(credential, Relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026")), issuer));

        // ML-DSA-87 is off, as a label and as a level to sign with.
        Assert.False(Accepted(WithProof(credential, ListOf(ed, Relabel(ml, "mldsa87-jcs-2024"))), issuer));
        Assert.Throws<VouchException>(() => AgentIdentity.Create(postQuantumSuite: "mldsa87-jcs-2024"));
        Assert.Throws<VouchException>(() => AgentIdentity.Create(postQuantumSuite: "hybrid-eddsa-mldsa44-jcs-2026"));
    }

    [Fact]
    public void AnIdentityAtMlDsa65SignsAtThatLevelAndALevelMismatchIsRefused()
    {
        AgentIdentity strong = AgentIdentity.Create(postQuantumSuite: "mldsa65-jcs-2024");
        Assert.Equal(1952, Bytes(strong.MldsaPublicKeyB64!));
        string signed = strong.Sign("read", "files", "a");
        JsonObject high = JsonNode.Parse(signed)!.AsObject();
        JsonArray proofs = high["proof"]!.AsArray();
        Assert.Equal("mldsa65-jcs-2024", proofs[1]!["cryptosuite"]!.GetValue<string>());
        Assert.True(strong.Verify(signed));
        Assert.True(Accepted(signed, strong));
        Assert.False(Accepted(WithProof(high, ListOf(proofs[0]!, Relabel(proofs[1]!, "mldsa44-jcs-2024"))), strong));

        AgentIdentity issuer = AgentIdentity.Create();
        JsonObject low = JsonNode.Parse(issuer.Sign("read", "files", "a"))!.AsObject();
        JsonArray lowProofs = low["proof"]!.AsArray();
        Assert.False(Accepted(WithProof(low, ListOf(lowProofs[0]!, Relabel(lowProofs[1]!, "mldsa65-jcs-2024"))), issuer));
        AgentIdentity crossed = AgentIdentity.Create();
        crossed.Trust(issuer.Did, issuer.PublicKeyB64, strong.MldsaPublicKeyB64);
        Assert.False(crossed.Verify(issuer.Sign("read", "files", "b")));

        // Keys of each level, and keys that are none.
        Assert.Equal(1312, Bytes(JsonNode.Parse(Vouch.GenerateMldsa())!["public_b64"]!.GetValue<string>()));
        Assert.Equal(1952, Bytes(JsonNode.Parse(Vouch.GenerateMldsa("ML-DSA-65"))!["public_b64"]!.GetValue<string>()));
        Assert.Equal(2592, Bytes(JsonNode.Parse(Vouch.GenerateMldsa("ML-DSA-87"))!["public_b64"]!.GetValue<string>()));
        Assert.Throws<VouchException>(() => Vouch.GenerateMldsa("ML-DSA-12"));
        Assert.StartsWith("u", Multikey.EncodeMldsaPublic(Convert.FromBase64String(strong.MldsaPublicKeyB64!)));
        Assert.Equal("ML-DSA-65", Multikey.Decode(Multikey.EncodeMldsaPublic(Convert.FromBase64String(strong.MldsaPublicKeyB64!))).Algorithm);
        AgentIdentity picky = AgentIdentity.Create();
        Assert.Throws<ArgumentException>(() => picky.Trust(issuer.Did, issuer.PublicKeyB64, "AAAA"));
        Assert.Throws<ArgumentException>(() => picky.Trust(issuer.Did, issuer.PublicKeyB64, issuer.PublicKeyB64));
        Assert.Throws<ArgumentException>(() => picky.Trust(issuer.Did, issuer.PublicKeyB64, "not base64!"));
    }

    [Fact]
    public void AnEd25519OnlyCredentialPassesOnlyTheOptOutAndOnlyWhileNoMlDsaKeyIsKnown()
    {
        AgentIdentity issuer = AgentIdentity.Create();
        var classical = new SignOptions { PostQuantum = false };
        string Plain(string resource) => issuer.Sign("read", "files", resource, classical);
        Assert.Equal("eddsa-jcs-2022", JsonNode.Parse(Plain("a"))!["proof"]!["cryptosuite"]!.GetValue<string>());

        // The stranger trusts the Ed25519 key alone; the checker knows the ML-DSA key too.
        AgentIdentity stranger = AgentIdentity.Create();
        stranger.Trust(issuer.Did, issuer.PublicKeyB64);
        AgentIdentity checker = AgentIdentity.Create();
        checker.Trust(issuer.Did, issuer.PublicKeyB64, issuer.MldsaPublicKeyB64);

        Assert.False(stranger.Verify(Plain("b")));
        Assert.True(stranger.Verify(Plain("c"), StatusCheck.NoLists, requirePostQuantum: false).Valid);
        Assert.False(checker.Verify(Plain("d"), StatusCheck.NoLists, requirePostQuantum: false).Valid);
        Assert.False(issuer.Verify(Plain("e"), StatusCheck.NoLists, requirePostQuantum: false).Valid);
        var loose = new AgentVerifyOptions { RequirePostQuantum = false };
        Assert.True(stranger.VerifyWithOptions(Plain("f"), loose).Valid);
        Assert.False(checker.VerifyWithOptions(Plain("g"), loose).Valid);
        Assert.False(stranger.VerifyWithOptions(Plain("h"), new AgentVerifyOptions()).Valid);

        // An identity with no ML-DSA key signs nothing by default, and says what to do.
        AgentIdentity old = AgentIdentity.Create(postQuantumSuite: "");
        Assert.Null(old.MldsaPublicKeyB64);
        Assert.Contains("PostQuantum = false", Assert.Throws<VouchException>(() => old.Sign("read", "files", "a")).Message);
        Assert.Contains("PostQuantum = false",
            Assert.Throws<VouchException>(() => old.Delegate(issuer.Did, "read", "files", "a")).Message);

        // The defaults, as the shared names list says.
        Assert.True(new SignOptions().PostQuantum);
        Assert.True(new DelegateOptions().PostQuantum);
        Assert.True(new ReplicaOptions().PostQuantum);
        Assert.True(new AgentVerifyOptions().RequirePostQuantum);
        Assert.True(new VerifyOptions().RequirePostQuantum);
        Assert.True(new SidecarSignOptions().PostQuantum);
    }
}
