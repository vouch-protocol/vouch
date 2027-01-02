using System.IO;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>The shared authority-state and heartbeat-equivocation vectors through the .NET SDK.</summary>
public class VouchAuthorityLineageTests
{
    private static JsonObject Load(string file) => JsonNode.Parse(File.ReadAllText(file))!.AsObject();

    private static JsonObject Obj(string json) => JsonNode.Parse(json)!.AsObject();

    [Fact]
    public void AuthorityStateByReferenceMatchesTheSharedCases()
    {
        var v = Load("authority-state-vector.json");
        var binding = v["issuer_binding_cases"]!.AsObject();
        string trusted = binding["trusted_authorities"]!.ToJsonString();
        string now = binding["now"]!.GetValue<string>();
        // The shared states have one signature.
        string request = "{\"requirePostQuantum\":false,\"trustedAuthorities\":" + trusted + ",\"nowIso\":\"" + now + "\",\"clockSkewSeconds\":30}";
        var cases = binding["cases"]!.AsArray();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var got = Obj(Vouch.VerifyAuthorityStateBound(c!["credential_text"]!.GetValue<string>(), request));
            Assert.True(c["expected_valid"]!.GetValue<bool>() == got["valid"]!.GetValue<bool>(), c["name"]!.GetValue<string>());
        }

        var digestCases = v["digest_cases"]!["cases"]!.AsArray();
        Assert.NotEmpty(digestCases);
        foreach (var c in digestCases)
        {
            string text = c!["credential_text"]!.GetValue<string>();
            if (c["expected_error"] is JsonValue e && e.GetValue<bool>())
                Assert.Throws<VouchException>(() => Vouch.AuthorityStateDigest(text));
            else
                Assert.Equal(c["expected_digest"]!.GetValue<string>(), Vouch.AuthorityStateDigest(text));
        }

        string good = cases[0]!["credential_text"]!.GetValue<string>();
        string digest = Vouch.AuthorityStateDigest(good);
        string livePass = "{\"credentialSubject\":{\"authorityStateDigest\":\"" + digest
            + "\",\"authorityEpoch\":5,\"authorityStatus\":\"active\","
            + "\"authorityIssuer\":\"did:web:treasury.example.com\"}}";
        string attach = "{\"requirePostQuantum\":false,\"trustedAuthorities\":" + trusted + ",\"livePass\":" + livePass
            + ",\"caller\":\"did:web:treasury.example.com\",\"nowIso\":\"" + now + "\"}";
        Assert.True(Obj(Vouch.CheckAttachedAuthorityState(good, attach))["ok"]!.GetValue<bool>());
        Assert.Equal("authority_state_missing", Obj(Vouch.CheckAttachedAuthorityState(null, attach))["reason"]!.GetValue<string>());
        Assert.Equal("{\"authority\":null,\"problem\":null}",
            Vouch.LivePassAuthority("{\"credentialSubject\":{\"authorityEpoch\":42}}"));
    }

    [Fact]
    public void EquivocationProofsMatchTheSharedCases()
    {
        var v = Load("heartbeat-equivocation-vector.json");
        var cases = v["cases"]!.AsArray();
        Assert.Equal(9, cases.Count);
        string b64 = v["ed25519"]!["public_key_b64"]!.GetValue<string>();
        foreach (var c in cases)
        {
            string name = c!["name"]!.GetValue<string>();
            foreach (string key in new[] { v["agent_did"]!.GetValue<string>(), b64 })
            {
                // The shared cases are signed with the Ed25519 key alone.
                var got = Obj(Vouch.VerifyEquivocationProof(c["proof"]!.ToJsonString(), key, requirePostQuantum: false));
                Assert.True(c["expected_valid"]!.GetValue<bool>() == got["valid"]!.GetValue<bool>(), name);
                Assert.True(JsonNode.DeepEquals(c["expected_reason"], got["reason"]), name + ": reason " + got["reason"]?.ToJsonString());
            }
        }
    }
}
