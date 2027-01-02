using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>What AgentIdentity.Load and AgentIdentity.Verify answer, from the cases every SDK runs
/// (test-vectors/agent-verify/vector.json).</summary>
public class AgentIdentityVerifyTests
{
    private const string NotTogether = "the DID, the seed and the public key do not belong together";

    private static readonly JsonElement Vector =
        JsonDocument.Parse(File.ReadAllText("agent-verify-vector.json")).RootElement;

    private static string Text(JsonElement c, string name) => c.GetProperty(name).GetString()!;

    private static (string seed, string pub, string did) Key()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        return (Text(kp.RootElement, "seed_b64"), Text(kp.RootElement, "public_b64"), Text(kp.RootElement, "did_key"));
    }

    // Signs with the Ed25519 key alone.
    private static readonly SignOptions Classical = new() { PostQuantum = false };

    // An Ed25519-only credential checks only with the post-quantum opt-out.
    private static bool VerifiesClassical(string credential, string publicB64)
    {
        using var answer = System.Text.Json.JsonDocument.Parse(Vouch.VerifyWithKeys(credential,
            new VerifyOptions { PublicKeyB64 = publicB64, RequirePostQuantum = false }));
        return answer.RootElement.GetProperty("valid").GetBoolean();
    }

    [Fact]
    public void WhichKeysMakeAnIdentity()
    {
        foreach (JsonElement c in Vector.GetProperty("load").EnumerateArray())
        {
            string name = Text(c, "name");
            AgentIdentity Load() => AgentIdentity.Load(Text(c, "did"), Text(c, "seedB64"), Text(c, "publicKeyB64"));
            if (c.GetProperty("loads").GetBoolean())
            {
                AgentIdentity agent = Load();
                // The core does not take every DID as a trusted name, so the
                // credential is checked under the agent's own key, and it signs
                // nothing for a DID no verifier takes.
                string? made = null;
                try
                {
                    made = agent.Sign("read", "t", "r", Classical);
                }
                catch (VouchException e)
                {
                    Assert.True(e.Message.Contains("the identity's DID is not one a verifier takes"), name + ": " + e.Message);
                }
                if (made is not null) Assert.True(VerifiesClassical(made, agent.PublicKeyB64), name);
            }
            else
            {
                Assert.True(NotTogether == Assert.Throws<VouchException>(() => Load()).Message, name);
            }
        }
        var (seed, pub, did) = Key();
        Assert.Throws<VouchException>(() => AgentIdentity.Load(null!, seed, pub));
        Assert.Throws<VouchException>(() => AgentIdentity.Load(did, null!, pub));
        Assert.Throws<VouchException>(() => AgentIdentity.Load(did, seed, null!));
    }

    [Fact]
    public void WhatVerifySaysAboutAStatusList()
    {
        foreach (JsonElement c in Vector.GetProperty("status").EnumerateArray())
        {
            string name = Text(c, "name");
            AgentIdentity agent = AgentIdentity.Create();
            foreach (JsonProperty issuer in Vector.GetProperty("trusted").EnumerateObject())
                agent.Trust(issuer.Name, issuer.Value.GetString()!);
            string credential = Text(c, "credential");
            string check = Text(c, "check");
            var lists = new Dictionary<string, string>();
            if (check == "lists")
                foreach (JsonProperty list in c.GetProperty("statusLists").EnumerateObject())
                    lists[list.Name] = list.Value.GetString()!;
            // The credentials carry the Ed25519 proof alone; each case says
            // whether the post-quantum proof is required (left out: it is).
            bool requirePq = !c.TryGetProperty("requirePostQuantum", out JsonElement pq) || pq.GetBoolean();
            VerifyOutcome outcome = agent.Verify(credential,
                check == "byCaller" ? StatusCheck.ByCaller : StatusCheck.Lists(lists), requirePq);
            bool valid = c.GetProperty("expect").GetProperty("valid").GetBoolean();
            Assert.True(valid == outcome.Valid, name + ": " + outcome.Reason);
            Assert.True(Text(c.GetProperty("expect"), "reason") == outcome.Reason, name + ": " + outcome.Reason);
            if (check != "none") continue;
            Assert.True((valid && requirePq) == agent.Verify(credential), name);
            // No StatusCheck at all never means that the status is skipped.
            Assert.True(valid == agent.Verify(credential, null!, requirePq).Valid, name);
        }
    }

    [Fact]
    public void WhichAnswersOfTheCoreAreAYes()
    {
        MethodInfo accept = typeof(AgentIdentity).GetMethod("Accept", BindingFlags.Instance | BindingFlags.NonPublic)!;
        foreach (JsonElement c in Vector.GetProperty("answers").EnumerateArray())
        {
            string name = Text(c, "name");
            AgentIdentity agent = AgentIdentity.Create();
            VerifyOutcome Ask() => (VerifyOutcome)accept.Invoke(agent, new object[] { Text(c, "answer") })!;
            VerifyOutcome outcome = Ask();
            Assert.True(c.GetProperty("valid").GetBoolean() == outcome.Valid, name);
            string? reason = outcome.Valid ? null
                : c.TryGetProperty("reason", out JsonElement given) ? given.GetString() : "credential did not verify";
            Assert.True(reason == outcome.Reason, name + ": " + outcome.Reason);
            if (!outcome.Valid) Assert.False(Ask().Valid, name);
        }
    }

    private static string NamesAList(string seed, string did) => Vouch.IssueCredential(JsonSerializer.Serialize(new
    {
        issuer = did,
        intent = new { action = "read", target = "t", resource = "r" },
        now = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
        validSeconds = 300,
        ed25519Seed = seed,
        credentialStatus = new
        {
            id = "https://a.example/1#7",
            type = "BitstringStatusListEntry",
            statusPurpose = "revocation",
            statusListIndex = "7",
            statusListCredential = "https://a.example/1",
        },
    }));

    [Fact]
    public void ARefusalOverTheStatusDoesNotUseUpTheCredential()
    {
        var (seed, pub, did) = Key();
        AgentIdentity agent = AgentIdentity.Load(did, seed, pub);
        string credential = NamesAList(seed, did);
        // It carries the Ed25519 proof alone, so these opt out.
        Assert.False(agent.Verify(credential, StatusCheck.NoLists, requirePostQuantum: false).Valid);
        Assert.False(agent.Verify(credential, StatusCheck.ByCaller).Valid);
        Assert.True(agent.Verify(credential, StatusCheck.ByCaller, requirePostQuantum: false).Valid);
        VerifyOutcome again = agent.Verify(credential, StatusCheck.ByCaller, requirePostQuantum: false);
        Assert.False(again.Valid);
        Assert.Equal("this credential was already used", again.Reason);
    }

    [Fact]
    public void ManyThreadsOneCredentialOneYes()
    {
        AgentIdentity agent = AgentIdentity.Create();
        string credential = agent.Sign("read", "t", "r");
        bool[] answers = new bool[16];
        Parallel.For(0, answers.Length, n => answers[n] = agent.Verify(credential));
        Assert.Equal(1, answers.Count(yes => yes));
    }

    [Fact]
    public void ABase64UrlPublicKeyLoads()
    {
        var (seed, pub, did) = Key();
        string url = pub.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        AgentIdentity agent = AgentIdentity.Load(did, seed, url);
        Assert.Equal(url, agent.PublicKeyB64);
        Assert.True(agent.Verify(agent.Sign("read", "t", "r", Classical), StatusCheck.NoLists, requirePostQuantum: false).Valid);
    }

    [Theory]
    [InlineData("th-TH")]
    [InlineData("fi-FI")]
    [InlineData("ar-SA")]
    public void TimesAreTheSameInEveryCulture(string culture)
    {
        var before = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo(culture);
            var (seed, pub, did) = Key();
            AgentIdentity agent = AgentIdentity.Load(did, seed, pub);
            string credential = agent.Sign("read", "t", "r", Classical);
            Assert.Matches("\"validFrom\":\"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\"", credential);
            Assert.True(agent.Verify(credential, StatusCheck.NoLists, requirePostQuantum: false).Valid, culture);
            // An identity made here signs post-quantum, with the same dates.
            AgentIdentity made = AgentIdentity.Create();
            string both = made.Sign("read", "t", "r");
            Assert.Matches("\"validFrom\":\"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\"", both);
            Assert.True(made.Verify(both), culture);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = before;
        }
    }

    [Fact]
    public void TrustTakesOnlyAKeyInBase64()
    {
        var (_, pub, _) = Key();
        AgentIdentity agent = AgentIdentity.Create();
        foreach (string key in new[] { "", "AAAA", pub + "\",\"use\":\"sig", pub.Substring(0, 42) + "!", pub + "==",
                     pub.Substring(0, 42) + "B=" })
            Assert.Throws<ArgumentException>(() => agent.Trust("did:web:other.example", key));
        Assert.Throws<ArgumentException>(() => agent.Trust("", pub));
        agent.Trust("did:web:other.example", pub);
        Assert.True(agent.Verify(agent.Sign("read", "t", "r")));
    }

    [Fact]
    public void AnIdentityThatOnlySignsIsMadeAsBefore()
    {
        // Create takes any domain: the keys are its own.
        Assert.Equal("did:web:agent.example/x", AgentIdentity.Create("agent.example/x").Did);
        Assert.False(string.IsNullOrEmpty(AgentIdentity.Create("a.example").Sign("read", "t", "r")));
        // A credential must last at least a second.
        Assert.Throws<VouchException>(() => AgentIdentity.Create("a.example", 0).Sign("read", "t", "r"));
    }

    [Fact]
    public void TextThatIsNotACredentialIsRefused()
    {
        AgentIdentity agent = AgentIdentity.Create();
        foreach (string text in new[] { "", "null", "[]", "{", "\0", "\ud800", "\"},\"checkStatus\":false,\"x\":\"" })
        {
            Assert.False(agent.Verify(text));
            VerifyOutcome outcome = agent.Verify(text, StatusCheck.Lists(new Dictionary<string, string> { ["u"] = text }));
            Assert.False(outcome.Valid);
            Assert.False(string.IsNullOrEmpty(outcome.Reason));
        }
    }

    [Fact]
    public void AListThatCannotBeReadIsLeftOut()
    {
        AgentIdentity agent = AgentIdentity.Create();
        foreach (string? odd in new[] { null, "", "\ud800", "{\"a\":\"\ud800\"}", "{\"a\":\"\\ud800\"}", new string('[', 100000) })
        {
            VerifyOutcome outcome = agent.Verify(agent.Sign("read", "t", "r"),
                StatusCheck.Lists(new Dictionary<string, string> { ["u"] = odd! }));
            Assert.True(outcome.Valid, outcome.Reason);
        }
    }

    // An ML-DSA key pinned for the identity's own DID counts: a credential of
    // that DID with the Ed25519 proof alone is refused, under RequirePostQuantum
    // false too.
    [Fact]
    public void AKeyPinnedForTheOwnDidRequiresItsProof()
    {
        var agent = AgentIdentity.Create(postQuantumSuite: "");
        Assert.Null(agent.MldsaPublicKeyB64);
        string SignOne() => agent.Sign("read", "t", "r", Classical);
        var loose = new AgentVerifyOptions { RequirePostQuantum = false };
        Assert.True(agent.Verify(SignOne(), StatusCheck.NoLists, requirePostQuantum: false).Valid);
        Assert.True(agent.VerifyWithOptions(SignOne(), loose).Valid);

        using var ml = JsonDocument.Parse(Vouch.GenerateMldsa());
        string pinned = Text(ml.RootElement, "public_b64");
        agent.Trust(agent.Did, agent.PublicKeyB64, pinned);
        Assert.False(agent.Verify(SignOne(), StatusCheck.NoLists, requirePostQuantum: false).Valid);
        Assert.False(agent.VerifyWithOptions(SignOne(), loose).Valid);

        // An identity with an ML-DSA key of its own checks with that key.
        var both = AgentIdentity.Create();
        both.Trust(both.Did, both.PublicKeyB64, pinned);
        Assert.True(both.Verify(both.Sign("read", "t", "r"), StatusCheck.NoLists).Valid);
        Assert.True(both.VerifyWithOptions(both.Sign("read", "t", "r"), new AgentVerifyOptions()).Valid);
    }
}
