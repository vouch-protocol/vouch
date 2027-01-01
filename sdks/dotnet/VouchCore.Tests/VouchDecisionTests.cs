using System;
using System.IO;
using System.Text;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>The verifier's decision, the reference issuer, authority state, reasoned actions and
/// the post-quantum proof set, through the same JSON entry points as every other SDK.</summary>
public class VouchDecisionTests
{
    private static string Now()
        => DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);

    private static (string seed, string pub, string did) Key()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        var r = kp.RootElement;
        return (r.GetProperty("seed_b64").GetString()!, r.GetProperty("public_b64").GetString()!, r.GetProperty("did_key").GetString()!);
    }

    private static string Issue(string seed, string did, string resource = "https://x/y")
    {
        var request = JsonSerializer.Serialize(new
        {
            issuer = did,
            intent = new { action = "read", target = "t", resource },
            now = Now(),
            validSeconds = 300,
            verificationMethod = did + "#key-1",
            ed25519Seed = seed,
        });
        return Vouch.IssueCredential(request);
    }

    // The credentials issued here carry the Ed25519 proof alone, so the
    // decision opts out of the post-quantum proof unless told otherwise.
    private static string Decide(string credential, bool requirePostQuantum = false)
    {
        var body = JsonSerializer.Serialize(new { credential, now = Now(), clockSkewSeconds = 30, requirePostQuantum });
        return Vouch.VerifyDecision(body);
    }

    [Fact]
    public void IssueThenDecide()
    {
        var (seed, _, did) = Key();
        var credential = Issue(seed, did);
        using var strict = JsonDocument.Parse(Decide(credential, requirePostQuantum: true));
        Assert.False(strict.RootElement.GetProperty("valid").GetBoolean());
        Assert.Equal("a post-quantum proof is required", strict.RootElement.GetProperty("reason").GetString());
        using var decision = JsonDocument.Parse(Decide(credential));
        Assert.True(decision.RootElement.GetProperty("valid").GetBoolean());
        Assert.True(decision.RootElement.GetProperty("replay").GetProperty("singleUse").GetBoolean());

        var tampered = credential.Replace("https://x/y", "https://x/z");
        using var refused = JsonDocument.Parse(Decide(tampered));
        Assert.False(refused.RootElement.GetProperty("valid").GetBoolean());
    }

    [Fact]
    public void InputsNeededAndReplayIdentity()
    {
        var (seed, _, did) = Key();
        var credential = Issue(seed, did);
        using var plan = JsonDocument.Parse(Vouch.VerifyInputsNeeded(JsonSerializer.Serialize(new { credential, now = Now(), phase = "documents" })));
        Assert.Equal(JsonValueKind.Null, plan.RootElement.GetProperty("refusal").ValueKind);
        // replay_identity takes the credential as a JSON object.
        using var replay = JsonDocument.Parse(Vouch.ReplayIdentity("{\"credential\":" + credential + ",\"now\":\"" + Now() + "\",\"clockSkewSeconds\":30}"));
        Assert.False(string.IsNullOrEmpty(replay.RootElement.GetProperty("key").GetString()));
    }

    [Fact]
    public void AGrantThatWasChangedIsRefused()
    {
        var (bossSeed, _, boss) = Key();
        var (_, _, agent) = Key();
        var grant = Vouch.IssueCredential(JsonSerializer.Serialize(new
        {
            issuer = boss,
            intent = new { action = "read", target = "t", resource = "files", delegatee = agent },
            now = Now(),
            validSeconds = 300,
            ed25519Seed = bossSeed,
        }));
        string Check(string parent) => Vouch.CheckParentGrants("{\"parentCredential\":" + parent + ",\"now\":\"" + Now() + "\"}");
        Assert.Equal("{\"refusal\":null,\"unchecked\":[]}", Check(grant));
        Assert.Contains("the parent grant's signature does not verify", Check(grant.Replace("\"files\"", "\"everything\"")));
        Assert.Throws<VouchException>(() => Vouch.CheckParentGrants("not json"));
    }

    [Fact]
    public void ARealCoreRefusalHasItsCode()
    {
        var (bossSeed, _, boss) = Key();
        var (agentSeed, _, agent) = Key();
        var (_, _, other) = Key();
        var grant = Vouch.IssueCredential(JsonSerializer.Serialize(new
        {
            issuer = boss,
            intent = new { action = "read", target = "t", resource = "files", delegatee = other },
            now = Now(),
            validSeconds = 300,
            ed25519Seed = bossSeed,
        }));
        var request = "{\"issuer\":\"" + agent + "\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"files\"},"
            + "\"now\":\"" + Now() + "\",\"validSeconds\":60,\"ed25519Seed\":\"" + agentSeed + "\",\"parentCredential\":" + grant + "}";
        // The core's refusal is its words alone, and has its code.
        var refused = Assert.Throws<VouchException>(() => Vouch.IssueCredential(request));
        Assert.StartsWith("Delegation refused:", refused.Message);
        Assert.Equal("subject_issuer_mismatch", refused.Code);
    }

    [Fact]
    public void MalformedRequestsThrow()
    {
        Assert.Throws<VouchException>(() => Vouch.VerifyDecision("{\"now\": 1}"));
        Assert.Throws<VouchException>(() => Vouch.IssueCredential("not json"));
        Assert.Throws<VouchException>(() => Vouch.ReasoningRules("{\"fn\": \"nope\"}"));
        Assert.Throws<VouchException>(() => Vouch.SignAuthorityState("{}"));
    }

    [Fact]
    public void AuthorityStateSignsAndVerifies()
    {
        var (seed, pub, did) = Key();
        var request = JsonSerializer.Serialize(new
        {
            issuerDid = did, credentialId = "urn:uuid:00000000-0000-4000-8000-000000000001",
            authorityEpoch = 3, status = "active",
            validFrom = "2026-12-04T00:00:00Z", validUntil = "2026-12-04T01:00:00Z",
            seed, verificationMethod = did + "#key-1", created = "2026-12-04T00:00:00Z",
            postQuantum = false,
        });
        var state = Vouch.SignAuthorityState(request);
        var verify = JsonSerializer.Serialize(new { fn = "verify", credential = state, publicKey = pub, now = "2026-12-04T00:30:00Z", clockSkewSeconds = 30, requirePostQuantum = false });
        using var verdict = JsonDocument.Parse(Vouch.AuthorityStateRules(verify));
        Assert.True(verdict.RootElement.GetProperty("valid").GetBoolean());
        Assert.Throws<VouchException>(() => Vouch.SignAuthorityState(request.Replace("\"authorityEpoch\":3", "\"authorityEpoch\":-1")));
        using var problem = JsonDocument.Parse(Vouch.LivePassAuthorityProblem("{\"authorityStatus\":\"active\"}"));
        Assert.Equal(JsonValueKind.String, problem.RootElement.GetProperty("problem").ValueKind);
    }

    // The shared vector is written against the reference max seal ages
    // (300 seconds for the high tier, 60 for critical); a deployment opts in.
    private static string Reference(int tier) => tier switch
    {
        3 => ",\"requirement\":{\"requireFreshSeal\":true,\"maxAgeSeconds\":300}",
        4 => ",\"requirement\":{\"requireFreshSeal\":true,\"maxAgeSeconds\":60}",
        _ => "",
    };

    [Fact]
    public void ReasoningMatchesTheSharedVector()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "intent-recheck-vector.json");
        using var vector = JsonDocument.Parse(File.ReadAllText(path));
        var escrow = Convert.ToBase64String(Convert.FromHexString(vector.RootElement.GetProperty("escrow_public_key_hex").GetString()!));
        var agent = Convert.ToBase64String(Convert.FromHexString(vector.RootElement.GetProperty("public_key_hex").GetString()!));
        var agentMl = vector.RootElement.GetProperty("mldsa_public_key").GetRawText();
        var escrowMl = vector.RootElement.GetProperty("escrow_mldsa_public_key").GetRawText();
        foreach (var c in vector.RootElement.GetProperty("cases").EnumerateArray())
        {
            var request = "{\"fn\":\"recheckIntentFreshness\",\"credential\":" + c.GetProperty("credential").GetRawText() +
                ",\"tier\":" + c.GetProperty("tier").GetRawText() + ",\"lastPulse\":" + c.GetProperty("last_pulse").GetRawText() +
                ",\"now\":" + c.GetProperty("now").GetRawText() + ",\"clockSkewSeconds\":30,\"escrowPublicKey\":\"" + escrow + "\"" +
                ",\"escrowMldsaPublicKey\":" + escrowMl +
                Reference(c.GetProperty("tier").GetInt32()) + "}";
            using var got = JsonDocument.Parse(Vouch.ReasoningRules(request));
            Assert.Equal(c.GetProperty("expected_reason").GetRawText(), got.RootElement.GetProperty("reason").GetRawText());
            var check = "{\"credential\":" + c.GetProperty("credential").GetRawText() + ",\"publicKey\":\"" + agent +
                "\",\"escrowPublicKey\":\"" + escrow + "\",\"mldsaPublicKey\":" + agentMl +
                ",\"escrowMldsaPublicKey\":" + escrowMl + ",\"requireEscrow\":false,\"now\":" +
                c.GetProperty("now").GetRawText() + ",\"clockSkewSeconds\":30}";
            using var checkedAction = JsonDocument.Parse(Reasoning.CheckReasonedAction(check));
            Assert.Equal(c.GetProperty("expected_check_reason").GetRawText(),
                checkedAction.RootElement.GetProperty("reason").GetRawText());
        }
    }

    // A justification is signed only for the action it names.
    [Fact]
    public void SigningMatchesTheSharedJustificationVector()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "justification-vector.json");
        using var vector = JsonDocument.Parse(File.ReadAllText(path));
        var v = vector.RootElement;
        foreach (var c in v.GetProperty("sign").EnumerateArray())
        {
            var request = "{\"fn\":\"signReasonedAction\",\"seed\":" + v.GetProperty("seed_b64").GetRawText() +
                ",\"issuerDid\":" + v.GetProperty("did").GetRawText() +
                ",\"verificationMethod\":" + v.GetProperty("verification_method").GetRawText() +
                ",\"validFrom\":" + v.GetProperty("signed_at").GetRawText() + ",\"credentialId\":\"urn:uuid:1\"" +
                ",\"intent\":" + c.GetProperty("intent").GetRawText() +
                ",\"justification\":" + c.GetProperty("justification").GetRawText() +
                ",\"mldsaSecretKey\":" + v.GetProperty("mldsa_secret_key_b64").GetRawText() +
                ",\"mldsaPublicKey\":" + v.GetProperty("mldsa_public_key_b64").GetRawText() + "}";
            var reason = c.GetProperty("expected_reason").GetString();
            if (reason is null)
            {
                using var signed = JsonDocument.Parse(Vouch.ReasoningRules(request));
                Assert.Equal(2, signed.RootElement.GetProperty("proof").GetArrayLength());
                var digest = signed.RootElement.GetProperty("credentialSubject").GetProperty("justification")
                    .GetProperty("commitment").GetProperty("digest").GetString();
                Assert.Equal(c.GetProperty("expected_digest").GetString(), digest);
            }
            else
            {
                var refused = Assert.Throws<VouchException>(() => Vouch.ReasoningRules(request));
                Assert.Contains(reason, refused.Message);
            }
        }
    }

    [Fact]
    public void MldsaAndTheProofSet()
    {
        var (seed, pub, did) = Key();
        using var ml = JsonDocument.Parse(Vouch.GenerateMldsa());
        var secret = ml.RootElement.GetProperty("secret_b64").GetString()!;
        var mlPub = ml.RootElement.GetProperty("public_b64").GetString()!;
        var message = Convert.ToBase64String(Encoding.UTF8.GetBytes("hello"));
        var sig = Vouch.MldsaSign(secret, mlPub, message);
        Assert.True(Vouch.MldsaVerify(mlPub, message, sig));
        Assert.False(Vouch.MldsaVerify(mlPub, Convert.ToBase64String(Encoding.UTF8.GetBytes("hellp")), sig));

        var credential = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\"" + did + "\",\"credentialSubject\":{\"id\":\"" + did + "\"}}";
        var signed = Vouch.SignDual(credential, seed, secret, mlPub, did + "#key-1", did + "#key-2", "2026-12-04T00:00:00Z");
        Assert.True(Vouch.VerifyDual(signed, pub, mlPub));
        Assert.False(Vouch.VerifyDual(signed.Replace("VerifiableCredential", "VerifiableCredentiaX"), pub, mlPub));
    }
    [Fact]
    public void ASignedDocumentHoldsOnlyExactWholeNumbers()
    {
        using var file = JsonDocument.Parse(File.ReadAllText("exact-numbers-vector.json"));
        var v = file.RootElement;
        string Text(string name) => v.GetProperty(name).GetString()!;
        foreach (var c in v.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var document = c.GetProperty("document").GetString()!;
            var unsigned = c.GetProperty("unsigned").GetString()!;
            string Sign() => Vouch.AttachProof(unsigned, Text("seedB64"), Text("verificationMethod"), "2026-12-24T00:00:00Z");
            if (c.GetProperty("accepted").GetBoolean())
            {
                Assert.True(Vouch.VerifyProof(document, Text("publicKeyB64")), name);
                Assert.True(Vouch.VerifyProof(Sign(), Text("publicKeyB64")), name);
                continue;
            }
            var message = c.GetProperty("message").GetString()!;
            var refused = Assert.Throws<VouchException>(() => Vouch.VerifyProof(document, Text("publicKeyB64")));
            Assert.EndsWith(message, refused.Message);
            if (!c.TryGetProperty("proofOnly", out _))
                Assert.EndsWith(message, Assert.Throws<VouchException>(() => { Sign(); }).Message);
        }
        foreach (var p in v.GetProperty("passportUris").EnumerateArray())
        {
            var uri = p.GetProperty("uri").GetString()!;
            if (p.GetProperty("accepted").GetBoolean())
            {
                Assert.StartsWith("{", VouchRobotics.DecodePassport(uri));
                continue;
            }
            var refused = Assert.Throws<VouchException>(() => VouchRobotics.DecodePassport(uri));
            Assert.EndsWith(p.GetProperty("message").GetString()!, refused.Message);
        }
    }
}
