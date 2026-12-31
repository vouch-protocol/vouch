using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

// Replica identities, live authority co-signs and did:webvh create, against
// the shared vectors the Python reference made, and under attack.
public class ReplicaCosignWebvhTests
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern IntPtr vouch_identity_rules([MarshalAs(UnmanagedType.LPUTF8Str)] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_ed25519_sign([MarshalAs(UnmanagedType.LPUTF8Str)] string seed, [MarshalAs(UnmanagedType.LPUTF8Str)] string message, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    private static string Take(IntPtr result, IntPtr err)
    {
        if (result == IntPtr.Zero)
        {
            string message = Marshal.PtrToStringUTF8(err) ?? "error";
            vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result)!;
        vouch_string_free(result);
        return text;
    }

    private static string IdentityRules(string request) => Take(vouch_identity_rules(request, out IntPtr e), e);

    private static byte[] Ed25519Sign(byte[] seed, byte[] message)
        => Convert.FromBase64String(Take(vouch_ed25519_sign(Convert.ToBase64String(seed), Convert.ToBase64String(message), out IntPtr e), e));

    private static JsonNode Vector(string path)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string found = Path.Combine(dir.FullName, "test-vectors", path);
            if (File.Exists(found)) return JsonNode.Parse(File.ReadAllText(found), null, new() { MaxDepth = 256 })!;
        }
        throw new FileNotFoundException("test-vectors/" + path);
    }

    private static byte[] Seed(long n)
    {
        var seed = new byte[32];
        for (int i = 0; i < 8; i++) seed[31 - i] = (byte)(n >> (8 * i));
        return seed;
    }

    // -- Replica identities ---------------------------------------------------

    [Fact]
    public void EverySharedReplicaCase()
    {
        JsonNode v = Vector("replica-identity/vector.json");
        int ran = 0;
        foreach (string list in new[] { "issue", "act" })
        {
            foreach (JsonNode? c in v[list]!.AsArray())
            {
                string name = c!["name"]!.GetValue<string>();
                JsonNode expect = c["expect"]!;
                string request = c["request"]!.ToJsonString();
                if (expect["error"] is JsonNode error)
                {
                    var e = Assert.Throws<VouchException>(() => IdentityRules(request));
                    Assert.Equal(error.GetValue<string>(), e.Message);
                }
                else
                {
                    var credential = JsonNode.Parse(IdentityRules(request))!["credential"]!;
                    Assert.StartsWith("urn:uuid:", credential["id"]!.GetValue<string>());
                    string publicKey = c["request"]!["keys"]!["ed25519PublicKey"]!.GetValue<string>();
                    Assert.True(Vouch.VerifyProof(credential.ToJsonString(), publicKey), name);
                    credential["id"] = null;
                    credential["proof"]!["proofValue"] = null;
                    Assert.True(JsonNode.DeepEquals(expect["credential"], credential), name);
                }
                ran++;
            }
        }
        Assert.Equal(8, ran);
    }

    [Fact]
    public void AReplicaActsInsideItsGrantAndNoFurther()
    {
        AgentIdentity parent = AgentIdentity.Create();
        var (copy, grant) = parent.IssueReplica("read", "crm", "customers");
        Assert.NotEqual(parent.Did, copy.Did);
        var g = JsonNode.Parse(grant)!;
        Assert.Equal(parent.Did, g["credentialSubject"]!["intent"]!["replicaOf"]!.GetValue<string>());
        Assert.Equal(copy.Did, g["credentialSubject"]!["intent"]!["delegatee"]!.GetValue<string>());

        var under = new SignOptions { ParentCredential = grant };
        string action = copy.Sign("read", "crm", "customers/7", under);
        AgentIdentity verifier = AgentIdentity.Create();
        // Each DID names only its Ed25519 key: the ML-DSA keys are pinned too.
        verifier.Trust(parent.Did, parent.PublicKeyB64);
        verifier.Trust(copy.Did, copy.PublicKeyB64);
        Assert.False(verifier.Verify(action));
        verifier.Trust(parent.Did, parent.PublicKeyB64, parent.MldsaPublicKeyB64);
        verifier.Trust(copy.Did, copy.PublicKeyB64, copy.MldsaPublicKeyB64);
        Assert.True(verifier.Verify(action));
        // The grant carries both proofs; PostQuantum = false signs it with the Ed25519 key alone.
        Assert.Equal(2, ((JsonArray)g["proof"]!).Count);
        var classical = JsonNode.Parse(parent.IssueReplica("read", "crm", "customers", new ReplicaOptions { PostQuantum = false }).Grant)!;
        Assert.Equal("eddsa-jcs-2022", classical["proof"]!["cryptosuite"]!.GetValue<string>());
        // The replica is an AgentIdentity that remembers its grant: no parent credential needed.
        Assert.IsType<AgentIdentity>(copy);
        Assert.True(verifier.Verify(copy.Sign("read", "crm", "customers/8", new SignOptions())));
        Assert.True(verifier.Verify(copy.Sign("read", "crm", "customers/9")));
        Assert.Throws<VouchException>(() => copy.Sign("read", "crm", "salaries/7", new SignOptions()));

        // Wider than the grant.
        Assert.Throws<VouchException>(() => copy.Sign("read", "crm", "salaries/7", under));
        Assert.Throws<VouchException>(() => copy.Sign("delete", "crm", "customers/7", under));
        // A replica cannot hand its grant on.
        AgentIdentity other = AgentIdentity.Create();
        var onward = Assert.Throws<VouchException>(() => copy.Delegate(other.Did, "read", "crm", "customers",
            new DelegateOptions { ParentCredential = grant }));
        Assert.Contains("replica_chain_too_long", onward.Message);
        // Someone else cannot sign under it.
        Assert.Throws<VouchException>(() => other.Sign("read", "crm", "customers/7", under));
        // A changed grant does not verify.
        string changed = grant.Replace("\"customers\"", "\"salaries\"");
        Assert.True(AgentIdentity.VerifyWith(grant, parent.PublicKeyB64, parent.MldsaPublicKeyB64));
        Assert.False(AgentIdentity.VerifyWith(changed, parent.PublicKeyB64, parent.MldsaPublicKeyB64));
        Assert.False(AgentIdentity.VerifyWith(grant, copy.PublicKeyB64, parent.MldsaPublicKeyB64));
        Assert.False(AgentIdentity.VerifyWith(grant, parent.PublicKeyB64, copy.MldsaPublicKeyB64));
    }

    [Fact]
    public void AReplicaWithTheParentsDidIsRefused()
    {
        AgentIdentity parent = AgentIdentity.Create();
        AgentIdentity same = AgentIdentity.Load(parent.Did, parent.SeedB64, parent.PublicKeyB64);
        var e = Assert.Throws<VouchException>(() => parent.IssueReplica("read", "crm", "customers",
            new ReplicaOptions { Replica = same }));
        Assert.Contains("a replica needs a DID of its own", e.Message);
    }

    [Fact]
    public void AStatusEntryAndALifetimeAreKept()
    {
        AgentIdentity parent = AgentIdentity.Create();
        AgentIdentity copy = AgentIdentity.Create();
        string status = "{\"id\":\"https://s.example.com/l#1\",\"type\":\"BitstringStatusListEntry\",\"statusPurpose\":\"revocation\",\"statusListIndex\":\"1\",\"statusListCredential\":\"https://s.example.com/l\"}";
        var made = parent.IssueReplica("read", "crm", "customers",
            new ReplicaOptions { Replica = copy, ValidSeconds = 600, CredentialStatus = status });
        Assert.Same(copy, made.Replica);
        var g = JsonNode.Parse(made.Grant)!;
        Assert.Equal("1", g["credentialStatus"]!["statusListIndex"]!.GetValue<string>());
        var from = DateTimeOffset.Parse(g["validFrom"]!.GetValue<string>());
        var until = DateTimeOffset.Parse(g["validUntil"]!.GetValue<string>());
        Assert.Equal(600, (until - from).TotalSeconds);
        Assert.Throws<VouchException>(() => parent.IssueReplica("read", "crm", "customers",
            new ReplicaOptions { CredentialStatus = "7" }));
        Assert.Throws<VouchException>(() => parent.IssueReplica("read", "crm", "customers",
            new ReplicaOptions { CredentialStatus = "not json" }));
    }

    [Fact]
    public void AParentWhoseKeyIsHeldElsewhereSignsAReplicaGrant()
    {
        AgentIdentity local = AgentIdentity.Create();
        byte[] localSeed = Convert.FromBase64String(local.SeedB64);
        AgentIdentity held = AgentIdentity.FromBackend(local.Did, Jwk(local.PublicKeyB64), input => Ed25519Sign(localSeed, input));
        // A key held elsewhere signs with the Ed25519 key alone, once told to.
        Assert.Contains("PostQuantum = false",
            Assert.Throws<VouchException>(() => held.IssueReplica("read", "crm", "customers")).Message);
        var (copy, grant) = held.IssueReplica("read", "crm", "customers", new ReplicaOptions { PostQuantum = false });
        Assert.True(Vouch.VerifyProof(grant, local.PublicKeyB64));
        Assert.Equal(local.Did, JsonNode.Parse(grant)!["credentialSubject"]!["intent"]!["replicaOf"]!.GetValue<string>());
        AgentIdentity bad = AgentIdentity.FromBackend(local.Did, Jwk(local.PublicKeyB64), input => Ed25519Sign(Seed(5), input));
        Assert.Throws<VouchException>(() => bad.IssueReplica("read", "crm", "customers", new ReplicaOptions { Replica = copy, PostQuantum = false }));
    }

    private static string Jwk(string publicB64)
        => "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + Convert.ToBase64String(Convert.FromBase64String(publicB64)).TrimEnd('=').Replace('+', '-').Replace('/', '_') + "\"}";

    // -- Live authority co-signs ----------------------------------------------

    [Fact]
    public void EverySharedCosignCase()
    {
        JsonNode v = Vector("live-cosign/vector.json");
        foreach (JsonNode? c in v["prepare"]!.AsArray())
        {
            string request = c!["request"]!.ToJsonString();
            if (c["expect"]!["error"] is JsonNode error)
                Assert.Equal(error.GetValue<string>(), Assert.Throws<VouchException>(() => Vouch.AuthorityStateRules(request)).Message);
            else
                Assert.True(JsonNode.DeepEquals(c["expect"], JsonNode.Parse(Vouch.AuthorityStateRules(request))), c["name"]!.GetValue<string>());
        }
        foreach (JsonNode? c in v["build"]!.AsArray())
        {
            byte[] seed = Convert.FromBase64String(c!["seed"]!.GetValue<string>());
            string made = LiveCosign.Build(c["authority"]!.GetValue<string>(), c["authorityEpoch"]!.GetValue<long>(),
                input => Ed25519Sign(seed, input), c["status"]!.GetValue<string>(), c["nonce"]!.GetValue<string>(),
                DateTimeOffset.Parse(c["created"]!.GetValue<string>()));
            Assert.True(JsonNode.DeepEquals(c["expect"], JsonNode.Parse(made)), c["name"]!.GetValue<string>());
        }
        int verified = 0;
        foreach (JsonNode? c in v["verify"]!.AsArray())
        {
            string name = c!["name"]!.GetValue<string>();
            JsonNode r = c["request"]!;
            Assert.True(JsonNode.DeepEquals(c["expect"], JsonNode.Parse(Vouch.AuthorityStateRules(r.ToJsonString()))), name);
            if (r["maxAgeSeconds"] is JsonValue max && max.TryGetValue(out long whole))
            {
                var got = LiveCosign.Verify(r["cosign"]!.ToJsonString(), Convert.FromBase64String(r["groupPublicKey"]!.GetValue<string>()),
                    r["expectedNonce"]!.GetValue<string>(), whole, DateTimeOffset.Parse(r["now"]!.GetValue<string>()));
                Assert.Equal(c["expect"]!["ok"]!.GetValue<bool>(), got.Ok);
                Assert.Equal(c["expect"]!["reason"]!.GetValue<string>(), got.Reason);
                Assert.Equal(c["expect"]!["authorityEpoch"]?.GetValue<long>(), got.AuthorityEpoch);
                Assert.Equal(c["expect"]!["status"]?.GetValue<string>(), got.Status);
                verified++;
            }
        }
        Assert.True(verified >= 20);
    }

    [Fact]
    public void ACosignIsGoodOnlyForItsNonceItsWindowAndItsGroup()
    {
        byte[] group = Seed(21);
        byte[] groupKey = Convert.FromBase64String(Vector("live-cosign/vector.json")["groupPublicKey"]!.GetValue<string>());
        var created = DateTimeOffset.UtcNow;
        string cosign = LiveCosign.Build("did:web:treasury.example.com", 4, input => Ed25519Sign(group, input), nonce: "action-1", created: created);
        Assert.True(LiveCosign.Verify(cosign, groupKey, "action-1", now: created.AddSeconds(1)).Ok);
        Assert.Equal("cosign_nonce_mismatch", LiveCosign.Verify(cosign, groupKey, "action-2", now: created.AddSeconds(1)).Reason);
        Assert.StartsWith("cosign_stale", LiveCosign.Verify(cosign, groupKey, "action-1", now: created.AddSeconds(31)).Reason);
        Assert.Equal("cosign_future_dated", LiveCosign.Verify(cosign, groupKey, "action-1", now: created.AddSeconds(-31)).Reason);
        // A key outside the group.
        string outsider = LiveCosign.Build("did:web:treasury.example.com", 4, input => Ed25519Sign(Seed(22), input), nonce: "action-1", created: created);
        var no = LiveCosign.Verify(outsider, groupKey, "action-1", now: created.AddSeconds(1));
        Assert.False(no.Ok);
        Assert.Equal("cosign_signature_invalid", no.Reason);
        Assert.Null(no.AuthorityEpoch);
        // A changed member or signature.
        var node = JsonNode.Parse(cosign)!;
        node["authorityEpoch"] = 5;
        Assert.Equal("cosign_signature_invalid", LiveCosign.Verify(node.ToJsonString(), groupKey, "action-1", now: created.AddSeconds(1)).Reason);
        node = JsonNode.Parse(cosign)!;
        string pv = node["proofValue"]!.GetValue<string>();
        node["proofValue"] = pv[..^2] + (pv.EndsWith("11") ? "22" : "11");
        Assert.False(LiveCosign.Verify(node.ToJsonString(), groupKey, "action-1", now: created.AddSeconds(1)).Ok);
        // Not JSON, a short key.
        Assert.Equal("cosign_malformed", LiveCosign.Verify("{not json", groupKey, "action-1").Reason);
        Assert.Equal("cosign_bad_key", LiveCosign.Verify(cosign, new byte[31], "action-1", now: created.AddSeconds(1)).Reason);
        // A fresh nonce when none is given.
        string a = LiveCosign.Build("did:web:a.example", 1, input => Ed25519Sign(group, input));
        string b = LiveCosign.Build("did:web:a.example", 1, input => Ed25519Sign(group, input), nonce: "");
        Assert.Equal(32, JsonNode.Parse(a)!["nonce"]!.GetValue<string>().Length);
        Assert.NotEqual(JsonNode.Parse(a)!["nonce"]!.ToJsonString(), JsonNode.Parse(b)!["nonce"]!.ToJsonString());
    }

    [Fact]
    public void ASignFunctionThatFailsNeverGivesACosign()
    {
        Assert.Throws<VouchException>(() => LiveCosign.Build("did:web:a.example", 1, _ => throw new InvalidOperationException("quorum not reached")));
        Assert.Throws<VouchException>(() => LiveCosign.Build("did:web:a.example", 1, _ => new byte[10]));
        Assert.Throws<VouchException>(() => LiveCosign.Build("did:web:a.example", 1, _ => null!));
        Assert.Throws<VouchException>(() => LiveCosign.Build("did:web:a.example", 1, _ => new byte[64], status: "paused"));
        Assert.Throws<VouchException>(() => LiveCosign.Build("did:web:a.example", -1, _ => new byte[64]));
    }

    // -- did:webvh create -------------------------------------------------------

    private static string VerifyLog(string did, string log, string now)
        => Vouch.VerifyDidWebvhLog(new JsonObject { ["did"] = did, ["log"] = log, ["now"] = now }.ToJsonString());

    [Fact]
    public void EverySharedCreateCase()
    {
        JsonNode v = Vector("did-webvh/vector.json");
        int ran = 0;
        foreach (JsonNode? c in v["create"]!.AsArray())
        {
            var path = new List<string>();
            foreach (JsonNode? p in c!["path"]!.AsArray()) path.Add(p!.GetValue<string>());
            DidWebvhLog made = DidWebvh.CreateLog(Seed(c["seed"]!.GetValue<long>()), c["domain"]!.GetValue<string>(),
                path, DateTimeOffset.Parse(c["now"]!.GetValue<string>()));
            Assert.Equal(c["expected"]!["did"]!.GetValue<string>(), made.Did);
            Assert.Equal(c["expected"]!["url"]!.GetValue<string>(), made.Url);
            Assert.Equal(c["expected"]!["log"]!.GetValue<string>(), made.Log);
            var resolved = JsonNode.Parse(VerifyLog(made.Did, made.Log, c["now"]!.GetValue<string>()))!;
            Assert.Null(resolved["error"]);
            Assert.Equal(made.Did, resolved["document"]!["id"]!.GetValue<string>());
            ran++;
        }
        Assert.Equal(3, ran);
    }

    [Fact]
    public void AChangedLogIsRefused()
    {
        const string now = "2026-01-01T00:00:00Z";
        DidWebvhLog made = DidWebvh.CreateLog(Seed(7), "example.com", null, DateTimeOffset.Parse(now));
        var entry = JsonNode.Parse(made.Log)!;
        string vid = entry["versionId"]!.GetValue<string>();
        entry["versionId"] = vid[..^1] + (vid.EndsWith("a") ? "b" : "a");
        Assert.NotNull(JsonNode.Parse(VerifyLog(made.Did, entry.ToJsonString() + "\n", now))!["error"]);

        var second = JsonNode.Parse(made.Log)!;
        second["versionId"] = "2-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq";
        second["versionTime"] = "2026-01-01T00:00:01Z";
        Assert.NotNull(JsonNode.Parse(VerifyLog(made.Did, made.Log + second.ToJsonString() + "\n", "2026-01-01T00:00:02Z"))!["error"]);

        DidWebvhLog other = DidWebvh.CreateLog(Seed(8), "example.com", null, DateTimeOffset.Parse(now));
        Assert.NotNull(JsonNode.Parse(VerifyLog(made.Did, other.Log, now))!["error"]);
    }

    [Fact]
    public void BadDomainsSeedsAndKeysAreRefused()
    {
        foreach (string domain in new[] { "localhost", "127.0.0.1", "example", "exa/mple.com", "a.com:1:2" })
        {
            var e = Assert.Throws<VouchException>(() => DidWebvh.CreateLog(Seed(1), domain));
            Assert.StartsWith("invalidDid", e.Message);
        }
        Assert.Throws<VouchException>(() => DidWebvh.CreateLog(Seed(1), "example.com", new[] { "..", "x" }));
        Assert.Throws<VouchException>(() => DidWebvh.CreateLog(new byte[31], "example.com"));
        Assert.Throws<VouchException>(() => DidWebvh.CreateLog((byte[])null!, "example.com"));

        AgentIdentity agent = AgentIdentity.Create();
        DidWebvhLog own = DidWebvh.CreateLog(agent, "example.com");
        Assert.Contains("\"updateKeys\":[\"", own.Log);
        Assert.StartsWith("did:webvh:", own.Did);
        byte[] seed = Convert.FromBase64String(agent.SeedB64);
        AgentIdentity held = AgentIdentity.FromBackend(agent.Did, Jwk(agent.PublicKeyB64), input => Ed25519Sign(seed, input));
        Assert.Throws<VouchException>(() => DidWebvh.CreateLog(held, "example.com"));
    }
}
