using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>What a call must name as its resource, and the caller's workload read from its client certificate.</summary>
public class GuardCallsTests
{
    private const string Agent = "spiffe://example.org/ns/prod/sa/agent";
    private static readonly DateTimeOffset VectorNow = DateTimeOffset.Parse("2026-12-01T12:00:00Z");

    private static JsonObject Vector(string path) => GuardVectorTests.Vector(path);

    private static byte[] Der(string pem)
        => Convert.FromBase64String(string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal))));

    private static byte[][] Chain(string name)
        => Vector("spiffe/peer-certificates.json")["cases"]!.AsArray().Single(c => c!["name"]!.GetValue<string>() == name)!
            ["chain"]!.AsArray().Select(p => Der(p!.GetValue<string>())).ToArray();

    private static Dictionary<string, string> Bundles(string file = "spiffe/peer-certificates.json")
        => Vector(file)["bundles"]!.AsObject().ToDictionary(
            b => b.Key, b => string.Concat(b.Value!.AsArray().Select(p => p!.GetValue<string>())));

    [Fact]
    public void CallResourceAsTheVectorSays()
    {
        foreach (JsonNode? one in Vector("call-resource/vector.json")["cases"]!.AsArray())
        {
            string name = one!["name"]!.GetValue<string>();
            string arguments = one["arguments"]!.GetValue<string>();
            string? template = one["template"]?.GetValue<string>();
            if (one["resource"] is null)
                Assert.Throws<VouchException>(() => Guard.CallResource(arguments, template));
            else
                Assert.True(one["resource"]!.GetValue<string>() == Guard.CallResource(arguments, template), name);
        }
    }

    // Real signatures: ECDSA, RSA and RSA-PSS are checked with .NET's own cryptography.
    [Theory]
    [InlineData("spiffe/peer-certificates.json")]
    [InlineData("spiffe/svid-certificates.json")]
    public void CertificatesAsTheVectorSays(string file)
    {
        var wrong = new List<string>();
        foreach (JsonNode? one in Vector(file)["cases"]!.AsArray())
        {
            // A reader of its own: it remembers the intermediates it has seen.
            var reader = new PeerCertificate(Bundles(file));
            string name = one!["name"]!.GetValue<string>();
            byte[][] chain = one["chain"]!.AsArray().Select(p => Der(p!.GetValue<string>())).ToArray();
            string got;
            string? said = null;
            try
            {
                got = reader.Read(chain, VectorNow);
            }
            catch (PeerCertificateException e)
            {
                got = e.Reason;
                said = e.Detail;
            }
            string expected = (one["spiffeId"] ?? one["reason"])!.GetValue<string>();
            if (got != expected) wrong.Add($"{name}: {got}, not {expected}");
            if (said != one["detail"]?.GetValue<string>()) wrong.Add($"{name}: said {said}");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    // A client can name a new signature type on every call: the log says the reason once,
    // with the first detail.
    [Fact]
    public void EachReasonIsToldOnceWhateverItsDetail()
    {
        const string file = "spiffe/svid-certificates.json";
        var reader = new PeerCertificate(Bundles(file));
        byte[] leaf = Der(Vector(file)["cases"]!.AsArray()
            .Single(c => c!["name"]!.GetValue<string>() == "a SHA-1 signature")!["chain"]![0]!.GetValue<string>());
        // sha1WithRSAEncryption, 1.2.840.113549.1.1.5, in the certificate and in its signature.
        byte[] oid = Convert.FromHexString("06092a864886f70d010105");
        var at = Enumerable.Range(0, leaf.Length - oid.Length + 1)
            .Where(i => leaf.AsSpan(i, oid.Length).SequenceEqual(oid)).ToList();
        Assert.Equal(2, at.Count);
        var details = new HashSet<string>();
        var said = new System.IO.StringWriter();
        System.IO.TextWriter before = Console.Error;
        Console.SetError(said);
        try
        {
            // 100 certificates, each with a signature type of its own.
            for (int last = 0x10; last < 0x74; last++)
            {
                byte[] patched = (byte[])leaf.Clone();
                foreach (int i in at) patched[i + oid.Length - 1] = (byte)last;
                var refused = Assert.Throws<PeerCertificateException>(() => reader.Read(new[] { patched }, VectorNow));
                Assert.Equal("svid_untrusted", refused.Reason);
                Assert.Contains($"1.2.840.113549.1.1.{last}", refused.Detail);
                details.Add(refused.Detail!);
                Assert.Null(reader.ReadOrNull(new[] { patched }, VectorNow));
            }
        }
        finally
        {
            Console.SetError(before);
        }
        Assert.Equal(100, details.Count);
        // Other tests may write to standard error meanwhile: count only the lines of these certificates.
        var told = said.ToString().Split('\n').Where(l => l.Contains("1.2.840.113549.1.1.", StringComparison.Ordinal)).ToList();
        Assert.Single(told);
        Assert.Contains("1.2.840.113549.1.1.16", told[0]);
    }

    [Fact]
    public void TheSharedChainsAsPythonJudgesThem()
    {
        JsonObject vector = Vector("spiffe/svid-chains.json");
        string domain = vector["trustDomain"]!.GetValue<string>();
        DateTimeOffset now = DateTimeOffset.Parse(vector["now"]!.GetValue<string>());
        var wrong = new List<string>();
        foreach (JsonNode? one in vector["cases"]!.AsArray())
        {
            var reader = new PeerCertificate(new Dictionary<string, string>
            {
                [domain] = string.Concat(one!["bundle"]!.AsArray().Select(p => p!.GetValue<string>())),
            });
            byte[][] chain = one["chain"]!.AsArray().Select(p => Der(p!.GetValue<string>())).ToArray();
            string got;
            try
            {
                got = reader.Read(chain, now);
            }
            catch (PeerCertificateException e)
            {
                got = e.Reason;
            }
            string expected = (one["spiffeId"] ?? one["reason"])!.GetValue<string>();
            if (got != expected) wrong.Add($"{one["name"]}: {got}, not {expected}");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    [Fact]
    public void ASetupMistakeAndNoCertificate()
    {
        Assert.Throws<VouchException>(() => new PeerCertificate(new Dictionary<string, string> { ["example.org"] = "junk" }));
        var reader = new PeerCertificate(Bundles());
        Assert.Equal("svid_unavailable", Assert.Throws<PeerCertificateException>(() => reader.Read(Array.Empty<byte[]>())).Reason);
        Assert.Null(reader.ReadOrNull(new[] { new byte[] { 1, 2, 3 } }));
    }

    [Fact]
    public void AHostThatSaysNoRefuses()
    {
        var no = new PeerCertificate(Bundles(), _ => false);
        Assert.Equal("svid_untrusted", Assert.Throws<PeerCertificateException>(() => no.Read(Chain("a long-lived ECDSA workload"))).Reason);
    }

    private static (AgentIdentity Agent, Guard Gate, Rules Rules) Gate(bool reads)
    {
        AgentIdentity agent = AgentIdentity.Create();
        JsonObject keys = JsonNode.Parse(Vouch.GenerateEd25519())!.AsObject();
        string seed = keys["seed_b64"]!.GetValue<string>();
        string did = keys["did_key"]!.GetValue<string>();
        agent = AgentIdentity.Load(did, seed, keys["public_b64"]!.GetValue<string>());
        string At(int seconds) => DateTimeOffset.UtcNow.AddSeconds(seconds).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
        var binding = new JsonObject
        {
            ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"),
            ["type"] = new JsonArray("VerifiableCredential", "VouchSpiffeBinding"),
            ["id"] = "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",
            ["issuer"] = did,
            ["validFrom"] = At(-60),
            ["validUntil"] = At(3600),
            ["credentialSubject"] = new JsonObject { ["id"] = did, ["spiffeId"] = Agent, ["trustDomain"] = "example.org" },
        };
        string signed = Vouch.AttachProof(binding.ToJsonString(), seed, did + "#" + did["did:key:".Length..], At(0));
        // This is about certificates, so the agent holds the Ed25519 key alone and
        // the guard takes that alone.
        Rules rules = new Rules("crm", trustedRoot: did,
                sections: new JsonObject { ["credential"] = new JsonObject { ["requirePostQuantum"] = false } })
            .Allow("read_customer", "customers/**");
        var gate = new Guard(rules.ToPolicy(), new GuardOptions
        {
            Audit = Audit.Off,
            Spiffe = new SpiffeBindings(signed),
            PeerCertificate = reads ? new PeerCertificate(Bundles()) : null,
            ReplayStore = new MemoryReplayStore(),
        });
        return (agent, gate, rules);
    }

    private static string Credential(AgentIdentity agent, string action = "read_customer", string resource = "customers/7")
        => agent.Sign(action, "crm", resource, new SignOptions { PostQuantum = false });

    [Fact]
    public void TheWorkloadComesFromTheCertificateAlone()
    {
        var (agent, gate, _) = Gate(true);
        bool Ask(string? passed, string? workload) => gate.Check(Credential(agent),
            new Call("read_customer", "customers/7")
            {
                PeerSpiffeId = passed,
                PeerCertificate = workload is null ? null : Chain(workload),
            }).Allowed;
        Assert.True(Ask(null, "a long-lived workload"));
        Assert.True(Ask(null, "a long-lived ECDSA workload"));
        Assert.True(Ask("spiffe://example.org/other", "a long-lived workload"));
        Assert.False(Ask(Agent, "another long-lived workload"));
        Assert.False(Ask(Agent, null));
        foreach (string refused in new[] { "two SPIFFE IDs", "a web address only", "a partner's authority signs our ID", "a trust domain nobody accepts", "expired" })
            Assert.False(Ask(Agent, refused), refused);
    }

    [Fact]
    public void WithNoReaderACertificateStillSilencesThePassedId()
    {
        var (agent, gate, _) = Gate(false);
        var call = new Call("read_customer", "customers/7") { PeerSpiffeId = Agent };
        Assert.True(gate.Check(Credential(agent), call).Allowed);
        Decision refused = gate.Check(Credential(agent),
            new Call("read_customer", "customers/7") { PeerSpiffeId = Agent, PeerCertificate = Chain("a long-lived workload") });
        Assert.False(refused.Allowed);
        Assert.Equal("no SPIFFE ID from the mTLS peer", refused.Detail);
    }

    [Fact]
    public void AReaderWithoutSpiffeBindingsStopsTheStart()
    {
        AgentIdentity agent = AgentIdentity.Create();
        var error = Assert.Throws<PolicyException>(() => new Guard(
            new Rules("crm", trustedRoot: agent.Did).Allow("read_customer", "customers/**").ToPolicy(),
            new GuardOptions { Audit = Audit.Off, PeerCertificate = new PeerCertificate(Bundles()) }));
        Assert.StartsWith("PeerCertificate says which workspace a call comes from, and the guard does not check it.", error.Message);
    }

    [Fact]
    public void AToolCallReadsTheCertificateToo()
    {
        var (agent, gate, _) = Gate(true);
        var parameters = new JsonObject
        {
            ["name"] = "read_customer",
            ["arguments"] = new JsonObject { ["id"] = 7 },
            ["_meta"] = new JsonObject { ["com.vouch-protocol/credential"] = Credential(agent) },
        };
        Decision allowed = gate.CheckToolCall(parameters.ToJsonString(), "customers/{id}", peerCertificate: Chain("a long-lived workload"));
        Assert.True(allowed.Allowed, allowed.Detail);
    }

    [Fact]
    public void AToolThatExistsButIsNotAllowedAndAResourceOutsideTheTemplate()
    {
        AgentIdentity agent = AgentIdentity.Create();
        var gate = new Guard(new Rules("crm", trustedRoot: agent.Did).TrustKey(agent).Allow("read_customer", "customers/**").ToPolicy(),
            new GuardOptions { Audit = Audit.Off, ReplayStore = new MemoryReplayStore() });
        Decision Ask(string tool, JsonNode id, string signedFor)
        {
            var parameters = new JsonObject
            {
                ["name"] = tool,
                ["arguments"] = new JsonObject { ["id"] = id },
                ["_meta"] = new JsonObject { ["com.vouch-protocol/credential"] = agent.Sign(tool, "crm", signedFor) },
            };
            return gate.CheckToolCall(parameters.ToJsonString(), "customers/{id}");
        }
        Assert.True(Ask("read_customer", 7, "customers/7").Allowed);
        Assert.Equal(GuardReason.NoMatchingRule, Ask("delete_customer", 7, "customers/7").Reason);
        Assert.Equal(GuardReason.Mismatch, Ask("read_customer", 8, "customers/7").Reason);
        Assert.False(Ask("read_customer", "../admin", "customers/7").Allowed);
    }
}
