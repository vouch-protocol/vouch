// The audit trail, outcomes, history, limits on a permission and actions that
// wait, against the shared vectors and with damaged input.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class AccountabilityTests
{
    private const string Did = "did:web:agent.example";
    private const string Key = "1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No=";
    private const string Multikey = "z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs";
    private const string OtherKey = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";
    private const string Signer =
        "{\"did\":\"did:web:agent.example\",\"verificationMethod\":\"did:web:agent.example#key-1\"," +
        "\"created\":\"2026-01-01T00:00:00Z\",\"seed\":\"FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=\"}";

    private static string Vectors(string path)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string found = Path.Combine(dir.FullName, "test-vectors", path);
            if (File.Exists(found) || Directory.Exists(found)) return found;
        }
        throw new FileNotFoundException("test-vectors/" + path);
    }

    private static JsonNode Parse(string text) => JsonNode.Parse(text)!;
    private static string Quoted(string text) => JsonSerializer.Serialize(text);
    private static bool Ok(string answer) => (bool)Parse(answer)["ok"]!;
    private static string Document(string answer)
    {
        var doc = Parse(answer)["document"]!;
        return doc is JsonValue ? (string)doc! : doc.ToJsonString();
    }

    [Fact]
    public void History_matches_the_shared_vector()
    {
        string folder = Vectors("agent-history") + "/";
        var vector = Parse(File.ReadAllText(folder + "vector.json"));
        var names = new Dictionary<string, string>
        {
            ["audit_trails"] = "auditTrails", ["audit_heads"] = "auditHeads", ["audit_head_key"] = "auditHeadKey",
            ["flight_recorders"] = "flightRecorders", ["vitals_dirs"] = "vitalsDirs", ["live_passes"] = "livePasses", ["log_public_key"] = "logPublicKey",
        };
        foreach (var item in vector["cases"]!.AsArray())
        {
            var request = new JsonObject { ["did"] = (string)vector["did"]! };
            foreach (var (arg, value) in item!["args"]!.AsObject())
            {
                bool paths = arg != "keys" && arg != "audit_head_key" && arg != "log_public_key";
                request[names.GetValueOrDefault(arg, arg)] = paths
                    ? new JsonArray(value!.AsArray().Select(p => (JsonNode?)JsonValue.Create(folder + (string)p!)).ToArray())
                    : value!.DeepClone();
            }
            string got = Accountability.BuildHistory(request.ToJsonString()).Replace(folder, "");
            Assert.Equal(Vouch.Canonicalize(item["answer"]!.ToJsonString()), Vouch.Canonicalize(got));
            var table = new JsonObject { ["did"] = (string)vector["did"]!, ["records"] = Parse(got)["records"]!.DeepClone() };
            Assert.Equal((string)item["table"]!, (string)Parse(Accountability.RenderTable(table.ToJsonString()))["table"]!);
        }
        Assert.Throws<VouchException>(() => Accountability.BuildHistory("{\"did\":\"nobody\"}"));
        Assert.Throws<VouchException>(() => Accountability.BuildHistory("{\"did\":\"did:key:z\",\"fn\":\"open\"}"));
    }

    [Fact]
    public void Deliberation_matches_the_shared_vector()
    {
        var records = new[] { "executeCredential", "intentCredential", "escrowReceipt", "logReceipt", "credential" };
        JsonNode? Text(JsonNode? v) => v is null || v is JsonValue ? v?.DeepClone() : JsonValue.Create(v.ToJsonString());
        var vector = Parse(File.ReadAllText(Vectors("deliberation/vector.json")));
        foreach (var item in vector["cases"]!.AsArray())
        {
            var request = new JsonObject();
            foreach (var (name, value) in item!["request"]!.AsObject())
            {
                if (name == "fn") continue;
                if (records.Contains(name)) request[name] = Text(value);
                else if ((name == "vetoes" || name == "otherIntents") && value != null)
                    request[name] = new JsonArray(value.AsArray().Select(Text).ToArray());
                else request[name] = value?.DeepClone();
            }
            var got = Parse(Reasoning.CheckExecution(request.ToJsonString()));
            Assert.Equal((string?)item["expected"], (string?)got["reason"]);
        }
    }

    [Fact]
    public void Justification_matches_the_shared_vector()
    {
        var vector = Parse(File.ReadAllText(Vectors("justification/vector.json")));
        foreach (var item in vector["verify"]!.AsArray())
        {
            var request = new JsonObject
            {
                ["justification"] = item!["justification"]!.ToJsonString(),
                ["credential"] = item["credential"]!.ToJsonString(),
                ["publicKey"] = (string)vector["public_key_b64"]!,
            };
            if (item["records"] is JsonObject found)
            {
                var artifacts = new JsonObject();
                foreach (var (name, record) in found)
                {
                    artifacts[name] = record is null ? null
                        : new JsonObject { [record is JsonValue ? "text" : "json"] = record.DeepClone() };
                }
                request["artifacts"] = artifacts;
            }
            var got = Parse(Reasoning.VerifyJustification(request.ToJsonString()));
            Assert.Equal((string?)item["expected_reason"], (string?)got["reason"]);
        }
    }

    [Fact]
    public void Audit_trail_shows_every_change()
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".jsonl");
        try
        {
            var trail = new AuditTrail(path);
            var vector = Parse(File.ReadAllText(Vectors("audit-trail/vectors.json")));
            foreach (var e in vector["entries"]!.AsArray())
            {
                var got = Parse(trail.Append((string)e!["action"]!, (string)e["actor"]!, (string)e["resource"]!,
                    (string?)e["decision"], null, (string)e["timestamp"]!));
                Assert.Equal((string)e["entry_hash"]!, (string)got["entryHash"]!);
            }
            string before = File.ReadAllText(path);
            foreach (var bad in new[] { "{\"n\":1e20}", "{\"n\":18446744073709551616}", "{\"a\":1,\"a\":2}", "[1]", "{},\"actor\":\"x\"" })
            {
                Assert.ThrowsAny<Exception>(() => trail.Append("x", metadataJson: bad));
            }
            Assert.Equal(before, File.ReadAllText(path));

            string head = Document(trail.SignedHead(Signer));
            Assert.True(Ok(trail.Verify(head, Key)));
            Assert.False(Ok(trail.Verify(head, OtherKey)));
            Assert.Equal(2, new AuditTrail(path, head, Key).ProvenCount);

            string exported = Document(trail.SignedExport(Signer));
            bool Export(string text, string key) => Ok(Accountability.VerifyExport(
                "{\"document\":" + Quoted(text) + ",\"publicKey\":" + Quoted(key) + "}"));
            Assert.True(Export(exported, Key));
            Assert.False(Export(exported, OtherKey));
            Assert.False(Export(exported.Replace("read_file", "rm_file"), Key));

            File.WriteAllText(path, before.Replace("read_file", "rm_file"));
            Assert.False(Ok(AuditTrail.Read(path)));
            Assert.Throws<VouchException>(() => new AuditTrail(path));
            File.WriteAllText(path, before[..(before.IndexOf('\n') + 1)]);
            Assert.True(Ok(AuditTrail.Read(path)));
            Assert.False(Ok(AuditTrail.Read(path, head, Key)));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Outcomes_are_committed_and_attested()
    {
        var commit = Parse(Accountability.CommitOutcome("{\"signer\":" + Signer +
            ",\"claim\":{\"price\":10},\"settlement\":{\"method\":\"oracle\",\"resolutionCriteria\":\"close\"}}"));
        string commitment = Document(commit.ToJsonString());
        bool Holds(string text, string key) => Ok(Accountability.VerifyCommitment(
            "{\"commitment\":" + Quoted(text) + ",\"publicKey\":" + Quoted(key) + "}"));
        Assert.True(Holds(commitment, Key));
        Assert.False(Holds(commitment, OtherKey));
        Assert.False(Holds(commitment.Replace("oracle", "friend"), Key));

        string attested = Document(Accountability.AttestOutcome("{\"signer\":" + Signer + ",\"commitment\":" +
            Quoted(commitment) + ",\"outcome\":{\"price\":11},\"secret\":" + Quoted((string)commit["secret"]!) + "}"));
        bool Attested(string text) => Ok(Accountability.VerifyAttestation("{\"attestation\":" + Quoted(text) +
            ",\"publicKey\":" + Quoted(Key) + ",\"commitment\":" + Quoted(commitment) +
            ",\"committerPublicKey\":" + Quoted(Key) + "}"));
        Assert.True(Attested(attested));
        Assert.False(Attested(attested.Replace("11", "12")));
        Assert.Throws<VouchException>(() => Accountability.AttestOutcome("{\"signer\":" + Signer +
            ",\"commitment\":" + Quoted(commitment) + ",\"outcome\":{},\"claim\":{\"price\":99}}"));
    }

    [Fact]
    public void A_limited_permission_holds_its_limits()
    {
        string link = Document(Reasoning.BuildCapability("{\"signer\":" + Signer +
            ",\"to\":\"did:web:helper.example\",\"attenuation\":" + Quoted("{\"action\":[\"pay\"]}") +
            ",\"caveats\":[" + Quoted("{\"id\":\"c1\",\"type\":\"value_ceiling\",\"params\":{\"field\":\"amount\",\"max\":100}}") +
            "],\"validFrom\":\"2026-01-01T00:00:00Z\",\"now\":\"2026-01-01T00:00:00Z\"}"));
        string Ask(string text, int amount) => "{\"chain\":[" + Quoted(text) + "],\"context\":" +
            Quoted("{\"action\":\"pay\",\"amount\":" + amount + "}") + ",\"rootIssuer\":" + Quoted(Did) +
            ",\"now\":\"2026-01-01T00:10:00Z\"}";
        Func<string, string?> key = _ => Multikey;
        Assert.True(Ok(Reasoning.VerifyCapability(Ask(link, 50), key)));
        Assert.False(Ok(Reasoning.VerifyCapability(Ask(link, 101), key)));
        Assert.False(Ok(Reasoning.VerifyCapability(Ask(link, 50))));
        Assert.False(Ok(Reasoning.VerifyCapability(Ask(link.Replace("helper.example", "thief.example"), 50), key)));
        Assert.Equal("capability_revoked", (string?)Parse(Reasoning.VerifyCapability(Ask(link, 50), key, _ => true))["reason"]);
        Assert.False(Ok(Reasoning.VerifyCapability(Ask(link, 50), key, _ => throw new InvalidOperationException("down"))));
    }
}
