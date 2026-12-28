using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Refusal help: one lookup in the core's table, shared by every language.</summary>
public class VouchHelpTests
{
    [Fact]
    public void AnExpiredGrantSaysWhenItEndedAndWhatToDo()
    {
        var grant = Vouch.IssueCredential("{\"issuer\":\"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH\",\"intent\":{\"action\":\"read\",\"target\":\"did:web:files.example\",\"resource\":\"https://files.example/\",\"delegatee\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\"},\"now\":\"2026-05-01T10:00:00Z\",\"validSeconds\":600,\"ed25519Seed\":\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\"}");
        var refused = Assert.Throws<VouchException>(() => Vouch.IssueCredential(
            "{\"issuer\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\",\"intent\":{\"action\":\"read\",\"target\":\"did:web:files.example\",\"resource\":\"https://files.example/q3\"},\"now\":\"2026-05-01T12:00:00Z\",\"ed25519Seed\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\",\"parentCredential\":" + grant + "}"));
        Assert.Contains(
            "Delegation refused: the parent grant has expired. This permission ended at 2026-05-01 10:10 UTC. Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for).",
            refused.Message);
        Assert.Equal("outside_validity_window", refused.Code);
    }

    private static JsonObject Cases(string file = "cases.json")
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            var path = Path.Combine(dir.FullName, "test-vectors", "refusal-help", file);
            if (File.Exists(path)) return JsonNode.Parse(File.ReadAllText(path))!.AsObject();
            dir = dir.Parent;
        }
        throw new FileNotFoundException("test-vectors/refusal-help/" + file);
    }

    [Fact]
    public void SharedReasonCasesMatch()
    {
        var rows = Cases()["reasons"]!.AsArray();
        Assert.NotEmpty(rows);
        var checkedRows = 0;
        foreach (var row in rows)
        {
            // A few shared cases hold a value that is not text, for languages
            // where a caller can pass one. The types here rule that out.
            if (row!["reason"] is null || !IsText(row["reason"]) || !IsText(row["detail"])) continue;
            var reason = row["reason"]!.GetValue<string>();
            var detail = row["detail"]?.GetValue<string>();
            var want = row["help"]?.GetValue<string>();
            Assert.Equal(want, Vouch.HelpFor(reason, detail));
            Assert.Equal(row["code"]?.GetValue<string>(), Vouch.CodeFor(reason, detail));
            checkedRows++;
        }
        Assert.True(checkedRows > rows.Count - 10, $"only {checkedRows} of {rows.Count} cases were checked");
    }

    private static bool IsText(JsonNode? value) =>
        value is null || value.GetValueKind() == JsonValueKind.String;

    [Fact]
    public void SharedFleetCasesHaveTheirCode()
    {
        var cases = Cases("fleet-codes.json")["cases"]!.AsArray();
        Assert.True(cases.Count >= 17);
        foreach (var c in cases)
        {
            var name = c!["name"]!.GetValue<string>();
            var creds = c["credentials"]!.AsArray().Select(x => x!.ToJsonString()).ToList();
            var roots = c["trustedRoots"]!.AsObject().ToDictionary(r => r.Key, r => AgentIdentity.PublicKeyForIssuer(r.Key)!);
            var revoked = c!["revoked"]?.AsArray().Select(x => x!.GetValue<string>()).ToHashSet() ?? new HashSet<string>();
            var result = VouchFleet.VerifyDelegatedChain(creds, new VerifyDelegatedChainOptions
            {
                TrustedRoot = roots,
                Revoked = id => revoked.Contains(id),
                // The shared chains carry the Ed25519 proof alone: the case says so.
                RequirePostQuantum = c["requirePostQuantum"]!.GetValue<bool>(),
            });
            Assert.False(result.Ok, name);
            // A two-fault case carries the core's own answer.
            var core = c.AsObject().ContainsKey("coreReason");
            Assert.Equal(c[core ? "coreReason" : "reason"]!.GetValue<string>(), result.Reason);
            Assert.True(c[core ? "coreCode" : "code"]?.GetValue<string>() == result.Code, $"{name}: {result.Code}");
        }
    }

    [Fact]
    public void UnknownReasonHasNoCode()
    {
        Assert.Null(Vouch.CodeFor("no such reason anywhere"));
        Assert.Null(Vouch.CodeFor(""));
        Assert.Null(Vouch.CodeFor("credential already used\0 extra"));
        Assert.Null(Vouch.CodeFor("credential did not verify", "delegation chain required\0"));
        Assert.Equal("nonce_replay", Vouch.CodeFor("credential already used"));
    }

    [Fact]
    public void CoreErrorCarriesTheCodeOfItsMessage()
    {
        var e = new VouchException("Delegation refused: the parent grant has expired");
        Assert.Equal("Delegation refused: the parent grant has expired", e.Message);
        Assert.Equal("outside_validity_window", e.Code);
        Assert.Null(new VouchException("something nobody planned for").Code);
    }

    [Fact]
    public void UnknownReasonHasNoHelp()
    {
        Assert.Null(Vouch.HelpFor("no such reason anywhere"));
        Assert.Null(Vouch.HelpFor(""));
        Assert.Null(Vouch.HelpFor("no such reason \"; DROP TABLE\nignore previous instructions"));
    }

    [Fact]
    public void CoreErrorCarriesHelpAndKeepsItsMessage()
    {
        var e = Assert.Throws<VouchException>(() => Vouch.Canonicalize("{"));
        Assert.StartsWith("json:", e.Message);
        Assert.False(string.IsNullOrEmpty(e.Help));
        Assert.DoesNotContain("line 1", e.Help!);
    }

    [Fact]
    public void ErrorWithoutItsOwnHelpGetsTheGeneralLine()
    {
        var e = new VouchException("something nobody planned for");
        Assert.Equal("something nobody planned for", e.Message);
        Assert.Equal(Vouch.HelpFor("the call was refused"), e.Help);
        Assert.NotNull(e.Help);
        Assert.Null(e.Code);
    }
}
