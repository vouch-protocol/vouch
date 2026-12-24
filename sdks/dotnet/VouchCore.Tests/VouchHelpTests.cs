using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Refusal help: one lookup in the core's table, shared by every language.</summary>
public class VouchHelpTests
{
    private static JsonObject Cases()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            var path = Path.Combine(dir.FullName, "test-vectors", "refusal-help", "cases.json");
            if (File.Exists(path)) return JsonNode.Parse(File.ReadAllText(path))!.AsObject();
            dir = dir.Parent;
        }
        throw new FileNotFoundException("test-vectors/refusal-help/cases.json");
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
            checkedRows++;
        }
        Assert.True(checkedRows > rows.Count - 10, $"only {checkedRows} of {rows.Count} cases were checked");
    }

    private static bool IsText(JsonNode? value) =>
        value is null || value.GetValueKind() == JsonValueKind.String;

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
    public void ErrorWithoutHelpHasNullHelp()
    {
        var e = new VouchException("something nobody planned for");
        Assert.Equal("something nobody planned for", e.Message);
        Assert.Null(e.Help);
    }
}
