using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Runs the robotics scope vector (test-vectors/robotics/scope_vector.json) through
/// the .NET wrapper's robotics call: a limit the checks cannot read in full never
/// allows a motion, every case answers what the Python reference answered, and a
/// refused case is refused here too. The typed actions go through the plain check
/// with any value the case leaves out left out.
/// </summary>
public class VouchRoboticsScopeTests
{
    private static JsonObject Vector() =>
        JsonNode.Parse(File.ReadAllText("robotics-scope-vector.json"))!.AsObject();

    private static string Text(JsonNode? n) => n is null ? "null" : n.ToJsonString();

    [Fact]
    public void ScopeVectorHolds()
    {
        var cases = Vector()["cases"]!.AsArray();
        Assert.True(cases.Count >= 60);
        var failures = new List<string>();
        foreach (var cn in cases)
        {
            var c = cn!.AsObject();
            string name = c["name"]!.GetValue<string>();
            string fn = c["fn"]!.GetValue<string>();
            string request = c["request"]!.ToJsonString();
            if (c["error"]?.GetValue<bool>() == true)
            {
                try
                {
                    VouchRobotics.Call(fn, request);
                    failures.Add($"{name}: expected a refusal");
                }
                catch (Exception) { }
                continue;
            }
            string got = Text(JsonNode.Parse(VouchRobotics.Call(fn, request)));
            if (got != Text(c["expect"])) failures.Add($"{name}: {got}");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [Fact]
    public void TypedActionsMatchPython()
    {
        var typed = Vector()["typedActions"]!.AsArray();
        Assert.NotEmpty(typed);
        foreach (var cn in typed)
        {
            var c = cn!.AsObject();
            var req = new JsonObject { ["scope"] = c["scope"]!.DeepClone(), ["action"] = c["action"]!.DeepClone() };
            string got = Text(JsonNode.Parse(VouchRobotics.Call("check_physical_action_scope", req.ToJsonString())));
            Assert.True(got == Text(c["expect"]), $"{c["name"]}: {got}");
        }
    }

    [Fact]
    public void TheNamedWrappersAnswerLikeTheCall()
    {
        foreach (var cn in Vector()["cases"]!.AsArray())
        {
            var c = cn!.AsObject();
            string fn = c["fn"]!.GetValue<string>();
            if (c["error"]?.GetValue<bool>() == true) continue;
            string expect = Text(c["expect"]);
            if (fn == "verify_physical_scope_credential")
            {
                string got = Text(JsonNode.Parse(VouchRobotics.VerifyPhysicalScopeCredential(c["request"]!.ToJsonString())));
                Assert.True(got == expect, $"{c["name"]}: {got}");
            }
            else if (fn == "verify_geoscoped_sub_grant")
            {
                var p = c["request"]!["params"]!.DeepClone().AsObject();
                if (c["request"]!["now"] != null) p["now"] = c["request"]!["now"]!.DeepClone();
                string got = Text(JsonNode.Parse(VouchRobotics.VerifyGeoscopedSubGrant(p.ToJsonString())));
                Assert.True(got == expect, $"{c["name"]}: {got}");
            }
        }
    }
}
