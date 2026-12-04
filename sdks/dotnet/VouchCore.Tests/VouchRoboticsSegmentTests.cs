using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Runs the segmented-verification vector (test-vectors/robotics/segment_vector.json)
/// through the .NET wrapper's robotics call: each case's segments fed in order with
/// the state the previous segment returned, the verdict and state after each, and
/// the finish against a signed head. Also checks the host's input limits.
/// </summary>
public class VouchRoboticsSegmentTests
{
    private static string Text(JsonNode? n) => n is null ? "null" : n.ToJsonString();

    [Fact]
    public void SegmentVectorHolds()
    {
        var cases = JsonNode.Parse(File.ReadAllText("robotics-segment-vector.json"))!["cases"]!.AsArray();
        Assert.True(cases.Count >= 15);
        var failures = new List<string>();
        foreach (var cn in cases)
        {
            var c = cn!.AsObject();
            string name = c["name"]!.GetValue<string>();
            bool log = c["kind"]!.GetValue<string>() == "log";
            var tamper = c["tamper"]?.AsObject();
            int? drop = c["dropKeyBefore"]?.GetValue<int>();
            JsonObject? state = null;
            var segments = c["segments"]!.AsArray();
            var expected = c["expected"]!.AsArray();
            for (int k = 0; k < segments.Count; k++)
            {
                if (tamper != null && tamper["before"]!.GetValue<int>() == k && state != null)
                {
                    foreach (var kv in tamper["set"]!.AsObject()) state[kv.Key] = kv.Value?.DeepClone();
                }
                var req = new JsonObject { [log ? "entries" : "embodiments"] = segments[k]!.DeepClone() };
                if (state != null) req["state"] = state.DeepClone();
                if (c["stateKey"] != null && (drop == null || k < drop)) req["stateKey"] = c["stateKey"]!.DeepClone();
                var outText = VouchRobotics.Call(log ? "verify_log_segment" : "check_no_fork_segment", req.ToJsonString());
                var o = JsonNode.Parse(outText)!.AsObject();
                var exp = expected[k]!.AsObject();
                var fields = log ? new[] { "ok", "reason" } : new[] { "ok", "reason", "conflict" };
                foreach (var f in fields)
                {
                    if (Text(o[f]) != Text(exp[f])) failures.Add($"{name} segment {k} {f}: {Text(o[f])}");
                }
                if (exp.ContainsKey("state"))
                {
                    if (o["state"] != null) failures.Add($"{name} segment {k}: a state came back");
                    state = null;
                    continue;
                }
                state = o["state"]!.AsObject();
                foreach (var f in log ? new[] { "nextSeq", "lastHash", "check" } : new[] { "count", "digest", "check" })
                {
                    if (Text(state[f]) != Text(exp[f])) failures.Add($"{name} segment {k} state {f}");
                }
            }
            var fin = c["finish"]?.AsObject();
            if (fin != null)
            {
                var req = new JsonObject
                {
                    ["state"] = state?.DeepClone(),
                    ["head"] = fin["head"]!.DeepClone(),
                    ["count"] = fin["count"]!.DeepClone(),
                };
                if (c["stateKey"] != null) req["stateKey"] = c["stateKey"]!.DeepClone();
                var got = JsonNode.Parse(VouchRobotics.Call("finish_log_segments", req.ToJsonString()));
                if (Text(got) != Text(fin["expected"])) failures.Add($"{name} finish: {Text(got)}");
            }
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [Fact]
    public void LimitsAreCappedAndRaise()
    {
        var sb = new StringBuilder("{\"entries\":[0");
        for (int i = 0; i < 1_000_000; i++) sb.Append(",0");
        sb.Append("]}");
        string req = sb.ToString();
        var e = Assert.ThrowsAny<Exception>(() => VouchRobotics.Call("verify_safety_log", req));
        Assert.Contains("more than 1000000 items", e.Message);
        var o = JsonNode.Parse(VouchRobotics.CallLimited("verify_safety_log", req, 0, 2_000_000))!;
        Assert.Equal("entry 0 is not an object", o["reason"]!.GetValue<string>());
        var ceiling = Assert.ThrowsAny<Exception>(
            () => VouchRobotics.CallLimited("verify_safety_log", "{\"entries\":[]}", (1UL << 30) + 1, 0));
        Assert.Contains("hard ceiling of 1073741824 bytes", ceiling.Message);
    }
}
