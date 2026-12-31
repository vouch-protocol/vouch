using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Runs the shared robotics vectors (Python-signed inputs with the Python
/// reference's results) through the .NET wrapper: the parity vector (ODD,
/// handover, validity witness, snapshot freshness, status, passport, swarm and
/// control chain), the edge vector (every disconnected-edge, DTN and
/// quorum-trust function, called by name) and the issuer-binding vector (the
/// threshold predicates and chains the C ABI exposes).
/// </summary>
public class VouchRoboticsVectorTests
{
    private const string DefaultNow = "2026-01-01T00:02:00Z";

    private static JsonObject Load(string file) => JsonNode.Parse(File.ReadAllText(file))!.AsObject();

    private static JsonNode? Clone(JsonNode? n) => n?.DeepClone();

    private static string P(params (string Key, JsonNode? Value)[] kv)
    {
        var o = new JsonObject();
        foreach (var (k, v) in kv) o[k] = Clone(v);
        return o.ToJsonString();
    }

    private static string B64UrlToB64(string s)
    {
        string b = s.Replace('-', '+').Replace('_', '/');
        switch (b.Length % 4)
        {
            case 2: b += "=="; break;
            case 3: b += "="; break;
        }
        return Convert.ToBase64String(Convert.FromBase64String(b));
    }

    // Structural equality with a relative tolerance on numbers, the same rule
    // the JVM and WASM vector runners use.
    private static bool Same(JsonNode? a, JsonNode? b, double tol)
    {
        if (a is null || b is null) return a is null && b is null;
        if (a is JsonArray xa && b is JsonArray xb)
            return xa.Count == xb.Count && xa.Zip(xb).All(t => Same(t.First, t.Second, tol));
        if (a is JsonObject oa && b is JsonObject ob)
            return oa.Count == ob.Count && oa.All(e => ob.ContainsKey(e.Key) && Same(e.Value, ob[e.Key], tol));
        if (a is JsonValue va && b is JsonValue vb)
        {
            if (va.GetValueKind() == System.Text.Json.JsonValueKind.Number
                && vb.GetValueKind() == System.Text.Json.JsonValueKind.Number)
            {
                double x = va.GetValue<double>(), y = vb.GetValue<double>();
                return Math.Abs(x - y) <= tol * Math.Max(Math.Max(Math.Abs(x), Math.Abs(y)), 1.0);
            }
            return a.ToJsonString() == b.ToJsonString();
        }
        return false;
    }

    private static JsonNode? Parse(string s) => JsonNode.Parse(s);

    private static JsonObject RunParity(JsonObject c)
    {
        JsonNode? now = c["now"] is JsonValue ? c["now"] : JsonValue.Create(DefaultNow);
        string kind = c["kind"]!.GetValue<string>();
        var got = new JsonObject();
        switch (kind)
        {
            case "odd_credential":
                return Parse(VouchRobotics.VerifyOddCredential(P(("credential", c["credential"]), ("publicKeys", c["keys"]),
                    ("robotDid", c["robotDid"]), ("trustedOperators", c["trustedOperators"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "check_in_domain":
            {
                var r = Parse(VouchRobotics.CheckInDomain(P(("domain", c["domain"]), ("observed", c["observed"]))))!.AsObject();
                var codes = new JsonArray();
                foreach (var x in r["reasons"]!.AsArray()) codes.Add(x!.GetValue<string>().Split(':', 2)[0]);
                got["ok"] = Clone(r["ok"]);
                got["codes"] = codes;
                return got;
            }
            case "odd_conformance":
            {
                var r = Parse(VouchRobotics.VerifyOddConformance(P(("credential", c["credential"]), ("publicKeys", c["keys"]),
                    ("domain", c["domain"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
                got["ok"] = Clone(r["ok"]);
                got["inDomain"] = r["subject"] is JsonObject s ? Clone(s["inDomain"]) : null;
                return got;
            }
            case "human_handover":
                return Parse(VouchRobotics.VerifyHumanHandover(P(("credential", c["credential"]), ("publicKeys", c["keys"]),
                    ("scope", c["scope"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "handover_ack":
                return Parse(VouchRobotics.VerifyHandoverAck(P(("credential", c["credential"]), ("publicKeys", c["keys"]),
                    ("handover", c["handover"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "validity_witness":
                return Parse(VouchRobotics.VerifyValidityWitness(P(("witness", c["witness"]), ("signedRoot", c["signedRoot"]),
                    ("publicKeys", c["keys"]), ("credentialId", c["credentialId"]), ("verifierEpoch", c["verifierEpoch"]),
                    ("tier", c["tier"]), ("maxEpochGap", c["maxEpochGap"]), ("seenEpoch", c["seenEpoch"]),
                    ("now", JsonValue.Create(DefaultNow))), postQuantumJson: Classical.Rule))!.AsObject();
            case "snapshot_freshness":
                return Parse(VouchRobotics.EvaluateSnapshotFreshness(P(("tier", c["tier"]), ("credentialStatus", c["credentialStatus"]),
                    ("snapshot", c["snapshot"]), ("credentialIssuer", c["credentialIssuer"]), ("publicKeys", c["keys"]),
                    ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "status_check":
            {
                var p = new JsonObject { ["credential"] = Clone(c["credential"]), ["statusList"] = Clone(c["statusList"]), ["now"] = Clone(now) };
                if (c["keys"] is not null) p["publicKeys"] = Clone(c["keys"]);
                try
                {
                    got["result"] = Clone(Parse(VouchRobotics.CheckCredentialStatusSigned(p.ToJsonString(), postQuantumJson: Classical.Rule))!["result"]);
                    got["error"] = false;
                }
                catch (VouchException)
                {
                    got["result"] = null;
                    got["error"] = true;
                }
                return got;
            }
            case "pq_mldsa_map":
            {
                var ed = c["edKeys"]!.AsObject().First();
                string edB64 = B64UrlToB64(ed.Value!.GetValue<string>());
                string mlText = c["mldsaKeys"] is JsonValue v && v.TryGetValue<string>(out var str) ? str : c["mldsaKeys"]!.ToJsonString();
                string mlB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(mlText));
                got["ok"] = VouchRobotics.VerifyRobotCredential(c["credential"]!.ToJsonString(), edB64, mlB64, ed.Key);
                return got;
            }
            case "passport_issuer":
            {
                var r = Parse(VouchRobotics.VerifyPassportSummary(P(("passport", c["credential"]), ("publicKeys", c["keys"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
                got["ok"] = Clone(r["ok"]);
                got["issuer"] = r["summary"] is JsonObject s ? Clone(s["issuer"]) : null;
                return got;
            }
            case "swarm_membership":
                return Parse(VouchRobotics.VerifySwarmMembership(P(("credential", c["credential"]), ("publicKeys", c["keys"]),
                    ("swarmId", c["swarmId"]), ("coordinatorDid", c["coordinatorDid"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "collective_action":
                return Parse(VouchRobotics.VerifyCollectiveAction(P(("credential", c["credential"]), ("publicKeys", c["keys"]),
                    ("memberships", c["memberships"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "control_chain":
            {
                var r = Parse(VouchRobotics.VerifyControlChain(P(("handoffs", c["handoffs"]), ("publicKeys", c["keys"]),
                    ("robotDid", c["robotDid"]), ("originController", c["originController"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
                r["controllerAt"] = Clone(Parse(VouchRobotics.ControllerAt(P(("handoffs", c["handoffs"]),
                    ("at", JsonValue.Create("2026-01-01T00:00:10Z")))))!["controller"]);
                r["continuous"] = Clone(Parse(VouchRobotics.CheckControlContinuity(P(("handoffs", c["handoffs"]))))!["ok"]);
                return r;
            }
            default:
                throw new InvalidOperationException(kind);
        }
    }

    [Fact]
    public void EveryParityCaseMatchesPython()
    {
        var cases = Load("robotics-parity-vector.json")["cases"]!.AsArray();
        Assert.True(cases.Count >= 60);
        var bad = new List<string>();
        foreach (var node in cases)
        {
            var c = node!.AsObject();
            JsonObject got;
            try { got = RunParity(c); }
            catch (Exception e) { bad.Add($"{c["name"]}: threw {e.Message}"); continue; }
            foreach (var e in c["expect"]!.AsObject())
            {
                if (!Same(e.Value, got[e.Key], 0)) bad.Add($"{c["name"]}: {e.Key} = {got[e.Key]?.ToJsonString() ?? "null"}");
            }
        }
        Assert.True(bad.Count == 0, string.Join("\n", bad));
    }

    [Fact]
    public void FullSurfaceEntryPointsMatchPython()
    {
        Assert.Equal("uu7jnZnVYqG02Itr8xA6oRgXRg1qHsG7kfqitrEi-jXo", VouchRobotics.ConfigHash("{\"b\":1,\"a\":[2,\"x\"]}"));
        Assert.Equal("false", VouchRobotics.IsPostQuantum("{\"proof\":{\"cryptosuite\":\"eddsa-jcs-2022\"}}"));
    }

    // Core operations the SDK calls by a fuller name.
    private static readonly Dictionary<string, string> Methods = new()
    {
        ["build_robot_identity"] = "BuildRobotIdentityCredential",
        ["build_custody_transfer"] = "BuildBundleCustodyTransfer",
        ["verify_custody_transfer"] = "VerifyBundleCustodyTransfer",
        ["custody_chain_ok"] = "BundleCustodyChainOk",
    };

    private static string Pascal(string snake)
        => Methods.TryGetValue(snake, out string? method) ? method : string.Concat(snake.Split('_').Select(w => w.Length == 0 ? w : char.ToUpperInvariant(w[0]) + w.Substring(1)));

    [Fact]
    public void EdgeVectorMatchesPython()
    {
        var doc = Load("robotics-edge-vector.json");
        double tol = doc["floatTolerance"]!.GetValue<double>();
        var cases = doc["cases"]!.AsArray();
        Assert.True(cases.Count >= 130, "edge vector too small");
        var failures = new List<string>();
        foreach (var node in cases)
        {
            var c = node!.AsObject();
            string fn = c["fn"]!.GetValue<string>();
            var prm = c["params"]!.DeepClone().AsObject();
            if (!prm.ContainsKey("created") && !prm.ContainsKey("now")) prm["now"] = Clone(doc["now"]);
            JsonNode? got;
            try
            {
                string outJson;
                if (c.ContainsKey("seed"))
                {
                    var seed = Enumerable.Repeat((byte)c["seed"]!.GetValue<int>(), 32).ToArray();
                    var m = typeof(VouchRobotics).GetMethod(Pascal(fn), new[] { typeof(string), typeof(string) })
                        ?? throw new MissingMethodException(Pascal(fn));
                    outJson = (string)m.Invoke(null, new object[] { Convert.ToBase64String(seed), prm.ToJsonString() })!;
                }
                else if (typeof(VouchRobotics).GetMethod(Pascal(fn), new[] { typeof(string) }) is { } plain)
                {
                    outJson = (string)plain.Invoke(null, new object[] { prm.ToJsonString() })!;
                }
                else
                {
                    // A check of signatures: the vector is signed with the Ed25519 key alone, so the opt-out.
                    var m = typeof(VouchRobotics).GetMethod(Pascal(fn), new[] { typeof(string), typeof(string) })
                        ?? throw new MissingMethodException(Pascal(fn));
                    outJson = (string)m.Invoke(null, new object?[] { prm.ToJsonString(), Classical.Rule })!;
                }
                got = JsonNode.Parse(outJson);
            }
            catch (Exception e)
            {
                failures.Add($"{c["name"]}: {(e is TargetInvocationException t ? t.InnerException : e)!.Message}");
                continue;
            }
            var want = c["expect"];
            bool ok = fn == "validate_safety_summary" || fn == "verify_chain_against_head"
                ? got is JsonObject go && Same(go["ok"], want!["ok"], 0)
                // An `exact` case's number decides something: no tolerance.
                : Same(got, want, c["exact"]?.GetValue<bool>() == true ? 0 : tol);
            if (!ok) failures.Add($"{c["name"]}: got {got?.ToJsonString() ?? "null"}");
        }
        Assert.True(failures.Count == 0, $"{failures.Count} cases differ:\n" + string.Join("\n", failures));
    }

    // Binding vector kinds that the robotics C ABI exposes as one call. The
    // generic "credential" kind exercises an internal verifier with no facade.
    private static JsonObject? RunBinding(JsonObject c)
    {
        JsonNode? now = c["now"] is JsonValue ? c["now"] : JsonValue.Create(DefaultNow);
        JsonNode? trusted = c["trustedIssuers"];
        var got = new JsonObject();
        switch (c["kind"]!.GetValue<string>())
        {
            case "quarantine":
                // Through the facade the member list is also the member set, so
                // "no keys and no member set" cannot be expressed here; the
                // native ports run that case and the edge vector covers the
                // facade's rule.
                if (c["keys"]!.AsObject().Count == 0 && trusted is null) return null;
                got["quarantined"] = Parse(VouchRobotics.IsQuarantined(P(("credentials", c["credentials"]), ("publicKeys", c["keys"]),
                    ("targetDid", c["targetDid"]), ("threshold", c["threshold"]), ("members", c["members"]),
                    ("window", c["window"]), ("dedupeByKey", c["dedupeByKey"]), ("trustedIssuers", trusted), ("now", now)), postQuantumJson: Classical.Rule));
                return got;
            case "trust_update":
                got["accepted"] = Clone(Parse(VouchRobotics.AcceptTrustStateUpdate(P(("updates", c["updates"]), ("anchors", c["anchors"]),
                    ("currentEpoch", c["currentEpoch"]), ("threshold", c["threshold"]), ("accepted", new JsonArray()),
                    ("now", now)), postQuantumJson: Classical.Rule))!["accepted"]);
                return got;
            case "key_continuity":
                got["confirmed"] = Parse(VouchRobotics.VerifyKeyContinuity(P(("predelegation", c["predelegation"]),
                    ("authorityKeys", c["authorityKeys"]), ("reissuanceId", c["reissuanceId"]), ("supersedes", c["supersedes"]),
                    ("approvals", c["approvals"]), ("memberKeys", c["memberKeys"]),
                    ("supersededCredential", c["supersededCredential"]), ("reissuedCredential", c["reissuedCredential"]),
                    ("now", now)), postQuantumJson: Classical.Rule));
                return got;
            case "perception_cross_check":
                return Parse(VouchRobotics.CrossCheckPerception(P(("claims", c["claims"]), ("publicKeys", c["keys"]),
                    ("tolerance", c["tolerance"]), ("threshold", c["threshold"]), ("trustedIssuers", trusted), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "location":
            {
                string prm = P(("observations", c["observations"]), ("publicKeys", c["keys"]), ("claimedPosition", c["claimedPosition"]),
                    ("toleranceM", c["toleranceM"]), ("threshold", c["threshold"]), ("targetDid", c["targetDid"]),
                    ("trustedIssuers", trusted), ("now", now));
                got["confirmed"] = Parse(VouchRobotics.LocationConfirmed(prm, postQuantumJson: Classical.Rule));
                got["count"] = Parse(VouchRobotics.CountConsistent(P(("observations", c["observations"]), ("publicKeys", c["keys"]),
                    ("claimedPosition", c["claimedPosition"]), ("toleranceM", c["toleranceM"]), ("targetDid", c["targetDid"]),
                    ("trustedIssuers", trusted), ("now", now)), postQuantumJson: Classical.Rule));
                return got;
            }
            case "bundle_custody":
                got["ok"] = Parse(VouchRobotics.BundleCustodyChainOk(P(("transfers", c["transfers"]), ("publicKeys", c["keys"]),
                    ("bundleId", c["bundleId"]), ("originator", c["originator"]), ("trustedIssuers", trusted), ("now", now)), postQuantumJson: Classical.Rule));
                return got;
            case "physical_quorum":
                return Parse(VouchRobotics.VerifyActionAuthorization(P(("approvals", c["approvals"]), ("actionId", c["actionId"]),
                    ("robotDid", c["robotDid"]), ("approverKeys", c["keys"]), ("threshold", c["threshold"]),
                    ("approverSet", c["approverSet"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "handoff_chain":
                return Parse(VouchRobotics.VerifyHandoffChain(P(("handoffs", c["handoffs"]), ("publicKeys", c["keys"]),
                    ("taskId", c["taskId"]), ("originActor", c["originActor"]), ("requireRelease", c["requireRelease"]),
                    ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "ownership_chain":
                return Parse(VouchRobotics.VerifyOwnershipChain(P(("transfers", c["transfers"]), ("publicKeys", c["keys"]),
                    ("robotDid", c["robotDid"]), ("originOwner", c["originOwner"]), ("custodyHead", c["custodyHead"]),
                    ("historyOnly", c["historyOnly"]), ("now", now)), postQuantumJson: Classical.Rule))!.AsObject();
            case "key_rotation":
            {
                string r = VouchRobotics.VerifyKeyRotation(c["credential"]!.ToJsonString(), B64UrlToB64(c["trustedKey"]!.GetValue<string>()),
                    c["robotDid"]?.GetValue<string>(), now!.GetValue<string>(), postQuantumJson: Classical.Rule);
                got["ok"] = r != "null";
                return got;
            }
            case "authority":
            {
                // An authority credential signed by a freshly minted did:key,
                // checked with an empty key: refused unless the trusted list
                // names the issuer.
                string cred = c["credential"]!.ToJsonString();
                string robot = c["robotDid"]!.GetValue<string>();
                string? t = trusted?.ToJsonString();
                string? n = now!.GetValue<string>();
                string r;
                switch (c["fn"]!.GetValue<string>())
                {
                    case "killswitch": r = VouchRobotics.VerifyKillswitchCredential(cred, "", t, null, n, postQuantumJson: Classical.Rule); break;
                    case "decommission": r = VouchRobotics.VerifyDecommission(cred, "", t, null, n, postQuantumJson: Classical.Rule); break;
                    case "access_grant":
                        r = VouchRobotics.VerifyAccessGrant(P(("grant", c["credential"]), ("trustedOperators", trusted), ("now", now)), "", postQuantumJson: Classical.Rule);
                        break;
                    case "lease":
                        if (t is not null) return null; // the wrapper call takes no trusted list
                        r = VouchRobotics.VerifyDelegationLease(cred, "", n, null, null, robot, postQuantumJson: Classical.Rule);
                        break;
                    case "conformance_attestation":
                        if (t is not null) return null;
                        r = VouchRobotics.VerifyConformanceAttestation(cred, "", null, postQuantumJson: Classical.Rule);
                        break;
                    default: return null; // physical_scope has no single-call wrapper
                }
                got["ok"] = r != "null";
                return got;
            }
            case "blackbox_head":
            {
                // The head is checked at the case's moment, not the host clock.
                var key = c["keys"]!.AsObject().First();
                var r = Parse(VouchRobotics.VerifyBlackboxHead(P(("head", c["head"]), ("entries", c["entries"])),
                    B64UrlToB64(key.Value!.GetValue<string>()), key.Key, now!.GetValue<string>(), postQuantumJson: Classical.Rule))!;
                got["ok"] = Clone(r["ok"]);
                return got;
            }
            case "blackbox_open":
                try
                {
                    got["payload"] = Parse(VouchRobotics.BlackboxOpenEntry(c["entry"]!.ToJsonString(), B64UrlToB64(c["aesKeyB64Url"]!.GetValue<string>())));
                    got["opens"] = true;
                }
                catch (VouchException)
                {
                    got["opens"] = false;
                }
                return got;
            default:
                return null;
        }
    }

    [Fact]
    public void BindingVectorPredicatesMatchPython()
    {
        var cases = Load("robotics-binding-vector.json")["cases"]!.AsArray();
        var bad = new List<string>();
        int ran = 0;
        foreach (var node in cases)
        {
            var c = node!.AsObject();
            JsonObject? got;
            try { got = RunBinding(c); }
            catch (Exception e) { bad.Add($"{c["name"]}: threw {e.Message}"); continue; }
            if (got is null) continue;
            ran++;
            foreach (var e in c["expect"]!.AsObject())
            {
                if (!Same(e.Value, got[e.Key], 0)) bad.Add($"{c["name"]}: {e.Key} = {got[e.Key]?.ToJsonString() ?? "null"}");
            }
        }
        Assert.True(ran >= 35, $"only {ran} binding cases ran");
        Assert.True(bad.Count == 0, string.Join("\n", bad));
    }
}
