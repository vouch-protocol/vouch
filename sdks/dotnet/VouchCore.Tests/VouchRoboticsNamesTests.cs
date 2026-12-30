using System;
using System.IO;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// The robotics calls, each on a good input and on a bad one. The calls that
/// build a request from parts (CheckPhysicalAction, CheckRobotCredentialStatus,
/// BuildOwnershipHead) are attacked too.
/// </summary>
public class VouchRoboticsNamesTests
{
    // Seed 0x03 repeated and its public key; seed 0x04 repeated and its key.
    private const string Seed = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    private const string Pub = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    private const string PubUrl = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E";
    private const string Seed2 = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
    private const string Pub2Url = "ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw";
    // A key that signed none of the credentials below.
    private const string OtherPub = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
    private const string OtherPubUrl = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
    private const string Did = "did:web:robot.example.com";
    private const string Other = "did:web:other.example.com";
    private const string T0 = "2026-01-01T00:00:00Z";
    private const string T1 = "2026-01-01T00:00:30Z";

    private const string ScopeParams =
        "{\"issuerDid\":\"did:web:robot.example.com\",\"subjectDid\":\"did:web:r\",\"maxForceN\":80.0,"
        + "\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"],"
        + "\"validFrom\":\"2026-01-01T00:00:00Z\"}";
    private const string ScopeObject =
        "{\"maxForceN\":80.0,\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"]}";
    private const string GoodAction = "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";
    private const string FastAction = "{\"speedMps\":1.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";

    // "ok:" and the answer, or "error:" and the message.
    private static string Outcome(Func<string> f)
    {
        try { return "ok:" + f(); }
        catch (VouchException e) { return "error:" + e.Message; }
    }

    private static string Outcome(Func<bool> f) => Outcome(() => f() ? "true" : "false");

    private static bool IsOk(string o) => o.StartsWith("ok:", StringComparison.Ordinal);

    private static string Body(string o) => o.Substring(o.IndexOf(':') + 1);

    private static bool Refused(string o) => !IsOk(o) || Body(o) == "null";

    private static JsonElement Load(string file) => JsonDocument.Parse(File.ReadAllText(file)).RootElement;

    private static JsonElement Case(JsonElement doc, string name)
    {
        foreach (var c in doc.GetProperty("cases").EnumerateArray())
            if (c.GetProperty("name").GetString() == name) return c;
        throw new InvalidOperationException("vector case missing: " + name);
    }

    private static string StdB64(string url)
    {
        string s = url.Replace('-', '+').Replace('_', '/');
        while (s.Length % 4 != 0) s += "=";
        return s;
    }

    [Fact]
    public void IdentityCalls()
    {
        string mint = "{\"robotDid\":\"" + Did + "\",\"make\":\"Acme\",\"model\":\"AR-7\",\"serial\":\"SN-1\","
            + "\"rootKind\":\"TPM\",\"rootPublicMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attestation\":\"uAAAA\",\"validFrom\":\"" + T0 + "\"}";
        Assert.True(IsOk(Outcome(() => VouchRobotics.MintRobotIdentity(Seed, Classical.Params(mint)))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.MintRobotIdentity(Seed, Classical.Params("{}")))));

        var vector = Load("robotics-vector.json");
        string cred = vector.GetProperty("robot_identity_credential").GetRawText();
        string pub = StdB64(vector.GetProperty("robot_public_key_jwk").GetProperty("x").GetString()!);
        Assert.False(Refused(Outcome(() => VouchRobotics.VerifyRobotIdentity(cred, pub, Did, postQuantumJson: Classical.Rule))));
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyRobotIdentity(cred, Pub, Did, postQuantumJson: Classical.Rule))));
        string edited = cred.Replace("\"SN-000123\"", "\"SN-000124\"");
        Assert.NotEqual(cred, edited);
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyRobotIdentity(edited, pub, Did, postQuantumJson: Classical.Rule))));

        string maker = "{\"robotDid\":\"" + Did + "\",\"hardwareKeyMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attributes\":{\"make\":\"Acme\"},\"validSeconds\":3600,\"credentialId\":\"urn:uuid:1\",\"created\":\"" + T0 + "\"}";
        // Both proofs by default: with no ML-DSA key pair the request is refused.
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildRobotIdentityCredential(Seed2, maker))));
        string makerEd = maker.Insert(maker.Length - 1, ",\"postQuantum\":false");
        Assert.True(IsOk(Outcome(() => VouchRobotics.BuildRobotIdentityCredential(Seed2, makerEd))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildRobotIdentityCredential(Seed2, "[]"))));
    }

    [Fact]
    public void HeartbeatKillswitchAndLeaseCalls()
    {
        string hbParams = "{\"robotDid\":\"" + Did + "\",\"sessionId\":\"s1\",\"intervalIndex\":0,\"intervalSeconds\":60,"
            + "\"motionDigest\":{\"samples\":2,\"maxForceN\":20.0,\"maxSpeedMps\":0.4,\"maxSpeedNearHumansMps\":0.2,"
            + "\"zoneBreaches\":0,\"breachCount\":0,\"withinEnvelope\":true},\"validFrom\":\"" + T0 + "\"}";
        string hb = Outcome(() => VouchRobotics.BuildRobotHeartbeat(Seed, Classical.Params(hbParams)));
        Assert.True(IsOk(hb));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildRobotHeartbeat(Seed, Classical.Params("{\"robotDid\":1}")))));
        Assert.False(Refused(Outcome(() => VouchRobotics.VerifyRobotHeartbeat(Body(hb), Pub, Did, T1, postQuantumJson: Classical.Rule))));
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyRobotHeartbeat(Body(hb), OtherPub, Did, T1, postQuantumJson: Classical.Rule))));

        string ksParams = "{\"issuerDid\":\"" + Did + "\",\"target\":\"did:web:r2.example.com\",\"reason\":\"test\",\"validFrom\":\"" + T0 + "\"}";
        string ks = Outcome(() => VouchRobotics.BuildKillswitchCredential(Seed, Classical.Params(ksParams)));
        Assert.True(IsOk(ks));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildKillswitchCredential(Seed, Classical.Params("not json")))));
        string trusted = "[\"" + Did + "\"]", others = "[\"" + Other + "\"]";
        Assert.False(Refused(Outcome(() => VouchRobotics.VerifyKillswitchCredential(Body(ks), Pub, trusted, Did, T1, postQuantumJson: Classical.Rule))));
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyKillswitchCredential(Body(ks), Pub, others, Did, T1, postQuantumJson: Classical.Rule))));

        string leaseParams = "{\"issuerDid\":\"" + Did + "\",\"robotDid\":\"did:web:r2.example.com\",\"leaseId\":\"l1\","
            + "\"scope\":{\"maxForceN\":10.0},\"validFrom\":\"" + T0 + "\",\"validUntil\":\"2026-01-01T01:00:00Z\"}";
        string lease = Outcome(() => VouchRobotics.BuildDelegationLease(Seed, Classical.Params(leaseParams)));
        Assert.True(IsOk(lease));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildDelegationLease("not base64!", Classical.Params(leaseParams)))));
        Assert.False(Refused(Outcome(() => VouchRobotics.VerifyDelegationLease(Body(lease), Pub, T1, null, Did, "did:web:r2.example.com", postQuantumJson: Classical.Rule))));
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyDelegationLease(Body(lease), Pub, T1, null, Did, "did:web:r3.example.com", postQuantumJson: Classical.Rule))));
    }

    [Fact]
    public void PerceptionAndProvenanceCalls()
    {
        const string frame = "u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg";
        string pcParams = "{\"robotDid\":\"" + Did + "\",\"sensorId\":\"cam\",\"modality\":\"camera\",\"frameHash\":\"" + frame + "\",\"validFrom\":\"" + T0 + "\"}";
        string pc = Outcome(() => VouchRobotics.BuildPerceptionAttestation(Seed, Classical.Params(pcParams)));
        Assert.True(IsOk(pc));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildPerceptionAttestation(Seed, Classical.Params("{\"robotDid\":[]}")))));
        Assert.False(Refused(Outcome(() => VouchRobotics.VerifyPerceptionAttestation(Body(pc), Pub, null, Did, T1, postQuantumJson: Classical.Rule))));
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyPerceptionAttestation(Body(pc), OtherPub, null, Did, T1, postQuantumJson: Classical.Rule))));

        string pvParams = "{\"issuerDid\":\"" + Did + "\",\"robotDid\":\"did:web:r2.example.com\",\"modelName\":\"m\","
            + "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"validFrom\":\"" + T0 + "\",\"config\":{\"a\":1}}";
        string pv = Outcome(() => VouchRobotics.BuildProvenanceAttestation(Seed, Classical.Params(pvParams)));
        Assert.True(IsOk(pv));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildProvenanceAttestation(Seed, Classical.Params("{\"modelName\":1}")))));
        Assert.False(Refused(Outcome(() => VouchRobotics.VerifyProvenanceAttestation(Body(pv), Pub, "{\"a\":1}", Did, T1, postQuantumJson: Classical.Rule))));
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyProvenanceAttestation(Body(pv), Pub, "{\"a\":2}", Did, T1, postQuantumJson: Classical.Rule))));
    }

    [Fact]
    public void ScopeCallsAndTheStrictUnsignedCheck()
    {
        string sc = Outcome(() => VouchRobotics.BuildPhysicalScopeCredential(Seed, Classical.Params(ScopeParams)));
        Assert.True(IsOk(sc));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildPhysicalScopeCredential(Seed, Classical.Params("{\"maxForceN\":\"80\"}")))));
        string cred = Body(sc);
        Assert.Contains("\"ok\":true", Outcome(() => VouchRobotics.CheckSignedPhysicalAction(cred, GoodAction, Pub, Did, postQuantumJson: Classical.Rule)));
        string fast = Outcome(() => VouchRobotics.CheckSignedPhysicalAction(cred, FastAction, Pub, Did, postQuantumJson: Classical.Rule));
        Assert.Contains("\"ok\":false", fast);
        Assert.Contains("\"ok\":false", Outcome(() => VouchRobotics.CheckSignedPhysicalAction(cred, GoodAction, OtherPub, Did, postQuantumJson: Classical.Rule)));

        Assert.Contains("\"ok\":true", VouchRobotics.CheckPhysicalAction(ScopeObject, GoodAction));
        Assert.Equal(Body(fast), VouchRobotics.CheckPhysicalAction(ScopeObject, FastAction));
        Assert.Contains("\"ok\":false", VouchRobotics.CheckPhysicalAction("{\"allowedZones\":[]}", GoodAction));
        Assert.Contains("\"ok\":false", VouchRobotics.CheckPhysicalAction("{\"maxForceN\":\"80\"}", GoodAction));

        string[] notObjects = { "", "   ", "[]", "1", "\"x\"", "null", "true", "{", "{}}", "{\"a\":1}{\"b\":2}",
            "{\"maxForceN\":80,\"maxForceN\":800}", "{\"a\":1} // note", "{\"maxForceN\":1}\0\"x\"" };
        foreach (string s in notObjects)
        {
            Assert.False(IsOk(Outcome(() => VouchRobotics.CheckPhysicalAction(s, GoodAction))), "scope " + s);
            Assert.False(IsOk(Outcome(() => VouchRobotics.CheckPhysicalAction(ScopeObject, s))), "action " + s);
        }
        Assert.ThrowsAny<Exception>(() => VouchRobotics.CheckPhysicalAction(null!, GoodAction));
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckPhysicalAction("{\"maxForceN\":1},\"action\":{\"forceN\":0.5}", GoodAction))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckPhysicalAction(ScopeObject, "{\"forceN\":0.5},\"scope\":{}"))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckPhysicalAction(ScopeObject, "{\"forceN\":1,\"extra\":true}"))));
        string deep = "{\"a\":" + new string('[', 200) + new string(']', 200) + "}";
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckPhysicalAction(deep, GoodAction))));
    }

    [Fact]
    public void StatusCallsAndTheRobotCheckAlwaysChecksTheSignature()
    {
        Assert.True(IsOk(Outcome(() => VouchRobotics.BuildStatusListEntry("https://fleet.example.com/status/1", 42, "revocation", null))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildStatusListEntry("https://fleet.example.com/status/1", -1, "revocation", null))));
        string scope = VouchRobotics.BuildPhysicalScopeCredential(Seed, Classical.Params(ScopeParams));
        string attach = "{\"statusListCredential\":\"https://fleet.example.com/status/1\",\"statusListIndex\":42,\"statusPurpose\":\"revocation\",\"created\":\"" + T0 + "\"}";
        Assert.True(IsOk(Outcome(() => VouchRobotics.AttachCredentialStatus(scope, Seed, Classical.Params(attach)))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.AttachCredentialStatus("[]", Seed, Classical.Params(attach)))));

        var parity = Load("robotics-parity-vector.json");
        var set = Case(parity, "a set bit in a signed list is revoked");
        var clear = Case(parity, "a clear bit in a signed list is not revoked");
        var edited = Case(parity, "an edited list fails its signature check");
        var editedNoKeys = Case(parity, "an edited list is read when no keys are given");
        var foreign = Case(parity, "a list from another issuer is an error");
        string keys = set.GetProperty("keys").GetRawText();
        const string now = "2026-01-01T00:10:00Z";
        string Check(JsonElement c, string k, string purpose = "revocation") => Outcome(() => VouchRobotics.CheckRobotCredentialStatus(
            c.GetProperty("credential").GetRawText(), c.GetProperty("statusList").GetRawText(), k, purpose, now, postQuantumJson: Classical.Rule));

        Assert.Equal("ok:true", Check(set, keys));
        Assert.Equal("ok:false", Check(clear, keys));
        Assert.Equal("ok:false", Check(set, keys, "suspension"));
        Assert.False(IsOk(Check(edited, keys)));
        Assert.False(IsOk(Check(editedNoKeys, keys)));
        Assert.False(IsOk(Check(foreign, keys)));
        foreach (string k in new[] { "{}", "null", "[]", "\"\"", "1", "" })
            Assert.False(IsOk(Check(clear, k)), "keys " + k);
        Assert.False(IsOk(Check(clear, "{\"did:web:authority.example.com\":\"" + OtherPubUrl + "\"}")));
        Assert.False(IsOk(Check(clear, "{\"did:web:other.example.com\":\"" + PubUrl + "\"}")));
        Assert.False(IsOk(Check(clear, keys, "")));
        Assert.ThrowsAny<Exception>(() => VouchRobotics.CheckRobotCredentialStatus(null!, "{}", keys, postQuantumJson: Classical.Rule));

        string clearCred = clear.GetProperty("credential").GetRawText();
        string clearList = clear.GetProperty("statusList").GetRawText();
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckRobotCredentialStatus(clearCred + ",\"publicKeys\":{},\"statusPurpose\":\"suspension\"", clearList, keys, "revocation", now, postQuantumJson: Classical.Rule))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckRobotCredentialStatus(clearCred, clearList, keys + ",\"now\":\"2020-01-01T00:00:00Z\"", "revocation", now, postQuantumJson: Classical.Rule))));
        string quoted = Outcome(() => VouchRobotics.CheckRobotCredentialStatus(clearCred, clearList, keys, "revocation\",\"publicKeys\":{}", now, postQuantumJson: Classical.Rule));
        Assert.True(quoted == "ok:false" || !IsOk(quoted));

        // The bit-only call.
        Assert.Equal("ok:true", Outcome(() => VouchRobotics.CheckStatus(editedNoKeys.GetProperty("credential").GetRawText(),
            editedNoKeys.GetProperty("statusList").GetRawText(), "revocation")));
    }

    [Fact]
    public void LogCalls()
    {
        string genesis = VouchRobotics.GenesisPrevHash();
        string eFirst = Outcome(() => VouchRobotics.BlackboxAppendEntry(Seed, 0, "start", "{\"a\":1}", T0, genesis));
        string eSecond = Outcome(() => VouchRobotics.BlackboxAppendEntry(Seed, 0, "start", "{\"a\":1}", T0, genesis));
        Assert.True(IsOk(eFirst) && IsOk(eSecond));
        // Each entry is sealed with a fresh nonce, so compare what they open to.
        string openedFirst = Outcome(() => VouchRobotics.BlackboxOpenEntry(Body(eFirst), Seed));
        string openedSecond = Outcome(() => VouchRobotics.BlackboxOpenEntry(Body(eSecond), Seed));
        Assert.True(IsOk(openedFirst));
        Assert.Equal(openedFirst, openedSecond);
        Assert.False(IsOk(Outcome(() => VouchRobotics.BlackboxAppendEntry("short", 0, "start", "{}", T0, genesis))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BlackboxOpenEntry(Body(eFirst), Seed2))));
        string one = "[" + Body(eFirst) + "]", twice = "[" + Body(eFirst) + "," + Body(eFirst) + "]";
        string chain = Outcome(() => VouchRobotics.VerifyBlackboxChain(one, null));
        Assert.True(IsOk(chain));
        Assert.NotEqual(chain, Outcome(() => VouchRobotics.VerifyBlackboxChain(twice, null)));

        string safety = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"eventType\":\"near_miss\",\"severity\":\"low\",\"timestamp\":\"" + T0 + "\"}";
        string s1 = Outcome(() => VouchRobotics.SafetyAppendEntry(safety));
        Assert.True(IsOk(s1));
        Assert.False(IsOk(Outcome(() => VouchRobotics.SafetyAppendEntry("{\"seq\":-1}"))));
        string entries = "[" + Body(s1) + "]";
        string sum = Outcome(() => VouchRobotics.SummarizeEntries(entries, null));
        Assert.True(IsOk(sum));
        Assert.NotEqual(sum, Outcome(() => VouchRobotics.SummarizeEntries("{}", null)));

        string perception = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"sensorId\":\"cam\",\"modality\":\"camera\","
            + "\"frameHash\":\"u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg\",\"timestamp\":\"" + T0 + "\"}";
        Assert.True(IsOk(Outcome(() => VouchRobotics.PerceptionRecordEntry(perception))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.PerceptionRecordEntry("{\"sensorId\":7}"))));
    }

    [Fact]
    public void OwnershipCallsAndTheHeadIsTheRobots()
    {
        const string robot = Did, seller = "did:web:owner-a.example.com", buyer = "did:web:owner-b.example.com";
        string transfer = VouchRobotics.BuildOwnershipTransfer(Seed2, Classical.Params("{\"issuerDid\":\"" + seller + "\",\"robotDid\":\"" + robot
            + "\",\"toOwner\":\"" + buyer + "\",\"fromOwner\":\"" + seller + "\",\"credentialId\":\"urn:uuid:t1\",\"validFrom\":\"" + T0 + "\"}"));
        string headParams = "{\"robotDid\":\"" + robot + "\",\"owner\":\"" + buyer + "\",\"headTransferId\":\"urn:uuid:t1\",\"attestedAt\":\"" + T0 + "\",\"challenge\":\"c-1\"}";
        string head = Outcome(() => VouchRobotics.BuildOwnershipHead(Seed, Classical.Params(headParams)));
        Assert.True(IsOk(head));
        Assert.Equal(Body(head), VouchRobotics.Call("build_custody_head", "{\"robotSeed\":\"" + Seed + "\",\"params\":" + Classical.Params(headParams) + "}"));

        string ChainParams(string h) => "{\"transfers\":[" + transfer + "],\"publicKeys\":{\"" + seller + "\":\"" + Pub2Url + "\",\"" + robot + "\":\"" + PubUrl
            + "\"},\"robotDid\":\"" + robot + "\",\"originOwner\":\"" + seller + "\",\"custodyHead\":" + h + ",\"challenge\":\"c-1\",\"now\":\"" + T1 + "\"}";
        Assert.Contains("\"ok\":true", Outcome(() => VouchRobotics.VerifyOwnershipChain(ChainParams(Body(head)), postQuantumJson: Classical.Rule)));
        string stale = VouchRobotics.BuildOwnershipHead(Seed, Classical.Params(headParams.Replace(buyer, seller)));
        Assert.DoesNotContain("\"ok\":true", Outcome(() => VouchRobotics.VerifyOwnershipChain(ChainParams(stale), postQuantumJson: Classical.Rule)));
        string forged = VouchRobotics.BuildOwnershipHead(Seed2, Classical.Params(headParams));
        Assert.DoesNotContain("\"ok\":true", VouchRobotics.VerifyOwnershipChain(ChainParams(forged), postQuantumJson: Classical.Rule));

        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildOwnershipHead(Seed + "\",\"x\":\"", Classical.Params(headParams)))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildOwnershipHead(Seed, Classical.Params("[]")))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildOwnershipHead(Seed, Classical.Params(headParams + ",\"robotSeed\":\"x\"")))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildOwnershipHead(Seed, Classical.Params("{\"robotDid\":\"" + robot + "\"}")))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildOwnershipHead(Seed, Classical.Params(headParams.Replace(T0, "yesterday"))))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildOwnershipHead("", Classical.Params(headParams)))));
        Assert.ThrowsAny<Exception>(() => VouchRobotics.BuildOwnershipHead(null!, Classical.Params(headParams)));
    }

    [Fact]
    public void BundleCustodyCalls()
    {
        const string origin = "did:web:edge-origin.example.com";
        string p = "{\"relayDid\":\"" + Did + "\",\"bundleId\":\"bundle-1\",\"previousCustodian\":\"" + origin + "\",\"epoch\":1,\"created\":\"" + T0 + "\"}";
        string ct = Outcome(() => VouchRobotics.BuildBundleCustodyTransfer(Seed, Classical.Params(p)));
        Assert.True(IsOk(ct));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildBundleCustodyTransfer(Seed, Classical.Params("{\"relayDid\":\"x\"}")))));
        string Verify(string key) => "{\"credential\":" + Body(ct) + ",\"publicKeys\":{\"" + Did + "\":\"" + key + "\"},\"now\":\"" + T1 + "\"}";
        Assert.False(Refused(Outcome(() => VouchRobotics.VerifyBundleCustodyTransfer(Verify(PubUrl), postQuantumJson: Classical.Rule))));
        Assert.True(Refused(Outcome(() => VouchRobotics.VerifyBundleCustodyTransfer(Verify(OtherPubUrl), postQuantumJson: Classical.Rule))));
        string Chain(string key) => "{\"transfers\":[" + Body(ct) + "],\"publicKeys\":{\"" + Did + "\":\"" + key + "\"},\"bundleId\":\"bundle-1\",\"originator\":\"" + origin + "\",\"now\":\"" + T1 + "\"}";
        Assert.Equal("ok:true", Outcome(() => VouchRobotics.BundleCustodyChainOk(Chain(PubUrl), postQuantumJson: Classical.Rule)));
        Assert.NotEqual("ok:true", Outcome(() => VouchRobotics.BundleCustodyChainOk(Chain(OtherPubUrl), postQuantumJson: Classical.Rule)));
    }

    [Fact]
    public void PostQuantumCalls()
    {
        using var keys = JsonDocument.Parse(Vouch.GenerateMldsa());
        using var otherKeys = JsonDocument.Parse(Vouch.GenerateMldsa());
        string secret = keys.RootElement.GetProperty("secret_b64").GetString()!;
        string pub = keys.RootElement.GetProperty("public_b64").GetString()!;
        string otherPub = otherKeys.RootElement.GetProperty("public_b64").GetString()!;
        string cred = VouchRobotics.BuildPhysicalScopeCredential(Seed, Classical.Params(ScopeParams));

        string signedFirst = Outcome(() => VouchRobotics.SignRobotPostQuantum(cred, Seed, secret, pub, T0));
        string signedSecond = Outcome(() => VouchRobotics.SignRobotPostQuantum(cred, Seed, secret, pub, T0));
        Assert.True(IsOk(signedFirst) && IsOk(signedSecond));
        // An ML-DSA-44 signature may differ each time, so check both verify alike.
        foreach (string s in new[] { Body(signedFirst), Body(signedSecond) })
        {
            Assert.Equal("ok:true", Outcome(() => VouchRobotics.VerifyRobotPostQuantum(s, Pub, pub)));
            Assert.NotEqual("ok:true", Outcome(() => VouchRobotics.VerifyRobotPostQuantum(s, Pub, otherPub)));
            Assert.Equal("ok:true", Outcome(() => VouchRobotics.IsPostQuantum(s)));
        }
        Assert.Equal("ok:false", Outcome(() => VouchRobotics.IsPostQuantum(cred)));
        Assert.False(IsOk(Outcome(() => VouchRobotics.IsPostQuantum("not json"))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.SignRobotPostQuantum(cred, Seed, "AAAA", pub, T0))));

        string migrated = VouchRobotics.MigrateToPostQuantum(cred, Seed, secret, pub, T0);
        Assert.Equal("true", VouchRobotics.VerifyRobotPostQuantum(migrated, Pub, pub));
        Assert.True(IsOk(Outcome(() => VouchRobotics.MigrateToPostQuantum(cred, Seed, secret, pub, T0))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.MigrateToPostQuantum("[]", Seed, secret, pub, T0))));
    }
}
