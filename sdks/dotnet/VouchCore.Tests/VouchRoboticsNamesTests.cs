using System;
using System.IO;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// The shared robotics names. Each one must give the same answer as the short
/// name it stands beside, on a good input and on a bad one. The new calls
/// (CheckPhysicalAction, CheckRobotCredentialStatus, BuildCustodyHead) are
/// attacked too.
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

    // Old name and new name on the same input: the same answer, word for word.
    private static string Same(Func<string> oldName, Func<string> newName)
    {
        string a = Outcome(oldName);
        string b = Outcome(newName);
        Assert.Equal(a, b);
        return a;
    }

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
    public void IdentityNamesAgree()
    {
        string mint = "{\"robotDid\":\"" + Did + "\",\"make\":\"Acme\",\"model\":\"AR-7\",\"serial\":\"SN-1\","
            + "\"rootKind\":\"TPM\",\"rootPublicMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attestation\":\"uAAAA\",\"validFrom\":\"" + T0 + "\"}";
        Assert.True(IsOk(Same(() => VouchRobotics.MintIdentity(Seed, mint), () => VouchRobotics.MintRobotIdentity(Seed, mint))));
        Assert.False(IsOk(Same(() => VouchRobotics.MintIdentity(Seed, "{}"), () => VouchRobotics.MintRobotIdentity(Seed, "{}"))));

        var vector = Load("robotics-vector.json");
        string cred = vector.GetProperty("robot_identity_credential").GetRawText();
        string pub = StdB64(vector.GetProperty("robot_public_key_jwk").GetProperty("x").GetString()!);
        Assert.False(Refused(Same(() => VouchRobotics.VerifyIdentity(cred, pub, Did), () => VouchRobotics.VerifyRobotIdentity(cred, pub, Did))));
        Assert.True(Refused(Same(() => VouchRobotics.VerifyIdentity(cred, Pub, Did), () => VouchRobotics.VerifyRobotIdentity(cred, Pub, Did))));
        string edited = cred.Replace("\"SN-000123\"", "\"SN-000124\"");
        Assert.NotEqual(cred, edited);
        Assert.True(Refused(Same(() => VouchRobotics.VerifyIdentity(edited, pub, Did), () => VouchRobotics.VerifyRobotIdentity(edited, pub, Did))));

        string maker = "{\"robotDid\":\"" + Did + "\",\"hardwareKeyMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attributes\":{\"make\":\"Acme\"},\"validSeconds\":3600,\"credentialId\":\"urn:uuid:1\",\"created\":\"" + T0 + "\"}";
        Assert.True(IsOk(Same(() => VouchRobotics.BuildRobotIdentity(Seed2, maker), () => VouchRobotics.BuildRobotIdentityCredential(Seed2, maker))));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildRobotIdentity(Seed2, "[]"), () => VouchRobotics.BuildRobotIdentityCredential(Seed2, "[]"))));
    }

    [Fact]
    public void HeartbeatKillswitchAndLeaseNamesAgree()
    {
        string hbParams = "{\"robotDid\":\"" + Did + "\",\"sessionId\":\"s1\",\"intervalIndex\":0,\"intervalSeconds\":60,"
            + "\"motionDigest\":{\"samples\":2,\"maxForceN\":20.0,\"maxSpeedMps\":0.4,\"maxSpeedNearHumansMps\":0.2,"
            + "\"zoneBreaches\":0,\"breachCount\":0,\"withinEnvelope\":true},\"validFrom\":\"" + T0 + "\"}";
        string hb = Same(() => VouchRobotics.BuildHeartbeat(Seed, hbParams), () => VouchRobotics.BuildRobotHeartbeat(Seed, hbParams));
        Assert.True(IsOk(hb));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildHeartbeat(Seed, "{\"robotDid\":1}"), () => VouchRobotics.BuildRobotHeartbeat(Seed, "{\"robotDid\":1}"))));
        Assert.False(Refused(Same(() => VouchRobotics.VerifyHeartbeat(Body(hb), Pub, Did, T1), () => VouchRobotics.VerifyRobotHeartbeat(Body(hb), Pub, Did, T1))));
        Assert.True(Refused(Same(() => VouchRobotics.VerifyHeartbeat(Body(hb), OtherPub, Did, T1), () => VouchRobotics.VerifyRobotHeartbeat(Body(hb), OtherPub, Did, T1))));

        string ksParams = "{\"issuerDid\":\"" + Did + "\",\"target\":\"did:web:r2.example.com\",\"reason\":\"test\",\"validFrom\":\"" + T0 + "\"}";
        string ks = Same(() => VouchRobotics.BuildKillswitch(Seed, ksParams), () => VouchRobotics.BuildKillswitchCredential(Seed, ksParams));
        Assert.True(IsOk(ks));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildKillswitch(Seed, "not json"), () => VouchRobotics.BuildKillswitchCredential(Seed, "not json"))));
        string trusted = "[\"" + Did + "\"]", others = "[\"" + Other + "\"]";
        Assert.False(Refused(Same(() => VouchRobotics.VerifyKillswitch(Body(ks), Pub, trusted, Did, T1), () => VouchRobotics.VerifyKillswitchCredential(Body(ks), Pub, trusted, Did, T1))));
        Assert.True(Refused(Same(() => VouchRobotics.VerifyKillswitch(Body(ks), Pub, others, Did, T1), () => VouchRobotics.VerifyKillswitchCredential(Body(ks), Pub, others, Did, T1))));

        string leaseParams = "{\"issuerDid\":\"" + Did + "\",\"robotDid\":\"did:web:r2.example.com\",\"leaseId\":\"l1\","
            + "\"scope\":{\"maxForceN\":10.0},\"validFrom\":\"" + T0 + "\",\"validUntil\":\"2026-01-01T01:00:00Z\"}";
        string lease = Same(() => VouchRobotics.BuildLease(Seed, leaseParams), () => VouchRobotics.BuildDelegationLease(Seed, leaseParams));
        Assert.True(IsOk(lease));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildLease("not base64!", leaseParams), () => VouchRobotics.BuildDelegationLease("not base64!", leaseParams))));
        Assert.False(Refused(Same(() => VouchRobotics.VerifyLease(Body(lease), Pub, T1, null, Did, "did:web:r2.example.com"),
            () => VouchRobotics.VerifyDelegationLease(Body(lease), Pub, T1, null, Did, "did:web:r2.example.com"))));
        Assert.True(Refused(Same(() => VouchRobotics.VerifyLease(Body(lease), Pub, T1, null, Did, "did:web:r3.example.com"),
            () => VouchRobotics.VerifyDelegationLease(Body(lease), Pub, T1, null, Did, "did:web:r3.example.com"))));
    }

    [Fact]
    public void PerceptionAndProvenanceNamesAgree()
    {
        const string frame = "u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg";
        string pcParams = "{\"robotDid\":\"" + Did + "\",\"sensorId\":\"cam\",\"modality\":\"camera\",\"frameHash\":\"" + frame + "\",\"validFrom\":\"" + T0 + "\"}";
        string pc = Same(() => VouchRobotics.BuildPerception(Seed, pcParams), () => VouchRobotics.BuildPerceptionAttestation(Seed, pcParams));
        Assert.True(IsOk(pc));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildPerception(Seed, "{\"robotDid\":[]}"), () => VouchRobotics.BuildPerceptionAttestation(Seed, "{\"robotDid\":[]}"))));
        Assert.False(Refused(Same(() => VouchRobotics.VerifyPerception(Body(pc), Pub, null, Did, T1), () => VouchRobotics.VerifyPerceptionAttestation(Body(pc), Pub, null, Did, T1))));
        Assert.True(Refused(Same(() => VouchRobotics.VerifyPerception(Body(pc), OtherPub, null, Did, T1), () => VouchRobotics.VerifyPerceptionAttestation(Body(pc), OtherPub, null, Did, T1))));

        string pvParams = "{\"issuerDid\":\"" + Did + "\",\"robotDid\":\"did:web:r2.example.com\",\"modelName\":\"m\","
            + "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"validFrom\":\"" + T0 + "\",\"config\":{\"a\":1}}";
        string pv = Same(() => VouchRobotics.BuildProvenance(Seed, pvParams), () => VouchRobotics.BuildProvenanceAttestation(Seed, pvParams));
        Assert.True(IsOk(pv));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildProvenance(Seed, "{\"modelName\":1}"), () => VouchRobotics.BuildProvenanceAttestation(Seed, "{\"modelName\":1}"))));
        Assert.False(Refused(Same(() => VouchRobotics.VerifyProvenance(Body(pv), Pub, "{\"a\":1}", Did, T1), () => VouchRobotics.VerifyProvenanceAttestation(Body(pv), Pub, "{\"a\":1}", Did, T1))));
        Assert.True(Refused(Same(() => VouchRobotics.VerifyProvenance(Body(pv), Pub, "{\"a\":2}", Did, T1), () => VouchRobotics.VerifyProvenanceAttestation(Body(pv), Pub, "{\"a\":2}", Did, T1))));
    }

    [Fact]
    public void ScopeNamesAgreeAndTheUnsignedCheckIsStrict()
    {
        string sc = Same(() => VouchRobotics.BuildScope(Seed, ScopeParams), () => VouchRobotics.BuildPhysicalScopeCredential(Seed, ScopeParams));
        Assert.True(IsOk(sc));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildScope(Seed, "{\"maxForceN\":\"80\"}"), () => VouchRobotics.BuildPhysicalScopeCredential(Seed, "{\"maxForceN\":\"80\"}"))));
        string cred = Body(sc);
        Assert.Contains("\"ok\":true", Same(() => VouchRobotics.CheckAction(cred, GoodAction, Pub, Did), () => VouchRobotics.CheckSignedPhysicalAction(cred, GoodAction, Pub, Did)));
        string fast = Same(() => VouchRobotics.CheckAction(cred, FastAction, Pub, Did), () => VouchRobotics.CheckSignedPhysicalAction(cred, FastAction, Pub, Did));
        Assert.Contains("\"ok\":false", fast);
        Assert.Contains("\"ok\":false", Same(() => VouchRobotics.CheckAction(cred, GoodAction, OtherPub, Did), () => VouchRobotics.CheckSignedPhysicalAction(cred, GoodAction, OtherPub, Did)));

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
    public void StatusNamesAgreeAndTheRobotCheckAlwaysChecksTheSignature()
    {
        Assert.True(IsOk(Same(() => VouchRobotics.BuildStatusEntry("https://fleet.example.com/status/1", 42, "revocation", null),
            () => VouchRobotics.BuildStatusListEntry("https://fleet.example.com/status/1", 42, "revocation", null))));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildStatusEntry("https://fleet.example.com/status/1", -1, "revocation", null),
            () => VouchRobotics.BuildStatusListEntry("https://fleet.example.com/status/1", -1, "revocation", null))));
        string scope = VouchRobotics.BuildScope(Seed, ScopeParams);
        string attach = "{\"statusListCredential\":\"https://fleet.example.com/status/1\",\"statusListIndex\":42,\"statusPurpose\":\"revocation\",\"created\":\"" + T0 + "\"}";
        Assert.True(IsOk(Same(() => VouchRobotics.AttachStatus(scope, Seed, attach), () => VouchRobotics.AttachCredentialStatus(scope, Seed, attach))));
        Assert.False(IsOk(Same(() => VouchRobotics.AttachStatus("[]", Seed, attach), () => VouchRobotics.AttachCredentialStatus("[]", Seed, attach))));

        var parity = Load("robotics-parity-vector.json");
        var set = Case(parity, "a set bit in a signed list is revoked");
        var clear = Case(parity, "a clear bit in a signed list is not revoked");
        var edited = Case(parity, "an edited list fails its signature check");
        var editedNoKeys = Case(parity, "an edited list is read when no keys are given");
        var foreign = Case(parity, "a list from another issuer is an error");
        string keys = set.GetProperty("keys").GetRawText();
        const string now = "2026-01-01T00:10:00Z";
        string Check(JsonElement c, string k, string purpose = "revocation") => Outcome(() => VouchRobotics.CheckRobotCredentialStatus(
            c.GetProperty("credential").GetRawText(), c.GetProperty("statusList").GetRawText(), k, purpose, now));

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
        Assert.ThrowsAny<Exception>(() => VouchRobotics.CheckRobotCredentialStatus(null!, "{}", keys));

        string clearCred = clear.GetProperty("credential").GetRawText();
        string clearList = clear.GetProperty("statusList").GetRawText();
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckRobotCredentialStatus(clearCred + ",\"publicKeys\":{},\"statusPurpose\":\"suspension\"", clearList, keys, "revocation", now))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.CheckRobotCredentialStatus(clearCred, clearList, keys + ",\"now\":\"2020-01-01T00:00:00Z\"", "revocation", now))));
        string quoted = Outcome(() => VouchRobotics.CheckRobotCredentialStatus(clearCred, clearList, keys, "revocation\",\"publicKeys\":{}", now));
        Assert.True(quoted == "ok:false" || !IsOk(quoted));

        // The bit-only call keeps its name and its answer.
        Assert.Equal("ok:true", Outcome(() => VouchRobotics.CheckStatus(editedNoKeys.GetProperty("credential").GetRawText(),
            editedNoKeys.GetProperty("statusList").GetRawText(), "revocation")));
    }

    [Fact]
    public void LogNamesAgree()
    {
        string genesis = VouchRobotics.GenesisPrevHash();
        string eOld = Outcome(() => VouchRobotics.BlackboxAppend(Seed, 0, "start", "{\"a\":1}", T0, genesis));
        string eNew = Outcome(() => VouchRobotics.BlackboxAppendEntry(Seed, 0, "start", "{\"a\":1}", T0, genesis));
        Assert.True(IsOk(eOld) && IsOk(eNew));
        // Each entry is sealed with a fresh nonce, so compare what they open to.
        string openedOld = Same(() => VouchRobotics.BlackboxOpen(Body(eOld), Seed), () => VouchRobotics.BlackboxOpenEntry(Body(eOld), Seed));
        string openedNew = Same(() => VouchRobotics.BlackboxOpen(Body(eNew), Seed), () => VouchRobotics.BlackboxOpenEntry(Body(eNew), Seed));
        Assert.True(IsOk(openedOld));
        Assert.Equal(openedOld, openedNew);
        Assert.False(IsOk(Same(() => VouchRobotics.BlackboxAppend("short", 0, "start", "{}", T0, genesis), () => VouchRobotics.BlackboxAppendEntry("short", 0, "start", "{}", T0, genesis))));
        Assert.False(IsOk(Same(() => VouchRobotics.BlackboxOpen(Body(eOld), Seed2), () => VouchRobotics.BlackboxOpenEntry(Body(eOld), Seed2))));
        string one = "[" + Body(eOld) + "]", twice = "[" + Body(eOld) + "," + Body(eOld) + "]";
        string chain = Same(() => VouchRobotics.VerifyChain(one, null), () => VouchRobotics.VerifyBlackboxChain(one, null));
        Assert.True(IsOk(chain));
        Assert.NotEqual(chain, Same(() => VouchRobotics.VerifyChain(twice, null), () => VouchRobotics.VerifyBlackboxChain(twice, null)));

        string safety = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"eventType\":\"near_miss\",\"severity\":\"low\",\"timestamp\":\"" + T0 + "\"}";
        string s1 = Same(() => VouchRobotics.SafetyAppend(safety), () => VouchRobotics.SafetyAppendEntry(safety));
        Assert.True(IsOk(s1));
        Assert.False(IsOk(Same(() => VouchRobotics.SafetyAppend("{\"seq\":-1}"), () => VouchRobotics.SafetyAppendEntry("{\"seq\":-1}"))));
        string entries = "[" + Body(s1) + "]";
        string sum = Same(() => VouchRobotics.SummarizeSafety(entries, null), () => VouchRobotics.SummarizeEntries(entries, null));
        Assert.True(IsOk(sum));
        Assert.NotEqual(sum, Same(() => VouchRobotics.SummarizeSafety("{}", null), () => VouchRobotics.SummarizeEntries("{}", null)));

        string perception = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"sensorId\":\"cam\",\"modality\":\"camera\","
            + "\"frameHash\":\"u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg\",\"timestamp\":\"" + T0 + "\"}";
        Assert.True(IsOk(Same(() => VouchRobotics.PerceptionRecord(perception), () => VouchRobotics.PerceptionRecordEntry(perception))));
        Assert.False(IsOk(Same(() => VouchRobotics.PerceptionRecord("{\"sensorId\":7}"), () => VouchRobotics.PerceptionRecordEntry("{\"sensorId\":7}"))));
    }

    [Fact]
    public void OwnershipNamesAgreeAndTheHeadIsTheRobots()
    {
        const string robot = Did, seller = "did:web:owner-a.example.com", buyer = "did:web:owner-b.example.com";
        string transfer = VouchRobotics.BuildOwnershipTransfer(Seed2, "{\"issuerDid\":\"" + seller + "\",\"robotDid\":\"" + robot
            + "\",\"toOwner\":\"" + buyer + "\",\"fromOwner\":\"" + seller + "\",\"credentialId\":\"urn:uuid:t1\",\"validFrom\":\"" + T0 + "\"}");
        string headParams = "{\"robotDid\":\"" + robot + "\",\"owner\":\"" + buyer + "\",\"headTransferId\":\"urn:uuid:t1\",\"attestedAt\":\"" + T0 + "\",\"challenge\":\"c-1\"}";
        string head = Same(() => VouchRobotics.BuildCustodyHead(Seed, headParams), () => VouchRobotics.BuildOwnershipHead(Seed, headParams));
        Assert.True(IsOk(head));
        Assert.Equal(Body(head), VouchRobotics.Call("build_custody_head", "{\"robotSeed\":\"" + Seed + "\",\"params\":" + headParams + "}"));

        string ChainParams(string h) => "{\"transfers\":[" + transfer + "],\"publicKeys\":{\"" + seller + "\":\"" + Pub2Url + "\",\"" + robot + "\":\"" + PubUrl
            + "\"},\"robotDid\":\"" + robot + "\",\"originOwner\":\"" + seller + "\",\"custodyHead\":" + h + ",\"challenge\":\"c-1\",\"now\":\"" + T1 + "\"}";
        Assert.Contains("\"ok\":true", Same(() => VouchRobotics.VerifyCustodyChain(ChainParams(Body(head))), () => VouchRobotics.VerifyOwnershipChain(ChainParams(Body(head)))));
        string stale = VouchRobotics.BuildOwnershipHead(Seed, headParams.Replace(buyer, seller));
        Assert.DoesNotContain("\"ok\":true", Same(() => VouchRobotics.VerifyCustodyChain(ChainParams(stale)), () => VouchRobotics.VerifyOwnershipChain(ChainParams(stale))));
        string forged = VouchRobotics.BuildOwnershipHead(Seed2, headParams);
        Assert.DoesNotContain("\"ok\":true", VouchRobotics.VerifyOwnershipChain(ChainParams(forged)));

        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildCustodyHead(Seed + "\",\"x\":\"", headParams))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildCustodyHead(Seed, "[]"))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildCustodyHead(Seed, headParams + ",\"robotSeed\":\"x\""))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildCustodyHead(Seed, "{\"robotDid\":\"" + robot + "\"}"))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildCustodyHead(Seed, headParams.Replace(T0, "yesterday")))));
        Assert.False(IsOk(Outcome(() => VouchRobotics.BuildCustodyHead("", headParams))));
        Assert.ThrowsAny<Exception>(() => VouchRobotics.BuildCustodyHead(null!, headParams));
    }

    [Fact]
    public void BundleCustodyNamesAgree()
    {
        const string origin = "did:web:edge-origin.example.com";
        string p = "{\"relayDid\":\"" + Did + "\",\"bundleId\":\"bundle-1\",\"previousCustodian\":\"" + origin + "\",\"epoch\":1,\"created\":\"" + T0 + "\"}";
        string ct = Same(() => VouchRobotics.BuildCustodyTransfer(Seed, p), () => VouchRobotics.BuildBundleCustodyTransfer(Seed, p));
        Assert.True(IsOk(ct));
        Assert.False(IsOk(Same(() => VouchRobotics.BuildCustodyTransfer(Seed, "{\"relayDid\":\"x\"}"), () => VouchRobotics.BuildBundleCustodyTransfer(Seed, "{\"relayDid\":\"x\"}"))));
        string Verify(string key) => "{\"credential\":" + Body(ct) + ",\"publicKeys\":{\"" + Did + "\":\"" + key + "\"},\"now\":\"" + T1 + "\"}";
        Assert.False(Refused(Same(() => VouchRobotics.VerifyCustodyTransfer(Verify(PubUrl)), () => VouchRobotics.VerifyBundleCustodyTransfer(Verify(PubUrl)))));
        Assert.True(Refused(Same(() => VouchRobotics.VerifyCustodyTransfer(Verify(OtherPubUrl)), () => VouchRobotics.VerifyBundleCustodyTransfer(Verify(OtherPubUrl)))));
        string Chain(string key) => "{\"transfers\":[" + Body(ct) + "],\"publicKeys\":{\"" + Did + "\":\"" + key + "\"},\"bundleId\":\"bundle-1\",\"originator\":\"" + origin + "\",\"now\":\"" + T1 + "\"}";
        Assert.Equal("ok:true", Same(() => VouchRobotics.CustodyChainOk(Chain(PubUrl)), () => VouchRobotics.BundleCustodyChainOk(Chain(PubUrl))));
        Assert.NotEqual("ok:true", Same(() => VouchRobotics.CustodyChainOk(Chain(OtherPubUrl)), () => VouchRobotics.BundleCustodyChainOk(Chain(OtherPubUrl))));
    }

    [Fact]
    public void PostQuantumNamesAgree()
    {
        using var keys = JsonDocument.Parse(Vouch.GenerateMldsa44());
        using var otherKeys = JsonDocument.Parse(Vouch.GenerateMldsa44());
        string secret = keys.RootElement.GetProperty("secret_b64").GetString()!;
        string pub = keys.RootElement.GetProperty("public_b64").GetString()!;
        string otherPub = otherKeys.RootElement.GetProperty("public_b64").GetString()!;
        string cred = VouchRobotics.BuildScope(Seed, ScopeParams);

        string signedOld = Outcome(() => VouchRobotics.SignPq(cred, Seed, secret, pub, T0));
        string signedNew = Outcome(() => VouchRobotics.SignRobotPostQuantum(cred, Seed, secret, pub, T0));
        Assert.True(IsOk(signedOld) && IsOk(signedNew));
        // An ML-DSA-44 signature may differ each time, so check both verify alike.
        foreach (string s in new[] { Body(signedOld), Body(signedNew) })
        {
            Assert.Equal("ok:true", Same(() => VouchRobotics.VerifyPq(s, Pub, pub), () => VouchRobotics.VerifyRobotPostQuantum(s, Pub, pub)));
            Assert.NotEqual("ok:true", Same(() => VouchRobotics.VerifyPq(s, Pub, otherPub), () => VouchRobotics.VerifyRobotPostQuantum(s, Pub, otherPub)));
            Assert.Equal("ok:true", Same(() => VouchRobotics.IsPq(s), () => VouchRobotics.IsPostQuantum(s)));
        }
        Assert.Equal("ok:false", Same(() => VouchRobotics.IsPq(cred), () => VouchRobotics.IsPostQuantum(cred)));
        Assert.False(IsOk(Same(() => VouchRobotics.IsPq("not json"), () => VouchRobotics.IsPostQuantum("not json"))));
        Assert.False(IsOk(Same(() => VouchRobotics.SignPq(cred, Seed, "AAAA", pub, T0), () => VouchRobotics.SignRobotPostQuantum(cred, Seed, "AAAA", pub, T0))));

        string migrated = VouchRobotics.MigrateToPostQuantum(cred, Seed, secret, pub, T0);
        Assert.Equal("true", VouchRobotics.VerifyRobotPostQuantum(migrated, Pub, pub));
        Assert.True(IsOk(Outcome(() => VouchRobotics.MigrateToPq(cred, Seed, secret, pub, T0))));
        Assert.False(IsOk(Same(() => VouchRobotics.MigrateToPq("[]", Seed, secret, pub, T0), () => VouchRobotics.MigrateToPostQuantum("[]", Seed, secret, pub, T0))));
    }
}
