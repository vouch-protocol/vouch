using System;
using System.IO;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Keyless, deterministic tests for the robotics surface (VouchRobotics).
/// These exercise the pure policy paths (physical action check and conformance
/// report), which need no key material and produce the same result on every run.
/// </summary>
public class VouchRoboticsTests
{
    // A signed scope from a fixed issuer seed (0x03 x 32) and its public key:
    // the gate only ever uses a signed, issuer-bound scope credential.
    private const string IssuerSeedB64 = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    private const string IssuerPubB64 = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    private const string IssuerDid = "did:web:assessor.example.com";
    private static readonly string Scope = VouchRobotics.BuildPhysicalScopeCredential(IssuerSeedB64,
        Classical.Params("{\"issuerDid\":\"did:web:assessor.example.com\",\"subjectDid\":\"did:web:r\",\"maxForceN\":80.0,\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"],\"validFrom\":\"2026-01-01T00:00:00Z\"}"));

    [Fact]
    public void CheckActionAllowsWithinScope()
    {
        const string action = "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";
        using var report = JsonDocument.Parse(VouchRobotics.CheckSignedPhysicalAction(Scope, action, IssuerPubB64, IssuerDid, postQuantumJson: Classical.Rule));
        Assert.True(report.RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void CheckActionRejectsOverSpeedNearHumans()
    {
        const string action = "{\"speedMps\":1.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";
        using var report = JsonDocument.Parse(VouchRobotics.CheckSignedPhysicalAction(Scope, action, IssuerPubB64, IssuerDid, postQuantumJson: Classical.Rule));
        Assert.False(report.RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void CheckConformanceReportsFullCoverage()
    {
        const string credentials =
            "[" +
            "{\"type\":[\"VerifiableCredential\",\"RobotIdentityCredential\"]," +
            "\"credentialSubject\":{\"id\":\"did:web:r\",\"make\":\"Acme\",\"model\":\"AR-7\"," +
            "\"serial\":\"SN-1\",\"hardwareRoot\":{\"kind\":\"TPM\"}}}," +
            "{\"type\":[\"VerifiableCredential\",\"ModelProvenanceAttestation\"]," +
            "\"credentialSubject\":{\"id\":\"did:web:r\",\"vla\":{\"modelName\":\"M\"," +
            "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"configHash\":\"uC\"}}}," +
            "{\"type\":[\"VerifiableCredential\",\"PhysicalCapabilityScope\"]," +
            "\"credentialSubject\":{\"id\":\"did:web:r\",\"physicalScope\":{\"maxForceN\":80.0," +
            "\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"]}}}," +
            "{\"type\":[\"VerifiableCredential\",\"RobotSafetyRecordCredential\"]," +
            "\"credentialSubject\":{\"id\":\"did:web:r\",\"totalEvents\":2,\"logHead\":\"uHEAD\"}}," +
            "{\"type\":[\"VerifiableCredential\",\"KillSwitchCredential\"]," +
            "\"credentialSubject\":{\"id\":\"did:web:r\",\"command\":\"emergency_stop\"}}" +
            "]";

        using var report = JsonDocument.Parse(
            VouchRobotics.CheckConformance(credentials, "eu-ai-act-high-risk"));
        Assert.True(report.RootElement.GetProperty("conforms").GetBoolean());
        Assert.Equal(5, report.RootElement.GetProperty("totalCount").GetInt32());
    }
}

/// <summary>
/// Cross-language interop tests for the curated robotics C ABI functions that
/// take key material. These verify the Python-signed credentials and chains
/// pinned in the shared interop vector: the .NET wrapper accepts, byte for byte,
/// what the Python module produced, over the exact same Rust core.
/// </summary>
public class VouchRoboticsInteropTests
{
    private static readonly JsonElement Vector = LoadVector();

    private static JsonElement LoadVector()
        => JsonDocument.Parse(File.ReadAllText("robotics-vector.json")).RootElement;

    // The interop vector carries public keys as Ed25519 JWKs. The C ABI expects
    // the raw public key as standard base64, so decode the JWK "x" (base64url,
    // no padding) to bytes and re-encode as standard base64.
    private static string KeyB64(JsonElement jwk)
    {
        string x = jwk.GetProperty("x").GetString()!;
        return Convert.ToBase64String(FromBase64Url(x));
    }

    private static byte[] FromBase64Url(string s)
    {
        string b = s.Replace('-', '+').Replace('_', '/');
        switch (b.Length % 4)
        {
            case 2: b += "=="; break;
            case 3: b += "="; break;
        }
        return Convert.FromBase64String(b);
    }

    [Fact]
    public void AuthorizesPythonSignedGrantAndRequest()
    {
        string paramsJson = JsonSerializer.Serialize(new
        {
            grant = Vector.GetProperty("access_grant_credential"),
            request = Vector.GetProperty("access_request_credential"),
            // The request is checked against its 60 s age limit.
            now = "2026-01-01T00:00:30Z",
            operatorDid = Vector.GetProperty("access_grant_credential").GetProperty("issuer").GetString(),
            robotDid = Vector.GetProperty("access_request_credential").GetProperty("issuer").GetString(),
        });
        string operatorB64 = KeyB64(Vector.GetProperty("access_operator_key"));
        string robotB64 = KeyB64(Vector.GetProperty("access_robot_key"));

        using var res = JsonDocument.Parse(
            VouchRobotics.AuthorizeAccess(paramsJson, operatorB64, robotB64, postQuantumJson: Classical.Rule));
        Assert.True(res.RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void VerifiesPythonSignedFusedAttestation()
    {
        string credential = Vector.GetProperty("fused_perception_attestation").GetRawText();
        string robotB64 = KeyB64(Vector.GetProperty("robot_public_key_jwk"));

        string subject = VouchRobotics.VerifyFusedAttestation(credential, robotB64, null, "did:web:robot.example.com", postQuantumJson: Classical.Rule);
        Assert.NotEqual("null", subject);
        using var doc = JsonDocument.Parse(subject);
        Assert.Equal("occupancy-grid-v1", doc.RootElement.GetProperty("fusionMethod").GetString());
    }

    [Fact]
    public void WearChainNeedsAFreshWholeHistory()
    {
        // The vector's chain starts the history and is fresh at wear_now. The core
        // refuses it once the newest reading is over a day old, and refuses a
        // history cut at the start.
        string key = KeyB64(Vector.GetProperty("robot_public_key_jwk"));
        string wearNow = Vector.GetProperty("wear_now").GetString()!;
        string chain = Vector.GetProperty("wear_chain").GetRawText();
        string Req(string links, string now) =>
            "{\"params\":{\"attestations\":" + links + ",\"robotDid\":\"did:web:robot.example.com\"}," +
            "\"publicKey\":\"" + key + "\",\"now\":\"" + now + "\",\"requirePostQuantum\":false}";
        bool Ok(string result) => JsonDocument.Parse(result).RootElement.GetProperty("ok").GetBoolean();

        Assert.True(Ok(VouchRobotics.Call("verify_wear_chain", Req(chain, wearNow))));
        Assert.False(Ok(VouchRobotics.Call("verify_wear_chain", Req(chain, "2026-03-01T00:00:00Z"))));

        var links = new System.Collections.Generic.List<string>();
        foreach (var link in Vector.GetProperty("wear_chain").EnumerateArray()) links.Add(link.GetRawText());
        string cut = "[" + string.Join(",", links.GetRange(1, links.Count - 1)) + "]";
        Assert.False(Ok(VouchRobotics.Call("verify_wear_chain", Req(cut, wearNow))));
    }

    [Fact]
    public void ReproducesExpectedAttenuatedScope()
    {
        string paramsJson = JsonSerializer.Serialize(new
        {
            scope = Vector.GetProperty("wear_input_scope"),
            wearLevel = Vector.GetProperty("wear_attenuation_level").GetDouble(),
        });

        string narrowed = VouchRobotics.AttenuateForWear(paramsJson);

        // Compare canonically so key order does not matter.
        string got = Vouch.Canonicalize(narrowed);
        string expected = Vouch.Canonicalize(
            Vector.GetProperty("expected_attenuated_scope").GetRawText());
        Assert.Equal(expected, got);
    }

    [Fact]
    public void VerifiesPythonSignedConsentEvidence()
    {
        // Explicit-consent evidence is checked with its tokens and the bystander key.
        var token = Vector.GetProperty("consent_token_credential");
        var bystanderKeys = new System.Collections.Generic.Dictionary<string, string>
        {
            [token.GetProperty("issuer").GetString()!] =
                "u" + Vector.GetProperty("consent_bystander_key").GetProperty("x").GetString(),
        };
        string paramsJson = JsonSerializer.Serialize(new
        {
            evidence = Vector.GetProperty("consent_evidence_credential"),
            consentTokens = new[] { token },
            bystanderKeys,
            robotDid = "did:web:robot.example.com",
        });
        string robotB64 = KeyB64(Vector.GetProperty("robot_public_key_jwk"));

        string subject = VouchRobotics.VerifyConsentEvidence(paramsJson, robotB64, postQuantumJson: Classical.Rule);
        Assert.NotEqual("null", subject);
        using var doc = JsonDocument.Parse(subject);
        Assert.Equal("explicit-consent", doc.RootElement.GetProperty("basis").GetString());
    }

    [Fact]
    public void VerifiesPythonSignedContinuityChain()
    {
        string paramsJson = JsonSerializer.Serialize(new
        {
            embodiments = Vector.GetProperty("embodiment_chain"),
            agentDid = "did:web:agent.example.com",
        });
        string agentB64 = KeyB64(Vector.GetProperty("embodiment_agent_key"));

        using var res = JsonDocument.Parse(
            VouchRobotics.VerifyContinuityChain(paramsJson, agentB64, postQuantumJson: Classical.Rule));
        Assert.True(res.RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public void VerifiesPythonSignedHandoffChain()
    {
        // The handoff chain names each receiver's public key as a base64url-no-pad
        // string keyed by DID, the shape the C ABI decodes.
        var publicKeys = new System.Collections.Generic.Dictionary<string, string>();
        foreach (var actor in Vector.GetProperty("custody_actor_keys").EnumerateObject())
        {
            string x = actor.Value.GetProperty("x").GetString()!;
            publicKeys[actor.Name] = x;
        }

        string paramsJson = JsonSerializer.Serialize(new
        {
            handoffs = Vector.GetProperty("custody_chain"),
            publicKeys,
            originActor = Vector.GetProperty("custody_origin_actor").GetString(),
            taskId = Vector.GetProperty("custody_task_id").GetString(),
        });

        using var res = JsonDocument.Parse(VouchRobotics.VerifyHandoffChain(paramsJson, postQuantumJson: Classical.Rule));
        Assert.True(res.RootElement.GetProperty("ok").GetBoolean());
    }
}
