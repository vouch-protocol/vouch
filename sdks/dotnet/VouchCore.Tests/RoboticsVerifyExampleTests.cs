using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>
/// Verify-side example for the two robotics accountability flows, using only
/// the curated wrapper surface. Mirrors the producer-side
/// Python/TypeScript/Go/Rust examples (examples/robotics_ai_act_evidence_pack.py
/// and examples/robotics_vla_accountability_loop.py) from the consuming side:
///
/// Regulatory evidence pack: CheckConformance maps the shared interop vector's
/// Python-signed credential set onto all five built-in profiles, reporting
/// CONFORMS for the EU AI Act and the EU Machinery Regulation and
/// the exact open clause for the two profiles the set leaves gaps in;
/// BuildConformanceAttestation then signs a point-in-time attestation per
/// profile and VerifyConformanceAttestation checks it offline.
///
/// VLA accountability loop: VerifyRobotIdentity / VerifyRobotCredential
/// authenticate the robot before trusting it (the wrapper-side analogue of
/// provenance-on-load), and CheckSignedPhysicalAction reproduces the pre-actuation scope
/// gate, denying the over-speed and out-of-zone actions and allowing the safe
/// ones.
/// </summary>
public class RoboticsVerifyExampleTests
{
    private static readonly string[] AllProfileIds =
    {
        "eu-ai-act-high-risk",
        "iso-10218",
        "iso-ts-15066",
        "eu-machinery-2023-1230",
        "ul-3300",
    };

    // A fixed assessor signing seed (0x03 x 32) and its Ed25519 public key, so
    // the attestation round-trip is deterministic like the Rust core tests.
    private const string AssessorSeedB64 = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    private const string AssessorPubB64 = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";

    private const string AssessorDid = "did:web:assessor.example.com";
    private const string RobotDid = "did:web:robot.example.com";

    // The gate checks a SIGNED scope credential, bound to the assessor.
    private static readonly string Scope = VouchRobotics.BuildPhysicalScopeCredential(AssessorSeedB64,
        Classical.Params("{\"issuerDid\":\"did:web:assessor.example.com\",\"subjectDid\":\"did:web:robot.example.com\",\"maxForceN\":80.0,\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.5,\"allowedZones\":[\"cell-3\"],\"validFrom\":\"2026-01-01T00:00:00Z\"}"));

    private static readonly JsonElement Vector = LoadVector();

    private static JsonElement LoadVector()
        => JsonDocument.Parse(File.ReadAllText("robotics-vector.json")).RootElement;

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

    private static string RobotPublicB64()
        => KeyB64(Vector.GetProperty("robot_public_key_jwk"));

    private static string CredentialsJson()
        => Vector.GetProperty("conformance_credentials").GetRawText();

    [Fact]
    public void VerifiesTheRobotBeforeTrustingIt()
    {
        string credential = Vector.GetProperty("robot_identity_credential").GetRawText();

        string subject = VouchRobotics.VerifyRobotIdentity(credential, RobotPublicB64(), RobotDid, postQuantumJson: Classical.Rule);
        Assert.NotEqual("null", subject);
        using var doc = JsonDocument.Parse(subject);
        Assert.Equal("Acme Robotics", doc.RootElement.GetProperty("make").GetString());

        // The vector's identity is classical: refused by default since 5.0,
        // verified with the opt-out.
        Assert.False(VouchRobotics.VerifyRobotCredential(credential, RobotPublicB64(), null, RobotDid));
        Assert.True(VouchRobotics.VerifyRobotCredential(credential, RobotPublicB64(), null, RobotDid, requirePostQuantum: false));
    }

    [Fact]
    public void ReportsConformanceAndGapsAcrossAllFiveProfiles()
    {
        foreach (string pid in AllProfileIds)
        {
            using var report = JsonDocument.Parse(
                VouchRobotics.CheckConformance(CredentialsJson(), pid));
            Assert.Equal(pid, report.RootElement.GetProperty("profileId").GetString());

            bool conforms = report.RootElement.GetProperty("conforms").GetBoolean();
            if (pid == "eu-ai-act-high-risk" || pid == "eu-machinery-2023-1230")
            {
                Assert.True(conforms);
            }
            else
            {
                // The vector's four-credential set carries no heartbeat motion
                // digest and no perception provenance, and its identity names a
                // hardware root without the root's attestation, so these
                // profiles report the open clause.
                Assert.False(conforms);
            }

            // CONFORMS says the evidence covers the clauses this profile maps,
            // which is weaker than compliance with the regulation. Every report
            // states how well-sourced its clause references are, and the counts
            // must add up to the number of requirements checked.
            JsonElement citations = report.RootElement.GetProperty("citations");
            int counted = 0;
            foreach (JsonProperty bucket in citations.EnumerateObject())
            {
                counted += bucket.Value.GetInt32();
            }
            Assert.Equal(report.RootElement.GetProperty("totalCount").GetInt32(), counted);
        }
    }

    [Fact]
    public void Ul3300ClausesAreDescriptiveNotCitable()
    {
        // UL 3300 is paywalled and no clause numbering was available, so the
        // profile must never present its topic names as clauses an assessor
        // can look up.
        using var report = JsonDocument.Parse(
            VouchRobotics.CheckConformance(CredentialsJson(), "ul-3300"));
        JsonElement citations = report.RootElement.GetProperty("citations");
        Assert.Equal(
            report.RootElement.GetProperty("totalCount").GetInt32(),
            citations.GetProperty("descriptive").GetInt32());
        Assert.Equal(0, citations.GetProperty("verified-primary").GetInt32());
    }

    [Fact]
    public void SignsAndVerifiesOneAttestationPerProfile()
    {
        foreach (string pid in AllProfileIds)
        {
            string report = VouchRobotics.CheckConformance(CredentialsJson(), pid);
            string paramsJson =
                "{\"issuerDid\":\"did:web:assessor.example.com\"," +
                "\"robotDid\":\"did:web:robot.example.com\"," +
                "\"report\":" + report + "," +
                "\"validFrom\":\"2026-01-01T00:00:00Z\"}";
            string attestation = VouchRobotics.BuildConformanceAttestation(AssessorSeedB64, Classical.Params(paramsJson));

            string subject = VouchRobotics.VerifyConformanceAttestation(attestation, AssessorPubB64, AssessorDid, postQuantumJson: Classical.Rule);
            Assert.NotEqual("null", subject);
            using var doc = JsonDocument.Parse(subject);
            Assert.Equal(pid, doc.RootElement.GetProperty("profileId").GetString());

            // A wrong key must not verify the attestation.
            Assert.Equal("null",
                VouchRobotics.VerifyConformanceAttestation(attestation, RobotPublicB64(), AssessorDid, postQuantumJson: Classical.Rule));
        }
    }

    [Theory]
    [InlineData("{\"forceN\":20.0,\"speedMps\":0.3,\"nearHumans\":true,\"zone\":\"cell-3\"}", true, null)]
    [InlineData("{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}", true, null)]
    [InlineData("{\"speedMps\":2.5,\"nearHumans\":true,\"zone\":\"cell-3\"}", false, "speed_exceeded")]
    [InlineData("{\"forceN\":15.0,\"speedMps\":0.5,\"zone\":\"loading-bay\"}", false, "zone_not_allowed")]
    public void VlaGateAllowsSafeAndDeniesUnsafeActions(string action, bool wantOk, string? wantReason)
    {
        string result = VouchRobotics.CheckSignedPhysicalAction(Scope, action, AssessorPubB64, AssessorDid, RobotDid, postQuantumJson: Classical.Rule);
        using var doc = JsonDocument.Parse(result);
        Assert.Equal(wantOk, doc.RootElement.GetProperty("ok").GetBoolean());
        if (wantReason != null)
        {
            Assert.Contains(wantReason, result);
        }
    }
}
