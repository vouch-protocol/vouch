using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class VouchTests
{
    private const string Cred =
        "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"]," +
        "\"type\":[\"VerifiableCredential\",\"VouchCredential\"]," +
        "\"issuer\":\"did:web:a\",\"validFrom\":\"2026-04-26T10:00:00Z\"," +
        "\"validUntil\":\"2026-04-26T10:05:00Z\",\"credentialSubject\":{\"id\":\"did:web:a\"," +
        "\"vouchVersion\":\"1.0\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://x/y\"}}}";

    [Fact]
    public void CanonicalizeSortsKeys()
    {
        Assert.Equal("{\"a\":2,\"b\":1}", Vouch.Canonicalize("{\"b\":1,\"a\":2}"));
    }

    [Fact]
    public void SignAndVerify()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        var seed = kp.RootElement.GetProperty("seed_b64").GetString()!;
        var pub = kp.RootElement.GetProperty("public_b64").GetString()!;
        Assert.StartsWith("did:key:z6Mk", kp.RootElement.GetProperty("did_key").GetString());

        var signed = Vouch.AttachProof(Cred, seed, "did:web:a#key-1", "2026-04-26T10:00:00Z");
        Assert.True(Vouch.VerifyProof(signed, pub));

        // Signed with Ed25519 alone: refused by default, taken with the opt-out.
        using var refused = JsonDocument.Parse(Vouch.Verify(signed, pub, "2026-04-26T10:02:00Z"));
        Assert.False(refused.RootElement.GetProperty("valid").GetBoolean());
        using var ok = JsonDocument.Parse(Vouch.VerifyWithKeys(signed,
            new VerifyOptions { PublicKeyB64 = pub, Now = "2026-04-26T10:02:00Z", RequirePostQuantum = false }));
        Assert.True(ok.RootElement.GetProperty("valid").GetBoolean());

        using var expired = JsonDocument.Parse(Vouch.VerifyWithKeys(signed,
            new VerifyOptions { PublicKeyB64 = pub, Now = "2026-04-26T11:00:00Z", RequirePostQuantum = false }));
        Assert.False(expired.RootElement.GetProperty("valid").GetBoolean());
    }

    [Fact]
    public void CrossImplementationInterop()
    {
        var vec = JsonDocument.Parse(File.ReadAllText("vector.json")).RootElement;
        var pub = vec.GetProperty("ed25519").GetProperty("public_key_b64").GetString()!;
        var seed = vec.GetProperty("ed25519").GetProperty("seed_b64").GetString()!;
        var vm = vec.GetProperty("verificationMethod").GetString()!;
        var created = vec.GetProperty("created").GetString()!;
        var expectedProofValue = vec.GetProperty("proofValue").GetString()!;
        var signedCred = vec.GetProperty("signed_credential").GetRawText();
        var unsignedCred = vec.GetProperty("unsigned_credential").GetRawText();

        Assert.True(Vouch.VerifyProof(signedCred, pub));

        using var proof = JsonDocument.Parse(Vouch.BuildProof(unsignedCred, seed, vm, created));
        Assert.Equal(expectedProofValue, proof.RootElement.GetProperty("proofValue").GetString());
    }

    [Fact]
    public void DelegationTimeBound()
    {
        const string intent = "{\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://api/x\"}";
        var l1 = Vouch.BuildDelegationLink("did:web:a", "did:web:b", intent, "2026-04-26T09:00:00Z", "2026-04-26T12:00:00Z");
        var l2 = Vouch.BuildDelegationLink("did:web:b", "did:web:c", intent, "2026-04-26T10:00:00Z", "2026-04-26T11:00:00Z");
        var chain = "[" + l1 + "," + l2 + "]";
        Assert.True(Vouch.VerifyChainTimeBound(chain, "2026-04-26T10:30:00Z", 30));
        Assert.False(Vouch.VerifyChainTimeBound(chain, "2026-04-26T13:00:00Z", 30));
    }

    [Fact]
    public void ThresholdFrostCeremonyProducesValidSignature()
    {
        // Rust's aggregate() self-verifies before returning (see
        // vouch_core::threshold), so a completed, non-throwing ceremony is
        // itself the proof that the resulting signature is a valid, standard
        // Ed25519 signature over the message.
        using var generated = JsonDocument.Parse(Vouch.ThresholdGenerateKey(2, 3));
        var shares = generated.RootElement.GetProperty("shares");
        Assert.Equal(3, shares.GetArrayLength());

        string share0 = shares[0].GetRawText();
        string share1 = shares[1].GetRawText();
        string id0 = shares[0].GetProperty("identifier").GetString()!;
        string id1 = shares[1].GetProperty("identifier").GetString()!;

        using var round1A = JsonDocument.Parse(Vouch.ThresholdCommit(share0));
        using var round1B = JsonDocument.Parse(Vouch.ThresholdCommit(share1));

        string commitmentsJson = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            [id0] = round1A.RootElement.GetProperty("commitments").GetString()!,
            [id1] = round1B.RootElement.GetProperty("commitments").GetString()!,
        });

        string message = Convert.ToBase64String(Encoding.UTF8.GetBytes("charge api.bank invoices/42"));

        string sigShare0 = Vouch.ThresholdSignShare(message, share0, round1A.RootElement.GetProperty("nonces").GetString()!, commitmentsJson);
        string sigShare1 = Vouch.ThresholdSignShare(message, share1, round1B.RootElement.GetProperty("nonces").GetString()!, commitmentsJson);

        string sharesJson = JsonSerializer.Serialize(new Dictionary<string, string> { [id0] = sigShare0, [id1] = sigShare1 });
        string groupPublicKeyJson = generated.RootElement.GetProperty("group_public_key").GetRawText();

        string signatureB64 = Vouch.ThresholdAggregate(message, commitmentsJson, sharesJson, groupPublicKeyJson);
        Assert.Equal(64, Convert.FromBase64String(signatureB64).Length);
    }

    [Fact]
    public void ThresholdRejectsBadThreshold()
    {
        Assert.Throws<VouchException>(() => Vouch.ThresholdGenerateKey(1, 3));
    }

    [Fact]
    public void RecoverySplitAndCombineRoundtrips()
    {
        string secretB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("a 32 byte secret for shamir!!!!!"));
        using var sharesDoc = JsonDocument.Parse(Vouch.RecoverySplitSecret(secretB64, 3, 5));
        var shares = sharesDoc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        Assert.Equal(5, shares.Count);

        string combined = Vouch.RecoveryCombineShares(JsonSerializer.Serialize(shares.Take(3)));
        Assert.Equal(secretB64, combined);

        string combinedAlt = Vouch.RecoveryCombineShares(JsonSerializer.Serialize(new[] { shares[0], shares[2], shares[4] }));
        Assert.Equal(secretB64, combinedAlt);
    }

    [Fact]
    public void RecoveryBelowThresholdDoesNotRevealSecret()
    {
        string secretB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("another shamir secret!!"));
        using var sharesDoc = JsonDocument.Parse(Vouch.RecoverySplitSecret(secretB64, 3, 5));
        var shares = sharesDoc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        string combined = Vouch.RecoveryCombineShares(JsonSerializer.Serialize(shares.Take(2)));
        Assert.NotEqual(secretB64, combined);
    }

    [Fact]
    public void RecoverySplitAndRecoverIdentitySignsIdentically()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        string seedB64 = kp.RootElement.GetProperty("seed_b64").GetString()!;
        string didKey = kp.RootElement.GetProperty("did_key").GetString()!;
        string pub = kp.RootElement.GetProperty("public_b64").GetString()!;

        using var sharesDoc = JsonDocument.Parse(Vouch.RecoverySplitIdentity(seedB64, 2, 3));
        var shares = sharesDoc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        Assert.Equal(3, shares.Count);

        using var recovered = JsonDocument.Parse(Vouch.RecoveryRecoverIdentity(JsonSerializer.Serialize(shares.Take(2)), didKey));
        Assert.Equal(didKey, recovered.RootElement.GetProperty("did").GetString());
        string recoveredSeed = recovered.RootElement.GetProperty("seed").GetString()!;
        Assert.Equal(seedB64, recoveredSeed);

        // The recovered seed is the original: sign with it and verify against
        // the original public key.
        string signed = Vouch.AttachProof(Cred, recoveredSeed, didKey + "#key-1", "2026-04-26T10:00:00Z");
        Assert.True(Vouch.VerifyProof(signed, pub));
    }

    [Fact]
    public void RecoveryTooFewSharesIsAnError()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        string seedB64 = kp.RootElement.GetProperty("seed_b64").GetString()!;
        using var sharesDoc = JsonDocument.Parse(Vouch.RecoverySplitIdentity(seedB64, 3, 5));
        var shares = sharesDoc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        Assert.ThrowsAny<Exception>(() => Vouch.RecoveryRecoverIdentity(JsonSerializer.Serialize(shares.Take(2)), ""));
    }

    [Fact]
    public void RecoverySplitIdentityKeysCarriesTheDid()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        string seedB64 = kp.RootElement.GetProperty("seed_b64").GetString()!;
        string identity = JsonSerializer.Serialize(new { did = "did:web:root.example", seed = seedB64, keys = Array.Empty<object>() });
        using var sharesDoc = JsonDocument.Parse(Vouch.RecoverySplitIdentityKeys(identity, 2, 3));
        var shares = sharesDoc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        Assert.StartsWith("vouch-recovery-2:", shares[0]);
        using var recovered = JsonDocument.Parse(Vouch.RecoveryRecoverIdentity(JsonSerializer.Serialize(shares.Skip(1)), ""));
        Assert.Equal("did:web:root.example", recovered.RootElement.GetProperty("did").GetString());
        Assert.Equal(seedB64, recovered.RootElement.GetProperty("seed").GetString());
        Assert.ThrowsAny<Exception>(() => Vouch.RecoveryRecoverIdentity(JsonSerializer.Serialize(shares.Take(2)), "did:web:other.example"));
    }

    [Fact]
    public void RecoveryOldSharesNeedTheDid()
    {
        // Shares from before the backup format: plain base64 of index | seed.
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        string seedB64 = kp.RootElement.GetProperty("seed_b64").GetString()!;
        using var sharesDoc = JsonDocument.Parse(Vouch.RecoverySplitSecret(seedB64, 2, 3));
        var shares = sharesDoc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        string subset = JsonSerializer.Serialize(shares.Take(2));
        var err = Assert.Throws<VouchException>(() => Vouch.RecoveryRecoverIdentity(subset, ""));
        Assert.Contains(
            "these shares come from an older backup that does not hold the DID; pass the DID to recover them",
            err.Message);
        using var recovered = JsonDocument.Parse(Vouch.RecoveryRecoverIdentity(subset, "did:web:old.example"));
        Assert.Equal("did:web:old.example", recovered.RootElement.GetProperty("did").GetString());
        Assert.Equal(seedB64, recovered.RootElement.GetProperty("seed").GetString());
    }

    [Fact]
    public void RecoveryBackupSharesWithNoDidGiveTheDidKey()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        string seedB64 = kp.RootElement.GetProperty("seed_b64").GetString()!;
        string didKey = kp.RootElement.GetProperty("did_key").GetString()!;
        using var sharesDoc = JsonDocument.Parse(Vouch.RecoverySplitIdentity(seedB64, 2, 3));
        var shares = sharesDoc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        using var recovered = JsonDocument.Parse(Vouch.RecoveryRecoverIdentity(JsonSerializer.Serialize(shares.Skip(1)), ""));
        Assert.Equal(didKey, recovered.RootElement.GetProperty("did").GetString());
    }

    private const string Chained =
        "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"]," +
        "\"type\":[\"VerifiableCredential\",\"VouchCredential\"]," +
        "\"issuer\":\"did:web:a\",\"validFrom\":\"2026-04-26T10:00:00Z\"," +
        "\"validUntil\":\"2026-04-26T10:05:00Z\",\"credentialSubject\":{\"id\":\"did:web:a\"," +
        "\"vouchVersion\":\"1.0\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://x/y\"}," +
        "\"delegationChain\":[{\"issuer\":\"did:web:root\",\"subject\":\"did:web:a\"," +
        "\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"https://x/y\"},\"validFrom\":\"2026-04-26T09:00:00Z\",\"validUntil\":\"2026-04-26T12:00:00Z\"}]}}";

    private static (string seed, string pub) NewKey()
    {
        using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
        return (kp.RootElement.GetProperty("seed_b64").GetString()!, kp.RootElement.GetProperty("public_b64").GetString()!);
    }

    // The shared vectors hold cases nested past System.Text.Json's default
    // depth of 64 on purpose (the depth limit is one of the things tested).
    private static readonly JsonDocumentOptions VectorReading = new() { MaxDepth = 256 };

    private static JsonElement Parse(string json) => JsonDocument.Parse(json, VectorReading).RootElement.Clone();

    [Fact]
    public void ATrustedRootNamesTheChainsStartingPoint()
    {
        var (seed, pub) = NewKey();
        const string now = "2026-04-26T10:02:00Z";
        var plain = Vouch.AttachProof(Cred, seed, "did:web:a#key-1", "2026-04-26T10:00:00Z");
        // These carry the Ed25519 proof alone, so they opt out of the post-quantum proof.
        Assert.False(Parse(Vouch.VerifyWithKeys(plain, new VerifyOptions { PublicKeyB64 = pub, Now = now, TrustedRoot = Array.Empty<string>() })).GetProperty("valid").GetBoolean());
        var ok = Parse(Vouch.VerifyWithKeys(plain, new VerifyOptions { PublicKeyB64 = pub, Now = now, TrustedRoot = Array.Empty<string>(), RequirePostQuantum = false }));
        Assert.True(ok.GetProperty("valid").GetBoolean());
        Assert.True(ok.GetProperty("chainValid").GetBoolean());

        var chained = Vouch.AttachProof(Chained, seed, "did:web:a#key-1", "2026-04-26T10:00:00Z");
        var noRoots = Parse(Vouch.Verify(chained, pub, now));
        Assert.False(noRoots.GetProperty("chainValid").GetBoolean());
        Assert.Contains("pass trusted roots", noRoots.GetProperty("chainReason").GetString());
        Assert.Equal("untrusted_principal",
            Parse(Vouch.VerifyWithKeys(chained, new VerifyOptions { PublicKeyB64 = pub, Now = now, TrustedRoot = "did:web:other" })).GetProperty("chainReason").GetString());
        Assert.Equal("untrusted_principal",
            Parse(Vouch.VerifyWithKeys(chained, new VerifyOptions { PublicKeyB64 = pub, Now = now, TrustedRoot = Array.Empty<string>() })).GetProperty("chainReason").GetString());
        // A bare domain means its did:web.
        Assert.Equal("delegation_link_unsigned",
            Parse(Vouch.VerifyWithKeys(chained, new VerifyOptions { PublicKeyB64 = pub, Now = now, TrustedRoot = "root" })).GetProperty("chainReason").GetString());
        Assert.Throws<VouchException>(() => Vouch.Verify(plain, pub, now, 121));
    }

    [Fact]
    public void VerifyWithKeysCoversEveryProofShape()
    {
        var vec = Parse(File.ReadAllText("hybrid-vector.json"));
        var ed = vec.GetProperty("ed25519").GetProperty("public_key_b64").GetString()!;
        var ml = vec.GetProperty("mldsa").GetProperty("public_key_b64").GetString()!;
        var composite = vec.GetProperty("signed_credential").GetRawText();
        // The refusal vector: a composite credential whose two signatures are
        // valid is refused in 4.0, with the ML-DSA-44 key or without it. One
        // proof object is an eddsa-jcs-2022 proof or it is refused.
        var now = vec.GetProperty("now").GetString()!;
        Assert.False(vec.GetProperty("expected").GetProperty("valid").GetBoolean());
        Assert.Equal("a proof uses an unsupported cryptosuite", vec.GetProperty("expected").GetProperty("reason").GetString());
        var withBoth = Parse(Vouch.VerifyWithKeys(composite, new VerifyOptions { PublicKeyB64 = ed, MldsaPublicKeyB64 = ml, Now = now }));
        Assert.False(withBoth.GetProperty("proofValid").GetBoolean());
        Assert.True(withBoth.GetProperty("timeValid").GetBoolean());
        Assert.False(withBoth.GetProperty("valid").GetBoolean());
        Assert.False(Parse(Vouch.VerifyWithKeys(composite, new VerifyOptions { PublicKeyB64 = ed, Now = now })).GetProperty("proofValid").GetBoolean());
        // The proof set calls read arrays only.
        Assert.Throws<VouchException>(() => Vouch.VerifyDual(composite, ed, ml));
        Assert.Throws<VouchException>(() => Vouch.VerifyProofSet(composite, ed, ml, null));

        var (seed, pub) = NewKey();
        var signed = Vouch.AttachProof(Cred, seed, "did:web:a#key-1", "2026-04-26T10:00:00Z");
        Assert.True(Parse(Vouch.VerifyWithKeys(signed, new VerifyOptions { PublicKeyB64 = pub, Now = now, RequirePostQuantum = false })).GetProperty("valid").GetBoolean());
        Assert.False(Parse(Vouch.VerifyWithKeys(signed, new VerifyOptions { PublicKeyB64 = pub, Now = now })).GetProperty("proofValid").GetBoolean());
        // A supplied ML-DSA key means post-quantum is required; it must be an ML-DSA key.
        Assert.False(Parse(Vouch.VerifyWithKeys(signed, new VerifyOptions { PublicKeyB64 = pub, MldsaPublicKeyB64 = ml, Now = now, RequirePostQuantum = false })).GetProperty("proofValid").GetBoolean());
        Assert.Throws<VouchException>(() => Vouch.VerifyWithKeys(signed, new VerifyOptions { PublicKeyB64 = pub, MldsaPublicKeyB64 = pub, Now = now }));
    }

    [Fact]
    public void Slhdsa128VectorCases()
    {
        var vec = Parse(File.ReadAllText("slhdsa128-vector.json"));
        Assert.Equal("slhdsa128-jcs-2024", vec.GetProperty("cryptosuite").GetString());
        var cases = vec.GetProperty("signatureCases");
        Assert.True(cases.GetArrayLength() >= 10);
        foreach (var c in cases.EnumerateArray())
        {
            var valid = Vouch.Slhdsa128Verify(
                c.GetProperty("publicKey_b64").GetString()!,
                c.GetProperty("message_b64").GetString()!,
                c.GetProperty("signature_b64").GetString()!);
            Assert.True(valid == c.GetProperty("valid").GetBoolean(), c.GetProperty("name").GetString());
        }

        // The saved key: its secret half makes its public half, and it signs.
        var keys = vec.GetProperty("keys");
        var secret = keys.GetProperty("secretKey_b64").GetString()!;
        var pub = keys.GetProperty("publicKey_b64").GetString()!;
        var made = Parse(Vouch.Slhdsa128PublicKey(secret));
        Assert.Equal(pub, made.GetProperty("publicKey").GetString());
        Assert.Equal(keys.GetProperty("publicKeyMultibase").GetString(), made.GetProperty("publicKeyMultibase").GetString());
        var message = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("a new message"));
        var signature = Vouch.Slhdsa128Sign(secret, message);
        Assert.Equal(7856, Convert.FromBase64String(signature).Length);
        Assert.True(Vouch.Slhdsa128Verify(pub, message, signature));
        Assert.False(Vouch.Slhdsa128Verify(pub, Convert.ToBase64String(new byte[] { 1 }), signature));
        Assert.NotEqual(signature, Vouch.Slhdsa128Sign(secret, message));
        // A secret key whose public half is another key's is refused.
        var spliced = Convert.FromBase64String(secret);
        Convert.FromBase64String(vec.GetProperty("otherKeys").GetProperty("publicKey_b64").GetString()!).CopyTo(spliced, 32);
        Assert.Throws<VouchException>(() => Vouch.Slhdsa128PublicKey(Convert.ToBase64String(spliced)));
        Assert.Throws<VouchException>(() => Vouch.Slhdsa128Sign(Convert.ToBase64String(spliced), message));

        // A fresh key pair.
        var fresh = Parse(Vouch.GenerateSlhdsa128());
        Assert.Equal(32, Convert.FromBase64String(fresh.GetProperty("publicKey").GetString()!).Length);
        Assert.Equal(64, Convert.FromBase64String(fresh.GetProperty("secretKey").GetString()!).Length);
        Assert.StartsWith("u", fresh.GetProperty("publicKeyMultibase").GetString());
        var freshSig = Vouch.Slhdsa128Sign(fresh.GetProperty("secretKey").GetString()!, message);
        Assert.True(Vouch.Slhdsa128Verify(fresh.GetProperty("publicKey").GetString()!, message, freshSig));
        Assert.False(Vouch.Slhdsa128Verify(pub, message, freshSig));
    }

    /// Who a proof speaks for (test-vectors/proof-set/issuer.json). Every
    /// signature in the file is a real one. A proof set verifies only when
    /// every proof in it names a key of the credential's issuer; the one-proof
    /// check answers for the signature and the key it is given.
    [Fact]
    public void AProofSetSpeaksForTheIssuerItNames()
    {
        var slh = Parse(File.ReadAllText("slhdsa128-vector.json"));
        var hybrid = Parse(File.ReadAllText("hybrid-vector.json"));
        var vec = Parse(File.ReadAllText("proof-set-issuer.json"));
        var ed = hybrid.GetProperty("ed25519").GetProperty("public_key_b64").GetString()!;
        var ml = hybrid.GetProperty("mldsa").GetProperty("public_key_b64").GetString()!;
        var slhKey = slh.GetProperty("keys").GetProperty("publicKey_b64").GetString()!;

        var cases = vec.GetProperty("cases").EnumerateArray().ToList();
        Assert.True(cases.Count >= 40);
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString()!;
            var credential = c.GetProperty("credential").GetRawText();
            var keys = c.GetProperty("keys").EnumerateArray().Select(k => k.GetString()).ToList();
            var got = Vouch.VerifyProofSet(credential, ed,
                keys.Contains("mldsa44-jcs-2024") ? ml : null,
                keys.Contains("slhdsa128-jcs-2024") ? slhKey : null);
            Assert.True(got == c.GetProperty("valid").GetBoolean(), name);
            Assert.True(Vouch.VerifyDual(credential, ed, ml) == c.GetProperty("dual").GetBoolean(), name + " (dual)");
        }
        var single = vec.GetProperty("singleCases").EnumerateArray().ToList();
        Assert.True(single.Count >= 6);
        foreach (var c in single)
        {
            Assert.True(Vouch.VerifyProof(c.GetProperty("credential").GetRawText(), ed) == c.GetProperty("valid").GetBoolean(),
                c.GetProperty("name").GetString());
        }
    }

    [Fact]
    public void ProofSetOfAllThreeSuites()
    {
        var slh = Parse(File.ReadAllText("slhdsa128-vector.json"));
        var hybrid = Parse(File.ReadAllText("hybrid-vector.json"));
        var vec = Parse(File.ReadAllText("proof-set-all-suites.json"));
        var credential = vec.GetProperty("credential").GetRawText();
        // The keys behind the vector's Multikeys: the Ed25519 key of its seed,
        // the ML-DSA-44 key of the hybrid vector, the SLH-DSA key of its own.
        var ed = hybrid.GetProperty("ed25519").GetProperty("public_key_b64").GetString()!;
        var ml = hybrid.GetProperty("mldsa").GetProperty("public_key_b64").GetString()!;
        var slhKey = slh.GetProperty("keys").GetProperty("publicKey_b64").GetString()!;
        var other = slh.GetProperty("otherKeys").GetProperty("publicKey_b64").GetString()!;

        Assert.True(Vouch.VerifyProofSet(credential, ed, ml, slhKey));
        // A post-quantum proof with no key to check it fails the set.
        Assert.False(Vouch.VerifyProofSet(credential, ed, ml, null));
        Assert.False(Vouch.VerifyProofSet(credential, ed, null, slhKey));
        Assert.False(Vouch.VerifyDual(credential, ed, ml));
        Assert.False(Vouch.VerifyProofSet(credential, ed, ml, other));

        // The full verifier takes the SLH-DSA key too. A set member with
        // no key is refused, and so is another key.
        var now = vec.GetProperty("now").GetString()!;
        Assert.Contains("\"valid\":true", Vouch.VerifyWithKeys(credential, new VerifyOptions { PublicKeyB64 = ed, MldsaPublicKeyB64 = ml, Slhdsa128PublicKeyB64 = slhKey, Now = now }));
        Assert.Contains("\"proofValid\":false", Vouch.VerifyWithKeys(credential, new VerifyOptions { PublicKeyB64 = ed, MldsaPublicKeyB64 = ml, Now = now }));
        Assert.Contains("\"proofValid\":false", Vouch.VerifyWithKeys(credential, new VerifyOptions { PublicKeyB64 = ed, MldsaPublicKeyB64 = ml, Slhdsa128PublicKeyB64 = other, Now = now }));
        Assert.Throws<VouchException>(() => Vouch.VerifyWithKeys(credential, new VerifyOptions { PublicKeyB64 = ed, MldsaPublicKeyB64 = ml, Slhdsa128PublicKeyB64 = ed + "AA", Now = now }));

        // Every case's credential, checked as a set with all three keys, agrees
        // with the vector wherever the verdict depends on the proofs alone.
        foreach (var c in vec.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var request = c.GetProperty("request");
            var cred = request.GetProperty("credential");
            if (cred.GetProperty("proof").ValueKind != JsonValueKind.Array) continue;
            bool got;
            try { got = Vouch.VerifyProofSet(cred.GetRawText(), ed, ml, slhKey); }
            catch (VouchException) { got = false; }
            var allKeys = request.TryGetProperty("slhdsa128PublicKey", out _) && request.TryGetProperty("mldsaPublicKey", out _);
            if (!allKeys) continue;
            var expect = c.GetProperty("expect");
            var reason = expect.TryGetProperty("reason", out var r) ? r.GetString() : null;
            // The set call checks signatures. Which suites a verifier requires,
            // and how many proofs of a suite a set may carry, are the full
            // verifier's rules, checked in its decision.
            if (expect.GetProperty("valid").GetBoolean()) Assert.True(got, name);
            else if (reason == "the signature does not verify") Assert.False(got, name);
            else if (reason == "the credential's proofs do not include a required cryptosuite") Assert.True(got, name);
        }

        // The set cases: an array that is not a proof set is refused, whatever
        // its good members say (a member of another suite, the composite
        // proof, no eddsa-jcs-2022 proof or two, two proofs of one suite).
        var own = vec.GetProperty("credential").GetProperty("proof").EnumerateArray()
            .ToDictionary(p => p.GetProperty("cryptosuite").GetString()!, p => p.GetRawText());
        var extra = vec.GetProperty("extraProofs");
        var setCases = vec.GetProperty("setCases").EnumerateArray().ToList();
        Assert.True(setCases.Count >= 20);
        foreach (var c in setCases)
        {
            var name = c.GetProperty("name").GetString()!;
            var members = c.GetProperty("members").EnumerateArray().Select(m => m.GetString()!)
                .Select(m => own.TryGetValue(m, out var p) ? p : extra.GetProperty(m).GetRawText());
            var parts = vec.GetProperty("credential").EnumerateObject()
                .Select(m => JsonSerializer.Serialize(m.Name) + ":" +
                    (m.Name == "proof" ? "[" + string.Join(",", members) + "]" : m.Value.GetRawText()));
            var candidate = "{" + string.Join(",", parts) + "}";
            var keys = c.GetProperty("keys").EnumerateArray().Select(k => k.GetString()).ToList();
            var got = Vouch.VerifyProofSet(candidate, ed,
                keys.Contains("mldsa44-jcs-2024") ? ml : null,
                keys.Contains("slhdsa128-jcs-2024") ? slhKey : null);
            Assert.True(got == c.GetProperty("valid").GetBoolean(), name);
            Assert.True(Vouch.VerifyDual(candidate, ed, ml) == c.GetProperty("dual").GetBoolean(), name + " (dual)");
        }
    }

    [Fact]
    public void CheckCredentialStatusRunsTheFullCheck()
    {
        var vec = Parse(File.ReadAllText("status-strict-vector.json"));
        foreach (var c in vec.GetProperty("credential_cases").EnumerateArray())
        {
            var r = Parse(Vouch.CheckCredentialStatus(
                c.GetProperty("credential").GetRawText(),
                c.GetProperty("statusLists").GetRawText(),
                null, null,
                vec.GetProperty("now").GetString()!,
                vec.GetProperty("clockSkewSeconds").GetInt64()));
            Assert.Equal(c.GetProperty("expected").GetString(), r.GetProperty("reason").GetString());
        }
        Assert.Equal("no_status",
            Parse(Vouch.CheckCredentialStatus(Cred, "{}", null, null, "2026-01-15T00:00:00Z", 0)).GetProperty("reason").GetString());
    }

    [Fact]
    public void ReplayKeyIsHex()
    {
        var k = Vouch.ReplayKey("did:web:a.example", "z3abc");
        Assert.Equal(64, k.Length);
        Assert.Matches("^[0-9a-f]{64}$", k);
        Assert.NotEqual(k, Vouch.ReplayKey("did:web:a.example", "z3abd"));
        Assert.Throws<VouchException>(() => Vouch.ReplayKey("", "z3abc"));
    }

    [Fact]
    public void DidWebvhMatchesEverySharedCase()
    {
        var vec = Parse(File.ReadAllText("did-webvh-vector.json"));
        var parseCases = vec.GetProperty("parse").EnumerateArray().ToList();
        foreach (var c in parseCases)
        {
            var got = Vouch.ParseDidWebvh(c.GetProperty("did").GetString()!);
            Assert.Equal(Vouch.Canonicalize(c.GetProperty("expected").GetRawText()), Vouch.Canonicalize(got));
        }
        var logCases = vec.GetProperty("logs").EnumerateArray().ToList();
        foreach (var c in logCases)
        {
            var request = new Dictionary<string, object?>
            {
                ["did"] = c.GetProperty("did").GetString(),
                ["now"] = c.GetProperty("now").GetString(),
                ["options"] = c.GetProperty("options"),
            };
            if (c.TryGetProperty("log_b64", out var b64))
            {
                request["logB64"] = b64.GetString();
            }
            else
            {
                request["log"] = c.GetProperty("log").GetString();
            }
            var got = Vouch.VerifyDidWebvhLog(JsonSerializer.Serialize(request));
            // The exact code, text and entry, or the document and metadata.
            Assert.Equal(Vouch.Canonicalize(c.GetProperty("expected").GetRawText()), Vouch.Canonicalize(got));
        }
        Assert.Equal(86, parseCases.Count);
        Assert.Equal(185, logCases.Count);
        // A malformed request is an exception, never a refusal.
        Assert.Throws<VouchException>(() => Vouch.VerifyDidWebvhLog("{\"did\":\"x\",\"log\":\"\",\"now\":\"bad\"}"));
        Assert.Throws<VouchException>(() => Vouch.VerifyWithDidWebvhLog("{}"));
        Assert.Throws<VouchException>(() => Vouch.VerifyCredentialRequest("{}"));
        // The log is refused before the form of seenVersionId is read, and
        // limits cannot be raised past their caps.
        var did = logCases[0].GetProperty("did").GetString();
        var early = Vouch.VerifyDidWebvhLog(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["did"] = did, ["log"] = "", ["now"] = "2026-11-30T00:00:00Z",
            ["options"] = new Dictionary<string, object?> { ["seenVersionId"] = "garbage" },
        }));
        Assert.Contains("the DID log is empty", early);
        Assert.Throws<VouchException>(() => Vouch.VerifyDidWebvhLog(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["did"] = did, ["log"] = "", ["now"] = "2026-11-30T00:00:00Z",
            ["options"] = new Dictionary<string, object?> { ["limits"] = new Dictionary<string, object?> { ["maxEntries"] = 1001 } },
        })));
    }

    [Fact]
    public void GrantDigestMatchesTheSharedVector()
    {
        var vec = Parse(File.ReadAllText("flat-delegation-vector.json"));
        var digests = vec.GetProperty("digests").EnumerateArray().ToList();
        Assert.True(digests.Count >= 4);
        foreach (var d in digests)
        {
            Assert.Equal(d.GetProperty("digest").GetString(), Vouch.GrantDigest(d.GetProperty("grant").GetRawText()));
        }
        // Only a JSON object has a digest.
        foreach (var bad in new[] { "[]", "\"grant\"", "null", "{\"a\":" })
        {
            Assert.Throws<VouchException>(() => Vouch.GrantDigest(bad));
        }
    }
}
