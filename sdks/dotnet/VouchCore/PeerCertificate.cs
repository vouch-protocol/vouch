using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>One question the certificate check asks: did this key sign these bytes?</summary>
/// <param name="Algorithm">"ecdsa-sha256", "ecdsa-sha384", "rsa-sha256", "rsa-sha384", "rsa-sha512",
/// "rsa-pss-sha256", "rsa-pss-sha384" or "rsa-pss-sha512". No other algorithm is ever asked about.</param>
/// <param name="PublicKey">The signer's key, a DER SubjectPublicKeyInfo.</param>
/// <param name="Message">What was signed.</param>
/// <param name="Signature">As the certificate holds it (ECDSA in DER).</param>
public sealed record SignatureCheck(string Algorithm, byte[] PublicKey, byte[] Message, byte[] Signature);

/// <summary>
/// Why a certificate names no workload. <see cref="Reason"/> is a fixed code, the same in
/// every SDK: "svid_unavailable", "svid_malformed", "svid_expired", "svid_not_yet_valid",
/// "svid_untrusted" or "trust_domain_not_accepted".
/// </summary>
public sealed class PeerCertificateException : Exception
{
    internal PeerCertificateException(string reason, string? detail = null)
        : base(detail is null ? reason : reason + ": " + detail)
    {
        Reason = reason;
        Detail = detail;
    }

    /// <summary>The fixed code.</summary>
    public string Reason { get; }

    /// <summary>More in plain words, when there is more to say: an algorithm or a key that is not accepted.</summary>
    public string? Detail { get; }
}

/// <summary>
/// Reads the caller's SPIFFE ID from the client certificate of its TLS connection, with the
/// same rules as the Python SDK: exactly one URI subject alternative name, a SPIFFE ID with a
/// path; no CA; inside its validity window; and a chain to an authority of the trust domain its
/// own ID names. The certificate comes from your TLS layer, which checked that the client holds
/// its key, never from a header. Give it to a guard as <see cref="GuardOptions.PeerCertificate"/>
/// and set <see cref="Call.PeerCertificate"/> on each call.
/// </summary>
public sealed class PeerCertificate
{
    private readonly (string Domain, string Pem)[] _bundles;
    private readonly Func<SignatureCheck, bool> _verify;
    private readonly object _lock = new();
    private readonly Dictionary<string, List<string>> _kept = new(StringComparer.Ordinal);
    private readonly HashSet<string> _told = new(StringComparer.Ordinal);

    /// <summary>
    /// <paramref name="bundles"/> holds, for each trust domain you accept, the PEM text of its
    /// certificate authorities. Accepted: ECDSA P-256 or P-384 with SHA-256 or SHA-384, and RSA of
    /// 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, -65 and -87 (checked in the core);
    /// anything else is refused by name.
    /// Signatures are checked with .NET's own cryptography; give <paramref name="verify"/> to check them yourself.
    /// </summary>
    /// <exception cref="VouchException">A bundle cannot be used.</exception>
    public PeerCertificate(IReadOnlyDictionary<string, string> bundles, Func<SignatureCheck, bool>? verify = null)
    {
        ArgumentNullException.ThrowIfNull(bundles);
        _bundles = bundles.Select(b => (b.Key, b.Value)).ToArray();
        _verify = verify ?? VerifyWithDotNet;
        GuardNative.GuardRules(GuardNative.Request("peerId", WriteBundles));
    }

    /// <summary>The SPIFFE ID. <paramref name="chain"/> is what the client showed, in DER (<c>X509Certificate2.RawData</c>), leaf first.</summary>
    /// <exception cref="PeerCertificateException">The certificate names no workload.</exception>
    public string Read(IReadOnlyList<byte[]> chain, DateTimeOffset? at = null)
    {
        ArgumentNullException.ThrowIfNull(chain);
        long now = (at ?? DateTimeOffset.UtcNow).ToUnixTimeMilliseconds();
        var answers = new List<(string Question, bool Yes)>();
        // One look at what was kept, for the whole read: every round asks the
        // same questions in the same order. The core reads the leaf's domain only.
        (string Domain, string[] Certs)[] kept;
        lock (_lock) kept = _kept.Select(k => (k.Key, k.Value.ToArray())).ToArray();
        // The search asks at most 64 signatures, twice over.
        for (int round = 0; round <= 128; round++)
        {
            JsonElement answer = GuardNative.Parse(GuardNative.GuardRules(GuardNative.Request("peerId", w =>
            {
                WriteBundles(w);
                w.WriteTexts("chain", chain.Select(c => Convert.ToBase64String(c ?? Array.Empty<byte>())));
                w.WriteNumber("nowMs", now);
                w.WriteStartObject("kept");
                foreach ((string domain, string[] certs) in kept) w.WriteTexts(domain, certs);
                w.WriteEndObject();
                w.WriteStartArray("answers");
                foreach ((string question, bool yes) in answers)
                {
                    w.WriteStartObject();
                    w.WriteString("question", question);
                    w.WriteBoolean("yes", yes);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            })));
            if (answer.Text("next") == "verify")
            {
                // Each answer names the question it answers.
                answers.Add((answer.Text("question") ?? "", Ask(answer)));
                continue;
            }
            string id = answer.Text("spiffeId")
                ?? throw new PeerCertificateException(answer.Text("reason") ?? "svid_untrusted", answer.Text("detail"));
            Keep(id, answer.GetProperty("kept"));
            return id;
        }
        throw new PeerCertificateException("svid_untrusted");
    }

    /// <summary>
    /// <see cref="Read"/>, but null on any refusal, said once on standard error for each
    /// reason. Only the first one of a reason says its detail too: a detail can quote what
    /// the client sent, so it is never what counts as the same thing.
    /// </summary>
    public string? ReadOrNull(IReadOnlyList<byte[]> chain, DateTimeOffset? at = null)
    {
        string reason;
        string why;
        try
        {
            return Read(chain, at);
        }
        catch (PeerCertificateException e)
        {
            reason = e.Reason;
            why = e.Message;
        }
        catch (Exception)
        {
            reason = why = "svid_malformed";
        }
        lock (_lock)
        {
            if (_told.Add(reason))
                Console.Error.WriteLine($"Vouch Protocol: a call's client certificate names no workload this server accepts ({why})");
        }
        return null;
    }

    private void WriteBundles(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("bundles");
        foreach ((string domain, string pem) in _bundles) writer.WriteText(domain, pem);
        writer.WriteEndObject();
    }

    private bool Ask(JsonElement question)
    {
        try
        {
            byte[] Bytes(string name) => Convert.FromBase64String(question.GetProperty(name).GetString()!);
            return _verify(new SignatureCheck(question.GetProperty("algorithm").GetString()!,
                Bytes("publicKey"), Bytes("message"), Bytes("signature")));
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool VerifyWithDotNet(SignatureCheck check)
    {
        HashAlgorithmName hash = check.Algorithm[(check.Algorithm.LastIndexOf('-') + 1)..] switch
        {
            "sha256" => HashAlgorithmName.SHA256,
            "sha384" => HashAlgorithmName.SHA384,
            "sha512" => HashAlgorithmName.SHA512,
            _ => throw new CryptographicException("unknown hash"),
        };
        if (check.Algorithm.StartsWith("ecdsa-", StringComparison.Ordinal))
        {
            using ECDsa ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(check.PublicKey, out _);
            return ec.VerifyData(check.Message, check.Signature, hash, DSASignatureFormat.Rfc3279DerSequence);
        }
        using RSA rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(check.PublicKey, out _);
        RSASignaturePadding padding = check.Algorithm.StartsWith("rsa-pss-", StringComparison.Ordinal)
            ? RSASignaturePadding.Pss
            : RSASignaturePadding.Pkcs1;
        return rsa.VerifyData(check.Message, check.Signature, hash, padding);
    }

    // Remember the certificates that signed a leaf: a resumed TLS session shows the leaf alone.
    // Each is checked again whenever it is used.
    private void Keep(string id, JsonElement between)
    {
        string domain = id.Split('/')[2];
        lock (_lock)
        {
            if (!_kept.TryGetValue(domain, out List<string>? list)) _kept[domain] = list = new List<string>();
            foreach (JsonElement one in between.EnumerateArray())
            {
                string cert = one.GetString()!;
                if (!list.Contains(cert)) list.Add(cert);
            }
            if (list.Count > 32) list.RemoveRange(0, list.Count - 32);
        }
    }
}
