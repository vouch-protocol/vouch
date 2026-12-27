using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>A new did:webvh DID and the log to host for it.</summary>
/// <param name="Did">The new DID.</param>
/// <param name="Log">The <c>did.jsonl</c> text: one entry and a newline.</param>
/// <param name="Url">Where to host the log, over HTTPS.</param>
public sealed record DidWebvhLog(string Did, string Log, string Url);

/// <summary>Making a did:webvh DID (DIF did:webvh v1.0).</summary>
public static class DidWebvh
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern IntPtr vouch_create_did_webvh_log([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    /// <summary>
    /// Create a new did:webvh DID for the Ed25519 key of a 32-byte
    /// <paramref name="seed"/>, with its log. The log has one entry, signed
    /// with the key, that lists the key under authentication and
    /// assertionMethod. <paramref name="domain"/> is <c>example.com</c> or
    /// <c>example.com:8443</c>. Without a <paramref name="path"/> the log goes
    /// under <c>/.well-known/</c>. <paramref name="now"/> is the entry's time,
    /// in whole seconds. The same key, domain, path and time always give the
    /// same DID and the same log. Host <see cref="DidWebvhLog.Log"/> at
    /// <see cref="DidWebvhLog.Url"/>.
    /// </summary>
    /// <exception cref="VouchException">The domain or path breaks a did:webvh rule (the message starts with the code, such as <c>invalidDid</c>), or the seed is not 32 bytes.</exception>
    public static DidWebvhLog CreateLog(byte[] seed, string domain, IEnumerable<string>? path = null, DateTimeOffset? now = null)
    {
        if (seed is null || seed.Length != 32) throw new VouchException("the key is not a usable Ed25519 key");
        JsonArray? segments = null;
        if (path is not null)
        {
            segments = new JsonArray();
            foreach (string segment in path) segments.Add(segment);
        }
        var request = new JsonObject
        {
            ["seed"] = Convert.ToBase64String(seed),
            ["domain"] = domain,
            ["path"] = segments,
            ["now"] = AgentIdentity.Iso(now ?? DateTimeOffset.UtcNow),
        };
        IntPtr result = vouch_create_did_webvh_log(request.ToJsonString(), out IntPtr err);
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : (Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result)!;
        vouch_string_free(result);
        var answer = (JsonObject)JsonNode.Parse(text)!;
        if (answer["error"] is JsonObject error)
            throw new VouchException($"{error["code"]!.GetValue<string>()}: {error["text"]!.GetValue<string>()}");
        return new DidWebvhLog(answer["did"]!.GetValue<string>(), answer["log"]!.GetValue<string>(),
            answer["url"]!.GetValue<string>());
    }

    /// <summary>
    /// <see cref="CreateLog(byte[], string, IEnumerable{string}?, DateTimeOffset?)"/>
    /// with the key of <paramref name="identity"/>. Its own DID is not used:
    /// the did:webvh DID is a new one for the same key.
    /// </summary>
    /// <exception cref="VouchException">The identity's key is held elsewhere, so it cannot sign here.</exception>
    public static DidWebvhLog CreateLog(AgentIdentity identity, string domain, IEnumerable<string>? path = null, DateTimeOffset? now = null)
    {
        if (identity is null) throw new VouchException("CreateLog needs an identity");
        if (identity.KeyHeldElsewhere)
            throw new VouchException($"the key of {identity.Did} is held elsewhere, so it cannot sign a did:webvh log here");
        byte[] seed = Convert.FromBase64String(identity.SeedB64);
        try
        {
            return CreateLog(seed, domain, path, now);
        }
        finally
        {
            Array.Clear(seed);
        }
    }
}
