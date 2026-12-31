using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;

namespace VouchProtocol.Core;

/// <summary>
/// The limit rules of the core (budgets, pacing, reputation, governor), the loop
/// that runs a rule over an <see cref="ILimitStore"/>, and the signing they
/// share. The core holds every rule and every reason.
/// </summary>
internal static class LimitRules
{
    /// <summary>How many times a swap may say false before the limit answers that it is busy.</summary>
    internal const int MaxSwaps = 20;

    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern IntPtr vouch_limits_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    private static string Take(IntPtr result, IntPtr err)
    {
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : (Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result) ?? "";
        vouch_string_free(result);
        return text;
    }

    private static readonly JsonDocumentOptions Deep = new() { MaxDepth = 256 };

    /// <summary>One rule. An error of the core is thrown, which means refuse.</summary>
    internal static JsonObject Ask(JsonObject request)
    {
        Check(request);
        string? name = request["fn"] is JsonValue fn && fn.TryGetValue(out string? said) ? said : null;
        bool noted = name?.StartsWith("pacing.", StringComparison.Ordinal) == true;
        // The answer then says what a check left open, for standard error.
        if (noted) request["fn"] = "noted." + name;
        string text = request.ToJsonString(TrustNative.Writing);
        if (noted) request["fn"] = name;
        string answer = Take(vouch_limits_rules(text, out IntPtr err), err);
        JsonObject read = JsonNode.Parse(answer, documentOptions: Deep) as JsonObject ?? throw NoStep();
        if (noted && read["notes"] is JsonArray lines)
        {
            foreach (JsonNode? line in lines) Console.Error.WriteLine((string?)line);
            read.Remove("notes");
        }
        return read;
    }

    /// <summary>A request without its null members.</summary>
    internal static JsonObject Request(params (string Name, JsonNode? Value)[] members)
    {
        var request = new JsonObject();
        foreach ((string name, JsonNode? value) in members)
            if (value is not null) request[name] = value;
        return request;
    }

    // JSON writers put another character in the place of half a character pair. Refuse it instead.
    internal static void Check(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject members:
                foreach (var member in members)
                {
                    Whole(member.Key);
                    Check(member.Value);
                }
                break;
            case JsonArray items:
                foreach (JsonNode? item in items) Check(item);
                break;
            case JsonValue value when value.TryGetValue(out string? text):
                Whole(text);
                break;
        }
    }

    private static void Whole(string text)
    {
        try
        {
            GuardNative.Utf8.GetByteCount(text);
        }
        catch (EncoderFallbackException)
        {
            throw new VouchException("text is not valid Unicode, so it is refused");
        }
    }

    // -- JSON given as text ------------------------------------------------------

    /// <summary>One JSON value given as text, read strictly. Numbers keep the digits they were written with.</summary>
    internal static JsonNode Value(string text, string name)
        => TrustNative.Read(text) ?? throw new ArgumentException(name + " is not JSON");

    internal static JsonObject Object(string? text, string name)
        => (text is null ? null : Value(text, name)) as JsonObject ?? throw new ArgumentException(name + " is not a JSON object");

    internal static JsonObject? MaybeObject(string? text, string name) => text is null ? null : Object(text, name);

    internal static JsonArray Array(string text, string name)
        => Value(text, name) as JsonArray ?? throw new ArgumentException(name + " is not a JSON array");

    internal static JsonArray Objects(IEnumerable<string> texts, string name)
        => new(texts.Select(t => (JsonNode?)Object(t, name)).ToArray());

    internal static JsonArray Texts(IEnumerable<string> texts) => new(texts.Select(t => (JsonNode?)JsonValue.Create(t)).ToArray());

    internal static JsonObject Map(IEnumerable<KeyValuePair<string, string>> map)
    {
        var o = new JsonObject();
        foreach (var one in map) o[one.Key] = one.Value;
        return o;
    }

    internal static JsonObject Numbers(IEnumerable<KeyValuePair<string, double>> map)
    {
        var o = new JsonObject();
        foreach (var one in map) o[one.Key] = Finite(one.Value, one.Key);
        return o;
    }

    internal static JsonNode Finite(double number, string name)
        => double.IsFinite(number) ? JsonValue.Create(number)! : throw new ArgumentException(name + " must be a finite number");

    internal static JsonNode? Finite(double? number, string name) => number is double n ? Finite(n, name) : null;

    internal static string? Json(JsonNode? node) => node?.ToJsonString(TrustNative.Writing);

    // -- reading answers ---------------------------------------------------------

    internal static InvalidOperationException NoStep() => new("the core gave no answer this SDK knows");

    internal static string Text(JsonNode? node)
        => node is JsonValue v && v.TryGetValue(out string? text) ? text : throw NoStep();

    internal static string? MaybeText(JsonNode? node) => node is null ? null : Text(node);

    /// <summary>The text a member holds, or null when it holds something else or is not there.</summary>
    internal static string? TextIfAny(JsonNode? node) => node is JsonValue v && v.TryGetValue(out string? text) ? text : null;

    internal static bool Bool(JsonNode? node)
        => node is JsonValue v && v.TryGetValue(out bool yes) ? yes : throw NoStep();

    internal static bool Yes(JsonNode? node) => node is JsonValue v && v.TryGetValue(out bool yes) && yes;

    internal static double Number(JsonNode? node)
        => node is JsonValue v && v.GetValueKind() == JsonValueKind.Number
            ? double.Parse(v.ToJsonString(), CultureInfo.InvariantCulture)
            : throw NoStep();

    // Read from the digits, so a count or an epoch past 2^53 stays exact and 1.5 is no answer.
    internal static long Whole(JsonNode? node)
        => node is JsonValue v && v.GetValueKind() == JsonValueKind.Number
            && long.TryParse(v.ToJsonString(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long whole)
            ? whole
            : throw NoStep();

    internal static JsonObject Obj(JsonNode? node) => node as JsonObject ?? throw NoStep();

    internal static IReadOnlyList<string> Strings(JsonNode? node)
        => (node as JsonArray ?? throw NoStep()).Select(Text).ToList().AsReadOnly();

    internal static IReadOnlyList<string> Reasons(JsonObject answer) => Strings(answer["reasons"]);

    /// <summary>A yes comes only from the core's own "allowed": true.</summary>
    internal static bool Allowed(JsonObject answer) => Yes(answer["allowed"]);

    internal static JsonElement? Element(JsonNode? node)
    {
        if (node is null) return null;
        using var document = JsonDocument.Parse(node.ToJsonString(TrustNative.Writing), Deep);
        return document.RootElement.Clone();
    }

    internal static JsonObject MustAllow(JsonObject answer)
    {
        if (!Allowed(answer)) throw new LimitRefusedException(Reasons(answer));
        return answer;
    }

    // -- the store loop ----------------------------------------------------------

    internal static ILimitStore StoreOrShared(ILimitStore? store) => store ?? MemoryLimitStore.Shared;

    /// <summary>What the store holds, as the request's "stored" member, or null when it could not say.</summary>
    internal static JsonObject? ReadStored(ILimitStore store, string key)
    {
        try
        {
            return new JsonObject { [key] = store.Read(key) };
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>True, false, or null when the store could not say or the step does not say what to write.</summary>
    internal static bool? Swap(ILimitStore store, JsonObject step)
    {
        try
        {
            string? until = MaybeText(step["keepUntil"]);
            DateTimeOffset? keepUntil = until is null ? null
                : DateTimeOffset.Parse(until, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
            return store.Swap(Text(step["key"]), MaybeText(step["old"]), Text(step["new"]), keepUntil);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>A short random wait after another writer got there first.</summary>
    internal static void StepAside(int turn) => Thread.Sleep(Random.Shared.Next(1 + Math.Min(20, turn * 2)));

    /// <summary>
    /// Run a rule that keeps a record and give its finished answer. A store that
    /// cannot answer gets the refusal the core made ready. The request holds its
    /// own "now", so every round sees the same time.
    /// </summary>
    internal static JsonObject Run(ILimitStore store, JsonObject request)
    {
        var asked = (JsonObject)request.DeepClone();
        int swaps = 0;
        while (true)
        {
            JsonObject step = Ask(asked);
            string? next = MaybeText(step["next"]);
            if (next == "done") return Obj(step["answer"]);
            if (next == "read" && !asked.ContainsKey("stored"))
            {
                JsonObject? stored = ReadStored(store, Text(step["key"]));
                if (stored is null) return Obj(step["ifFailed"]);
                asked["stored"] = stored;
            }
            else if (next == "swap")
            {
                bool? wrote = Swap(store, step);
                if (wrote is null) return Obj(step["ifFailed"]);
                if (wrote == true) return Obj(step["ifSwapped"]);
                if (++swaps >= MaxSwaps) return Obj(step["ifBusy"]);
                asked.Remove("stored");
                StepAside(swaps);
            }
            else
            {
                throw NoStep();
            }
        }
    }

    // -- times, amounts and signing ----------------------------------------------

    internal static string Time(DateTimeOffset at)
        => at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFF'Z'", CultureInfo.InvariantCulture);

    internal static string Now(DateTimeOffset? at) => Time(at ?? DateTimeOffset.UtcNow);

    internal static string? Amount(decimal? amount) => amount?.ToString(CultureInfo.InvariantCulture);

    private static string Signature(AgentIdentity signer, JsonNode? signingInput)
        => Convert.ToBase64String(signer.SignBytes(Convert.FromBase64String(Text(signingInput))));

    /// <summary>The document with the signer's eddsa-jcs-2022 proof, made by the proof rules.</summary>
    internal static JsonObject WithProof(AgentIdentity signer, JsonObject document, DateTimeOffset now)
    {
        JsonObject prepared = Proof(new JsonObject
        {
            ["op"] = "prepare",
            ["document"] = document.DeepClone(),
            ["verificationMethod"] = AgentIdentity.SignerMethod(signer.Did),
            ["created"] = AgentIdentity.Iso(now),
        });
        JsonObject attached = Proof(new JsonObject
        {
            ["op"] = "attach",
            ["proof"] = prepared["proof"]?.DeepClone(),
            ["signature"] = Signature(signer, prepared["signingInput"]),
        });
        var signed = (JsonObject)document.DeepClone();
        signed["proof"] = attached["proof"]?.DeepClone() ?? throw NoStep();
        return signed;
    }

    /// <summary>
    /// The document with the Ed25519 proof of the signer, and its ML-DSA proof too when
    /// <paramref name="postQuantum"/> is true. A signer with no ML-DSA key is refused then.
    /// </summary>
    internal static JsonObject WithProofs(AgentIdentity signer, JsonObject document, DateTimeOffset now, bool postQuantum)
    {
        if (!postQuantum) return WithProof(signer, document, now);
        if (signer.MldsaSecretKeyB64 is not string secret || signer.MldsaPublicKeyB64 is not string mldsaPublic)
            throw new VouchException(signer.Did + " holds no post-quantum key, so it cannot sign with one. "
                + "Give it an ML-DSA key, or sign with postQuantum: false");
        JsonObject prepared = Proof(new JsonObject
        {
            ["op"] = "prepare",
            ["document"] = document.DeepClone(),
            ["verificationMethod"] = AgentIdentity.SignerMethod(signer.Did),
            ["created"] = AgentIdentity.Iso(now),
        });
        var credential = (JsonObject)document.DeepClone();
        credential["proof"] = prepared["proof"]?.DeepClone() ?? throw NoStep();
        var request = new JsonObject
        {
            ["credential"] = credential,
            ["publicKey"] = signer.PublicKeyB64,
            ["signature"] = Signature(signer, prepared["signingInput"]),
            ["mldsaSecretKey"] = secret,
            ["mldsaPublicKey"] = mldsaPublic,
        };
        Check(request);
        return Object(VouchRobotics.Call("finish", Json(request)!), "credential");
    }

    internal static JsonObject Proof(JsonObject request)
    {
        Check(request);
        return TrustNative.Ask(TrustNative.Proof, request, m => new VouchException(m));
    }

    /// <summary>The credential of a rule that answered "prepared" and "signingInput".</summary>
    internal static JsonObject Attach(AgentIdentity signer, JsonObject step) => Attach(signer, step, false);

    /// <summary>
    /// <see cref="Attach(AgentIdentity, JsonObject)"/>, and with <paramref name="withMldsa"/>
    /// the signer's ML-DSA proof beside the Ed25519 one when it holds an ML-DSA key: the
    /// governor's records, checked under the default rule that both proofs are there.
    /// </summary>
    internal static JsonObject Attach(AgentIdentity signer, JsonObject step, bool withMldsa)
    {
        var request = new JsonObject
        {
            ["fn"] = "attach",
            ["prepared"] = step["prepared"]?.DeepClone(),
            ["publicKey"] = signer.PublicKeyB64,
            ["signature"] = Signature(signer, step["signingInput"]),
        };
        if (withMldsa && signer.MldsaSecretKeyB64 is string secret && signer.MldsaPublicKeyB64 is string mldsaPublic)
        {
            request["mldsaSecretKey"] = secret;
            request["mldsaPublicKey"] = mldsaPublic;
        }
        JsonObject answer = AgentIdentity.IdentityRule(request);
        return Obj(answer["credential"]?.DeepClone());
    }
}

public partial class AgentIdentity
{
    internal static JsonObject IdentityRule(JsonObject request) => Rules(request);
}
