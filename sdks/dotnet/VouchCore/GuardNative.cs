using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

[assembly: InternalsVisibleTo("VouchCore.Tests")]

namespace VouchProtocol.Core;

/// <summary>
/// One of the core's two rule entry points: a request as UTF-8 JSON that ends with
/// a zero byte, to the answer as JSON text. It throws when there is no answer.
/// </summary>
internal delegate string CoreRules(byte[] request);

/// <summary>The policy and guard entry points of the native library, and how a request for them is written.</summary>
internal static class GuardNative
{
    private const string Lib = "vouch_core_uniffi";

    /// <summary>UTF-8 that refuses half a character, where the default writes another one in its place.</summary>
    internal static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly JsonWriterOptions WriterOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    [DllImport(Lib)] private static extern IntPtr vouch_policy_rules(byte[] requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_guard_rules(byte[] requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_revoked_list_file(byte[] requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_guard_audit(byte[] requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robot_tools_rules(byte[] requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    internal static string PolicyRules(byte[] request)
    {
        try { return Take(vouch_policy_rules(request, out IntPtr err), err); }
        catch (EntryPointNotFoundException) { throw TooOld(); }
    }

    internal static string GuardRules(byte[] request)
    {
        try { return Take(vouch_guard_rules(request, out IntPtr err), err); }
        catch (EntryPointNotFoundException) { throw TooOld(); }
    }

    /// <summary>The core's writer of a server's revoked list (Guard.Revoke, Unrevoke and Revoked).</summary>
    internal static string RevokedListFile(byte[] request)
    {
        try { return Take(vouch_revoked_list_file(request, out IntPtr err), err); }
        catch (EntryPointNotFoundException)
        {
            throw new VouchException("the native library is older than this package and cannot change a revoked list: use the one that comes with the package");
        }
    }

    /// <summary>The core's audit trail of a guard: where it is, and the writer of one entry for each decision.</summary>
    internal static string GuardAudit(byte[] request)
    {
        try { return Take(vouch_guard_audit(request, out IntPtr err), err); }
        catch (EntryPointNotFoundException)
        {
            throw new VouchException("the native library is older than this package and cannot record decisions: use the one that comes with the package");
        }
    }

    /// <summary>
    /// The robot tools rules on a request that holds a seed: UTF-8 JSON with
    /// one zero byte, at its end (VouchRules.RobotToolRulesSigned writes it
    /// and wipes it after the call).
    /// </summary>
    internal static string RobotToolRules(byte[] request) => Take(vouch_robot_tools_rules(request, out IntPtr err), err);

    private static VouchException TooOld()
        => new("the native library is older than this package and has no guard: use the one that comes with the package");

    private static string Take(IntPtr result, IntPtr err)
    {
        try
        {
            if (result != IntPtr.Zero) return Marshal.PtrToStringUTF8(result) ?? "";
            throw new VouchException(Marshal.PtrToStringUTF8(err) ?? "the native library gave no answer");
        }
        finally
        {
            if (result != IntPtr.Zero) vouch_string_free(result);
            if (err != IntPtr.Zero) vouch_string_free(err);
        }
    }

    /// <summary>A request: a JSON object as UTF-8 text with one zero byte, at its end.</summary>
    internal static byte[] Request(string rule, Action<Utf8JsonWriter> members)
    {
        var text = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(text, WriterOptions))
        {
            writer.WriteStartObject();
            writer.WriteString("fn", rule);
            members(writer);
            writer.WriteEndObject();
        }
        // The library reads up to the first zero byte, so there is only the last one.
        if (text.WrittenSpan.IndexOf((byte)0) >= 0) throw new ArgumentException("the request holds a zero byte");
        var request = new byte[text.WrittenCount + 1];
        text.WrittenSpan.CopyTo(request);
        return request;
    }

    /// <summary>Write text as it is, or null. Half a character is refused: the core would read another text.</summary>
    internal static void WriteText(this Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name);
        else writer.WriteString(name, Utf8.GetBytes(value));
    }

    internal static void WriteTexts(this Utf8JsonWriter writer, string name, IEnumerable<string> values)
    {
        writer.WriteStartArray(name);
        foreach (string value in values) writer.WriteStringValue(Utf8.GetBytes(value));
        writer.WriteEndArray();
    }

    /// <summary>Write a value that is JSON already. Text that is not exactly one JSON value is refused.</summary>
    internal static void WriteJson(this Utf8JsonWriter writer, string name, string json)
    {
        writer.WritePropertyName(name);
        writer.WriteRawValue(Utf8.GetBytes(json));
    }

    internal static JsonElement Parse(string answer)
    {
        // An answer holds the credential, which may nest 64 levels itself.
        using JsonDocument document = JsonDocument.Parse(answer, new JsonDocumentOptions { MaxDepth = 256 });
        JsonElement root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new JsonException("the answer is not an object");
        return root.Clone();
    }

    /// <summary>A member of an answer as text, or null when it is missing or something else.</summary>
    internal static string? Text(this JsonElement answer, string name)
        => answer.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>The errors an answer lists. An answer without the list is an error of its own.</summary>
    internal static List<string> Errors(this JsonElement answer)
    {
        var errors = new List<string>();
        foreach (JsonElement error in answer.GetProperty("errors").EnumerateArray())
            errors.Add(error.GetString() ?? "the policy cannot be used");
        return errors;
    }

    /// <summary>Text that is safe in one line of a log.</summary>
    internal static string OneLine(string? text, int limit = 160)
    {
        if (string.IsNullOrEmpty(text)) return "-";
        var line = new StringBuilder();
        foreach (char c in text.Length <= limit ? text : text[..(limit - 3)] + "...")
        {
            bool shown = char.GetUnicodeCategory(c) is not (UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.Surrogate or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator);
            line.Append(shown ? c : '?');
        }
        return line.ToString();
    }
}
