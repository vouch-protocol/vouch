using System;
using System.Collections.Generic;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>What a call to revoke, or to let in again, came to (new in 4.5.0).</summary>
/// <param name="Stopped">The agent's DID, or the grant ("the grant from A to B").</param>
/// <param name="Path">The revoked list. Null when nothing had to be done: a grant that ended already.</param>
/// <param name="Changed">Whether the list now differs.</param>
/// <param name="Undo">The call that undoes this one. Null when nothing was done.</param>
/// <param name="Message">What the terminal says.</param>
/// <param name="Entry">The list's entry for it.</param>
public sealed record RevokeResult(
    string Stopped, string? Path, bool Changed, string? Undo, string Message, IReadOnlyDictionary<string, string> Entry)
{
    /// <summary>What the terminal says.</summary>
    public override string ToString() => Message;
}

/// <summary>
/// Stopping an agent, or one grant, at this server from a script that has no guard,
/// and letting it in again (new in 4.5.0). A guard does the same with
/// <see cref="Guard.Revoke"/>, <see cref="Guard.Unrevoke"/> and <see cref="Guard.Revoked"/>.
/// </summary>
/// <remarks>
/// The change goes to the server's revoked list (vouch-revoked.json next to the policy,
/// or what checks.revokedList names), with the same locks as the terminal command
/// "vouch revoke". Every guard reads the list again for each call, so a change counts
/// from the next call on, in every process. Status-list slots, which the computer that
/// gave a grant publishes, stay with "vouch revoke" on that computer.
/// </remarks>
/// <example>
/// <code>
/// RevokeResult done = Revoking.Revoke("did:key:z6Mk...", "vouch-policy.json");
/// Console.WriteLine(done.Message);
/// Revoking.Unrevoke("did:key:z6Mk...", "vouch-policy.json");
/// </code>
/// </example>
public static class Revoking
{
    private static readonly JavaScriptEncoder Plain = JavaScriptEncoder.UnsafeRelaxedJsonEscaping;

    /// <summary>Stop an agent, or one grant, at the server of the policy in <paramref name="policyFile"/>.</summary>
    /// <param name="what">The agent's DID, a grant's JSON text, or the path of its file.</param>
    /// <param name="policyFile">The server's policy file.</param>
    /// <exception cref="PolicyException">What names no agent or grant, or the list cannot be changed. The list is then as it was.</exception>
    public static RevokeResult Revoke(string what, string policyFile) => Script("revoke", what, policyFile);

    /// <summary>Let an agent or a grant in again. Something that is not on the list is no error: Changed is false.</summary>
    /// <param name="what">What <see cref="Revoke"/> was given, or the grant's digest that <see cref="Revoked"/> shows.</param>
    /// <param name="policyFile">The server's policy file.</param>
    /// <exception cref="PolicyException">The list cannot be changed. It is then as it was.</exception>
    public static RevokeResult Unrevoke(string what, string policyFile) => Script("unrevoke", what, policyFile);

    /// <summary>What the server of the policy has revoked: one entry for each agent ("did") or grant ("grant").</summary>
    /// <param name="policyFile">The server's policy file.</param>
    /// <exception cref="PolicyException">The list cannot be read.</exception>
    public static IReadOnlyList<IReadOnlyDictionary<string, string>> Revoked(string policyFile)
        => List(PolicyFileOf(policyFile, "Revoking.Revoked(\"vouch-policy.json\")"), null);

    private static RevokeResult Script(string fn, string what, string policyFile)
    {
        string policy = PolicyFileOf(policyFile, "Revoking." + (fn == "revoke" ? "Revoke" : "Unrevoke") + "(what, \"vouch-policy.json\")");
        string more = ", \"" + JsonEncodedText.Encode(policy, Plain).Value + "\")";
        return Change(fn, policy, null, what, "Revoking.Unrevoke({}" + more, "Revoking.Revoke({}" + more);
    }

    private static string PolicyFileOf(string policyFile, string example)
    {
        ArgumentNullException.ThrowIfNull(policyFile);
        if (policyFile.Trim().Length == 0) throw new PolicyException("give the policy file, such as " + example);
        return policyFile;
    }

    /// <summary>Revoke or let in again, at the list <paramref name="policy"/> or <paramref name="list"/> names. With neither, the policy is in memory.</summary>
    internal static RevokeResult Change(string fn, string? policy, string? list, string what, string undoCall, string redoCall)
    {
        ArgumentNullException.ThrowIfNull(what);
        JsonElement? grant = GrantText(what);
        JsonElement answer = Ask(fn, w =>
        {
            w.WriteText("policy", policy);
            w.WriteText("list", list);
            if (grant is JsonElement value)
            {
                w.WritePropertyName("what");
                value.WriteTo(w);
            }
            else
            {
                w.WriteText("what", what);
            }
            w.WriteText("undoCall", undoCall);
            w.WriteText("redoCall", redoCall);
        });
        try
        {
            return new RevokeResult(
                answer.Text("stopped") ?? "", answer.Text("path"), answer.GetProperty("changed").GetBoolean(), answer.Text("undo"),
                answer.Text("message") ?? "", Entry(answer.GetProperty("entry")));
        }
        catch (Exception e) when (e is KeyNotFoundException or InvalidOperationException)
        {
            throw new PolicyException("the core gave no usable answer about the revoked list");
        }
    }

    /// <summary>The entries of the list <paramref name="policy"/> or <paramref name="list"/> names.</summary>
    internal static IReadOnlyList<IReadOnlyDictionary<string, string>> List(string? policy, string? list)
    {
        JsonElement answer = Ask("revoked", w =>
        {
            w.WriteText("policy", policy);
            w.WriteText("list", list);
        });
        var entries = new List<IReadOnlyDictionary<string, string>>();
        try
        {
            foreach (JsonElement entry in answer.GetProperty("entries").EnumerateArray()) entries.Add(Entry(entry));
        }
        catch (Exception e) when (e is KeyNotFoundException or InvalidOperationException)
        {
            throw new PolicyException("the core gave no usable answer about the revoked list");
        }
        return entries;
    }

    /// <summary>A grant's JSON text (it starts with { or [), read as JSON. Anything else is sent as text.</summary>
    private static JsonElement? GrantText(string what)
    {
        string trimmed = what.TrimStart();
        if (!trimmed.StartsWith('{') && !trimmed.StartsWith('[')) return null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(what, new JsonDocumentOptions { MaxDepth = 128 });
            return document.RootElement.Clone();
        }
        catch (JsonException e)
        {
            throw new PolicyException("that grant is not JSON (" + e.Message + ")");
        }
    }

    /// <summary>One question to the core's writer. A refusal is a <see cref="PolicyException"/> with the core's words.</summary>
    private static JsonElement Ask(string fn, Action<Utf8JsonWriter> members)
    {
        JsonElement answer;
        try
        {
            answer = GuardNative.Parse(GuardNative.RevokedListFile(GuardNative.Request(fn, members)));
        }
        catch (JsonException)
        {
            throw new PolicyException("the core gave no usable answer about the revoked list");
        }
        if (answer.Text("error") is string problem) throw new PolicyException(problem);
        return answer;
    }

    private static IReadOnlyDictionary<string, string> Entry(JsonElement entry)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (JsonProperty member in entry.EnumerateObject())
        {
            if (member.Value.ValueKind == JsonValueKind.String) fields[member.Name] = member.Value.GetString() ?? "";
            else if (member.Value.ValueKind != JsonValueKind.Null) fields[member.Name] = member.Value.GetRawText();
        }
        return fields;
    }
}
