using System;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>
/// Where a <see cref="Guard"/> records each decision, set in code (new in 5.0.0). It wins
/// over the policy's <c>"audit"</c>.
/// <para>
/// By default a guard writes one entry for each decision, allowed or refused, to
/// <c>vouch-audit.jsonl</c> next to the policy file (the working directory for rules
/// written in code), before its answer goes back. An entry never holds the call's
/// arguments or a secret. Read it with <c>vouch history &lt;DID&gt;</c>.
/// </para>
/// </summary>
/// <example>
/// <code>
/// new Guard(policy, new GuardOptions { Audit = Audit.Off });
/// new Guard(policy, new GuardOptions { Audit = Audit.File("logs/audit.jsonl", required: true) });
/// </code>
/// </example>
public sealed class Audit
{
    private readonly bool _off;
    private readonly string? _file;
    private readonly bool _required;

    private Audit(bool off, string? file, bool required)
    {
        _off = off;
        _file = file;
        _required = required;
    }

    /// <summary>Record nothing.</summary>
    public static Audit Off { get; } = new(true, null, false);

    /// <summary>Record in the default place, and refuse a call whose entry could not be written (<c>audit not written</c>).</summary>
    public static Audit Required { get; } = new(false, null, true);

    /// <summary>
    /// Record in this file. A path that is not whole is read from the policy file's folder.
    /// A guard whose named file cannot be written does not start.
    /// </summary>
    /// <param name="path">The trail's file.</param>
    /// <param name="required">True to refuse a call whose entry could not be written (<c>audit not written</c>).</param>
    public static Audit File(string path, bool required = false)
        => new(false, path ?? throw new ArgumentNullException(nameof(path)), required);

    /// <summary>The setting as the core reads it: false, or <c>{"file"?, "required"?}</c>.</summary>
    internal void Write(Utf8JsonWriter writer)
    {
        if (_off)
        {
            writer.WriteBoolean("given", false);
            return;
        }
        writer.WriteStartObject("given");
        if (_file is not null) writer.WriteText("file", _file);
        if (_required) writer.WriteBoolean("required", true);
        writer.WriteEndObject();
    }
}
