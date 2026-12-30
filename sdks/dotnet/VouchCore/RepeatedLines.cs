using System;
using System.Collections.Generic;
using System.Threading;

namespace VouchProtocol.Core;

/// <summary>
/// Refused lines for the default log, said once each, then counted.
/// A family of 20 helpers refused for the same full line would print 80 lines that differ
/// only in who asked. The first five print in full; the same refusal again (the same action
/// and the same words) is counted, and one line says how many: <c>DENY x75  sha256:...  &lt;reason&gt;</c>,
/// 10 seconds after the first counted one, and when the program ends. The audit trail still
/// has every call. A <see cref="GuardOptions.Log"/> of your own gets every line.
/// </summary>
internal sealed class RepeatedLines
{
    /// <summary>The time between two count lines of one refusal.</summary>
    internal static readonly TimeSpan Window = TimeSpan.FromSeconds(10);

    /// <summary>The most refusals counted at once; past it, each is said and cleared.</summary>
    internal const int Most = 256;

    /// <summary>How many of one refusal print in full before the rest are counted.</summary>
    internal const int Full = 5;

    private sealed class Group
    {
        internal int Count;
        internal int Said;
        internal Timer? Timer;
    }

    private readonly object _lock = new();
    private readonly Dictionary<(string Action, string Words), Group> _groups = new();
    private readonly Action<string> _write;

    internal RepeatedLines(Action<string> write)
    {
        _write = write;
        // Said when the program ends. The handler holds the lines weakly, so a guard
        // dropped long before is not kept alive by it.
        var self = new WeakReference<RepeatedLines>(this);
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            if (self.TryGetTarget(out RepeatedLines? lines)) lines.Flush();
        };
    }

    /// <summary>
    /// Say a refused line the first <see cref="Full"/> times its action and words come, then count it.
    /// The line is <c>DENY   issuer  action  resource  words</c>.
    /// </summary>
    internal void Say(string line)
    {
        (string, string)? key = KeyOf(line);
        if (key is not { } k)
        {
            _write(line);
            return;
        }
        lock (_lock)
        {
            if (!_groups.TryGetValue(k, out Group? group))
            {
                if (_groups.Count >= Most) FlushLocked(clear: true);
                group = new Group();
                _groups[k] = group;
            }
            if (group.Said < Full)
            {
                group.Said++;
            }
            else
            {
                group.Count++;
                group.Timer ??= new Timer(_ => SayCount(k), null, Window, Timeout.InfiniteTimeSpan);
                return;
            }
        }
        _write(line);
    }

    /// <summary>Say every count not said yet.</summary>
    internal void Flush()
    {
        lock (_lock) FlushLocked(clear: false);
    }

    private void SayCount((string, string) key)
    {
        string? line = null;
        lock (_lock)
        {
            if (_groups.TryGetValue(key, out Group? group))
            {
                line = CountLine(key, group.Count);
                group.Count = 0;
                group.Timer?.Dispose();
                group.Timer = null;
            }
        }
        if (line is not null) _write(line);
    }

    private void FlushLocked(bool clear)
    {
        foreach (KeyValuePair<(string, string), Group> one in _groups)
        {
            one.Value.Timer?.Dispose();
            one.Value.Timer = null;
            if (CountLine(one.Key, one.Value.Count) is { } line) _write(line);
            one.Value.Count = 0;
        }
        if (clear) _groups.Clear();
    }

    private static string? CountLine((string Action, string Words) key, int count)
        => count == 0 ? null : $"DENY x{count}  {key.Action}  {key.Words}  (the same refusal again; the audit trail has each call)";

    /// <summary>The action and the words of a refused line, or null for any other line.</summary>
    internal static (string, string)? KeyOf(string line)
    {
        const string Deny = "DENY   ";
        if (!line.StartsWith(Deny, StringComparison.Ordinal)) return null;
        string[] parts = line[Deny.Length..].Split("  ", 4);
        return parts.Length == 4 ? (parts[1], parts[3]) : null;
    }
}
