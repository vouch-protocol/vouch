using System;
using System.Collections.Generic;
using System.Threading;

namespace VouchProtocol.Core;

/// <summary>
/// Refused lines for the default log, said in full a few times, then counted.
/// One caller that keeps sending the same refused call would fill the log with lines that say
/// the same thing. A refusal is the same when it has the same caller, action, resource and
/// words. The first five of one refusal in a window print in full; the rest are counted, and
/// one line says how many: <c>DENY x75  &lt;caller&gt;  &lt;action&gt;  &lt;resource&gt;  &lt;words&gt;</c>,
/// 10 seconds after the first counted one, and when the program ends, on a crash or on
/// Ctrl+C too. Then a new window starts, and the next five print in full again. A second
/// caller's refusals are its own, so they always print. The audit trail still has every call.
/// A <see cref="GuardOptions.Log"/> of your own gets every line.
/// </summary>
internal sealed class RepeatedLines
{
    /// <summary>The time a window lasts: the time between two count lines of one refusal.</summary>
    internal static readonly TimeSpan Window = TimeSpan.FromSeconds(10);

    /// <summary>The most refusals counted at once; past it, each is said and cleared.</summary>
    internal const int Most = 256;

    /// <summary>How many of one refusal print in full in a window before the rest are counted.</summary>
    internal const int Full = 5;

    private sealed class Group
    {
        internal int Count;
        internal int Said;
        internal TimeSpan Since; // when this window started
        internal Timer? Timer;
    }

    private readonly object _lock = new();
    private readonly Dictionary<(string Issuer, string Action, string Resource, string Words), Group> _groups = new();
    private readonly Action<string> _write;
    private readonly Func<TimeSpan> _now;

    internal RepeatedLines(Action<string> write)
        : this(write, () => TimeSpan.FromMilliseconds(Environment.TickCount64))
    {
    }

    /// <summary>With a clock of its own, for a test.</summary>
    internal RepeatedLines(Action<string> write, Func<TimeSpan> now)
    {
        _write = write;
        _now = now;
        // Said when the program ends, when it crashes, and on Ctrl+C. The handlers hold
        // the lines weakly, so a guard dropped long before is not kept alive by them.
        var self = new WeakReference<RepeatedLines>(this);
        void Said()
        {
            if (self.TryGetTarget(out RepeatedLines? lines)) lines.Flush();
        }
        AppDomain.CurrentDomain.ProcessExit += (_, _) => Said();
        AppDomain.CurrentDomain.UnhandledException += (_, _) => Said();
        try
        {
            Console.CancelKeyPress += (_, _) => Said();
        }
        catch (PlatformNotSupportedException)
        {
            // No console keys here (a browser, a phone): the other two still say it.
        }
    }

    /// <summary>
    /// Say a refused line the first <see cref="Full"/> times in a window that its caller, action,
    /// resource and words come, then count it. The line is <c>DENY   issuer  action  resource  words</c>.
    /// </summary>
    internal void Say(string line)
    {
        (string, string, string, string)? key = KeyOf(line);
        if (key is not { } k)
        {
            _write(line);
            return;
        }
        lock (_lock)
        {
            TimeSpan now = _now();
            if (!_groups.TryGetValue(k, out Group? group))
            {
                if (_groups.Count >= Most) FlushLocked(clear: true);
                group = new Group { Since = now };
                _groups[k] = group;
            }
            if (group.Count == 0 && now - group.Since >= Window)
            {
                // A window with nothing counted ended: a new one starts.
                group.Said = 0;
                group.Since = now;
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

    private void SayCount((string, string, string, string) key)
    {
        string? line = null;
        lock (_lock)
        {
            if (_groups.TryGetValue(key, out Group? group))
            {
                line = CountLine(key, group.Count);
                group.Count = 0;
                group.Said = 0;
                group.Since = _now();
                group.Timer?.Dispose();
                group.Timer = null;
            }
        }
        if (line is not null) _write(line);
    }

    private void FlushLocked(bool clear)
    {
        foreach (KeyValuePair<(string, string, string, string), Group> one in _groups)
        {
            one.Value.Timer?.Dispose();
            one.Value.Timer = null;
            if (CountLine(one.Key, one.Value.Count) is not { } line) continue;
            _write(line);
            one.Value.Count = 0;
            one.Value.Said = 0;
            one.Value.Since = _now();
        }
        if (clear) _groups.Clear();
    }

    private static string? CountLine((string Issuer, string Action, string Resource, string Words) key, int count)
        => count == 0
            ? null
            : $"DENY x{count}  {key.Issuer}  {key.Action}  {key.Resource}  {key.Words}  (the same refusal again; the audit trail has each call)";

    /// <summary>The caller, action, resource and words of a refused line, or null for any other line.</summary>
    internal static (string, string, string, string)? KeyOf(string line)
    {
        const string Deny = "DENY   ";
        if (!line.StartsWith(Deny, StringComparison.Ordinal)) return null;
        string[] parts = line[Deny.Length..].Split("  ", 4);
        return parts.Length == 4 ? (parts[0], parts[1], parts[2], parts[3]) : null;
    }
}
