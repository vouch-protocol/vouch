using System;
using System.Collections.Generic;

namespace VouchProtocol.Core;

/// <summary>
/// The short-lived credentials a <see cref="AgentIdentity"/> has accepted (replay
/// key to keep-until, epoch seconds), the same rule as the Python, TypeScript and
/// Go replay stores. An entry is kept two minutes after its end. When the clock
/// is set back to before the end of an entry that was dropped, it cannot say
/// what was used before, so it refuses until the clock is past that end.
/// </summary>
internal sealed class ReplayMemory
{
    /// <summary>Seconds an entry is kept after its end (the same in every language).</summary>
    internal const double KeepEndedSeconds = 120;

    private readonly Dictionary<string, double> _seen = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    // The latest end of any entry that is no longer held.
    private double _dropped = double.NegativeInfinity;

    /// <summary>
    /// Record <paramref name="key"/> until <paramref name="expires"/>. True for a
    /// first use; false for a replay, or when the clock was set back and it
    /// cannot say.
    /// </summary>
    internal bool Remember(string key, double expires, double now)
    {
        lock (_lock)
        {
            if (_seen.TryGetValue(key, out double until) && now <= until) return false;
            if (now <= _dropped) return false;
            foreach (string old in new List<string>(_seen.Keys))
            {
                double end = _seen[old];
                if (end < now - KeepEndedSeconds)
                {
                    _seen.Remove(old);
                    _dropped = Math.Max(_dropped, end);
                }
            }
            _seen[key] = _seen.TryGetValue(key, out double kept) ? Math.Max(kept, expires) : expires;
            return true;
        }
    }
}
