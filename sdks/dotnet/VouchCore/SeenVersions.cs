using System;
using System.Collections.Generic;
using System.Globalization;

namespace VouchProtocol.Core;

/// <summary>
/// The newest version seen of each did:webvh DID, one record for every guard in
/// this process. A log that no longer holds that version is an old copy or
/// another history, and the core refuses it. Safe to use from many threads.
/// </summary>
internal sealed class SeenVersions
{
    internal static readonly SeenVersions Shared = new();

    private readonly object _lock = new();
    private readonly int _capacity;
    // Trusted roots are kept for good.
    private readonly Dictionary<string, string?> _roots = new(StringComparer.Ordinal);
    // The others, and which of them was used last. A full record drops the one used longest ago.
    private readonly Dictionary<string, (string Version, LinkedListNode<string> Use)> _others = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _uses = new();

    internal SeenVersions(int capacity = 65536) => _capacity = capacity;

    /// <summary>Keep this DID for good, whatever else is recorded.</summary>
    internal void KeepRoot(string did)
    {
        lock (_lock)
        {
            if (_roots.ContainsKey(did)) return;
            _roots[did] = null;
            if (!_others.Remove(did, out var known)) return;
            _uses.Remove(known.Use);
            _roots[did] = known.Version;
        }
    }

    /// <summary>The newest version seen of a DID, or null.</summary>
    internal string? Get(string did)
    {
        lock (_lock)
        {
            if (_roots.TryGetValue(did, out string? version)) return version;
            if (!_others.TryGetValue(did, out var known)) return null;
            _uses.Remove(known.Use);
            _uses.AddLast(known.Use);
            return known.Version;
        }
    }

    /// <summary>
    /// Record a version. False when a newer one was recorded in the meantime, or
    /// another one with the same number: then the log it came from does not count,
    /// and the record stays as it is.
    /// </summary>
    internal bool Keep(string did, string version)
    {
        ulong number = Number(version);
        lock (_lock)
        {
            string? known = Get(did);
            if (known == version) return true;
            if (known is not null && Number(known) >= number) return false;
            if (_roots.ContainsKey(did))
            {
                _roots[did] = version;
                return true;
            }
            LinkedListNode<string> use = known is null ? _uses.AddLast(did) : _others[did].Use;
            _others[did] = (version, use);
            if (_others.Count > _capacity)
            {
                _others.Remove(_uses.First!.Value);
                _uses.RemoveFirst();
            }
            return true;
        }
    }

    /// <summary>The number a version starts with, as in "3-QmHash".</summary>
    private static ulong Number(string version)
    {
        int end = version.IndexOf('-');
        if (end > 0 && end < version.Length - 1 && ulong.TryParse(version.AsSpan(0, end), NumberStyles.None, CultureInfo.InvariantCulture, out ulong number) && number > 0)
            return number;
        throw new FormatException("not a version of a DID log");
    }
}
