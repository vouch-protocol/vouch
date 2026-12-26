using System;
using System.Collections.Generic;

namespace VouchProtocol.Core;

/// <summary>
/// Remembers used credentials, so that one is good for one call. Write your own
/// over a shared database when more than one server takes the same calls.
/// </summary>
public interface IReplayStore
{
    /// <summary>
    /// Mark <paramref name="key"/> as used until <paramref name="expiresAt"/>, in
    /// one step that two callers cannot both win.
    /// </summary>
    /// <param name="key">What names the credential.</param>
    /// <param name="expiresAt">Keep the key at least until then.</param>
    /// <param name="now">The time of this check.</param>
    /// <returns>True for the first use. False when the key was used before.</returns>
    /// <exception cref="Exception">Any exception means the store cannot say. The guard then refuses the call.</exception>
    bool CheckAndMark(string key, DateTimeOffset expiresAt, DateTimeOffset now);
}

/// <summary>
/// Remembers used credentials in this process. It never forgets one that is still
/// good: when it is full it throws, and the guard refuses. Safe to use from many
/// threads at once.
/// </summary>
public sealed class MemoryReplayStore : IReplayStore
{
    /// <summary>How many credentials a store holds when you do not say.</summary>
    public const int DefaultCapacity = 1_000_000;

    private readonly object _lock = new();
    private readonly int _capacity;
    private readonly HashSet<string> _entries = new(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _byExpiry = new();
    // Everything that ended before this time may have been dropped.
    private DateTimeOffset _dropped = DateTimeOffset.MinValue;

    /// <summary>A store for at most <paramref name="capacity"/> credentials that are still good.</summary>
    public MemoryReplayStore(int capacity = DefaultCapacity)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity), "a store holds at least one entry");
        _capacity = capacity;
    }

    /// <summary>The store every guard in this process shares, unless you give one its own.</summary>
    public static MemoryReplayStore Shared { get; } = new();

    /// <summary>How many entries it holds now.</summary>
    public int Count
    {
        get { lock (_lock) return _entries.Count; }
    }

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">The store is full, or the clock went back and it cannot say.</exception>
    public bool CheckAndMark(string key, DateTimeOffset expiresAt, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        lock (_lock)
        {
            while (_byExpiry.TryPeek(out string? oldest, out DateTimeOffset ends) && ends < now)
            {
                _byExpiry.Dequeue();
                _entries.Remove(oldest);
                if (now > _dropped) _dropped = now;
            }
            if (_entries.Contains(key)) return false;
            if (now < _dropped && expiresAt < _dropped)
                throw new InvalidOperationException("the clock went back, so the store may have dropped this entry");
            if (_entries.Count >= _capacity)
                throw new InvalidOperationException("the replay store is full");
            _byExpiry.Enqueue(key, expiresAt);
            _entries.Add(key);
            return true;
        }
    }
}
