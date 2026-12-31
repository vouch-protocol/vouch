using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>
/// Where a limit keeps its records (new in 5.0.0). Write one over a
/// database your servers already use, or use <see cref="MemoryLimitStore"/> or
/// <see cref="FileLimitStore"/>.
/// <list type="number">
/// <item>Swap writes new only when the stored text is exactly old (old null: no record may exist). One step for every process that shares the store.</item>
/// <item>It says true only once the write would survive a restart (the memory store cannot promise this).</item>
/// <item>It throws when it cannot tell. It never guesses.</item>
/// <item>It keeps a record until keepUntil, or for good. When full it throws. It never drops a live record.</item>
/// <item>It never reads or changes the text.</item>
/// </list>
/// </summary>
public interface ILimitStore
{
    /// <summary>The text under <paramref name="key"/>, or null when there is none.</summary>
    /// <exception cref="Exception">The store cannot say. The limit then refuses.</exception>
    string? Read(string key);

    /// <summary>Write <paramref name="next"/> only when the stored text is still <paramref name="old"/>.</summary>
    /// <returns>True only when written. False: someone else wrote first.</returns>
    /// <exception cref="Exception">The store cannot say. The limit then refuses.</exception>
    bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil);
}

/// <summary>A limit refused. <see cref="Reasons"/> holds the codes.</summary>
public sealed class LimitRefusedException : Exception
{
    internal LimitRefusedException(IReadOnlyList<string> reasons) : base(string.Join(", ", reasons)) => Reasons = reasons;

    /// <summary>Why, as codes such as <c>over_daily</c>.</summary>
    public IReadOnlyList<string> Reasons { get; }
}

/// <summary>
/// An <see cref="ILimitStore"/> in this process's memory (new in 5.0.0).
/// The records end with the process, and no other process sees them. When it is
/// full, records past their time go first, and then a new one is refused. A
/// clock set ahead never ends a record early.
/// </summary>
public sealed class MemoryLimitStore : ILimitStore
{
    /// <summary>How many records a store holds, unless it is told otherwise.</summary>
    public const int DefaultCapacity = 100_000;

    private const long MaxChars = 256L * 1024 * 1024;

    private sealed class Held
    {
        // A rewrite carries the time of the record before it on, so a clock
        // set ahead since never ends it early.
        internal Held(string text, DateTimeOffset? keepUntil, Held? before)
        {
            Text = text;
            KeepUntil = keepUntil;
            _wrote = before?.Now() ?? DateTimeOffset.UtcNow;
        }

        internal string Text { get; }
        private DateTimeOffset? KeepUntil { get; }
        private readonly DateTimeOffset _wrote;
        private readonly long _ran = Stopwatch.GetTimestamp();

        // The clock, but never later than the time it was written plus the
        // time this process has run since.
        private DateTimeOffset Now()
        {
            DateTimeOffset byRun = _wrote + Stopwatch.GetElapsedTime(_ran);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            return now < byRun ? now : byRun;
        }

        internal bool Ended() => KeepUntil is DateTimeOffset until && until < Now();
    }

    private readonly object _lock = new();
    private readonly int _capacity;
    private readonly Dictionary<string, Held> _records = new(StringComparer.Ordinal);
    private long _chars;

    /// <summary>A store for at most <paramref name="capacity"/> records.</summary>
    public MemoryLimitStore(int capacity = DefaultCapacity)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity), "a store holds at least one record");
        _capacity = capacity;
    }

    /// <summary>The store that everything in this process shares when it is given none.</summary>
    public static MemoryLimitStore Shared { get; } = new();

    /// <inheritdoc/>
    public string? Read(string key)
    {
        lock (_lock) return _records.TryGetValue(key, out Held? held) ? held.Text : null;
    }

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">The store is full.</exception>
    public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(next);
        lock (_lock)
        {
            _records.TryGetValue(key, out Held? held);
            if (!string.Equals(held?.Text, old, StringComparison.Ordinal)) return false;
            long growth = key.Length + next.Length - (held is null ? 0 : key.Length + held.Text.Length);
            if (Full(held is null, growth))
            {
                foreach (var one in new List<KeyValuePair<string, Held>>(_records))
                {
                    if (one.Key == key || !one.Value.Ended()) continue;
                    _chars -= one.Key.Length + one.Value.Text.Length;
                    _records.Remove(one.Key);
                }
                if (Full(held is null, growth)) throw new InvalidOperationException("the limit store is full");
            }
            _records[key] = new Held(next, keepUntil, held);
            _chars += growth;
            return true;
        }
    }

    private bool Full(bool isNew, long growth)
        => (isNew && _records.Count >= _capacity) || (growth > 0 && _chars + growth > MaxChars);
}

/// <summary>
/// An <see cref="ILimitStore"/> in one file, so the records survive a restart
/// (new in 5.0.0). Several programs on one computer can share the
/// file: this SDK and every other Vouch Protocol SDK, Python and TypeScript
/// too (new in 5.1.0), keep it the same way. A file that is not there
/// is made on the first write, for its owner alone. A file that other
/// users may change, or that cannot be read, is an error, which a limit answers
/// with a refusal. It keeps every record.
/// A program keeps to the file it used: one that went away, another file or
/// folder put in its place, or one in which a count is missing or went back,
/// is refused. On Windows the owner and
/// access list are checked, and a new file is for your user alone.
/// A change waits up to <c>waitSeconds</c> for another program that is
/// changing the file, and then fails, writing nothing, which a limit answers
/// with a refusal.
/// </summary>
public sealed class FileLimitStore : ILimitStore
{
    private readonly string _path;
    private readonly double _waitSeconds;

    /// <summary>The records in this file.</summary>
    /// <param name="path">The file's full path.</param>
    /// <param name="waitSeconds">How long a change waits for another program, from 0 to 86400 seconds (new in 5.1.0).</param>
    /// <exception cref="ArgumentException">It is not a full path, or the wait is not from 0 to 86400 seconds.</exception>
    public FileLimitStore(string path, double waitSeconds = 10)
    {
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("give the limit file's full path: a short name would start at zero in another folder");
        if (!(waitSeconds >= 0 && waitSeconds <= 86400))
            throw new ArgumentException("\"waitSeconds\" must be a number of seconds, from 0 to 86400");
        _path = path;
        _waitSeconds = waitSeconds;
    }

    /// <inheritdoc/>
    public string? Read(string key)
    {
        JsonObject answer = LimitRules.Ask(new JsonObject { ["fn"] = "limits.fileRead", ["path"] = _path, ["key"] = key });
        if (!answer.ContainsKey("stored")) throw new InvalidOperationException("the limit file gave no answer");
        return LimitRules.MaybeText(answer["stored"]);
    }

    /// <inheritdoc/>
    public bool Swap(string key, string? old, string next, DateTimeOffset? keepUntil)
        => LimitRules.Bool(LimitRules.Ask(new JsonObject
        {
            ["fn"] = "limits.fileSwap",
            ["path"] = _path,
            ["key"] = key,
            ["old"] = old,
            ["new"] = next,
            ["waitSeconds"] = _waitSeconds,
        })["swapped"]);
}
