using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;

namespace VouchProtocol.Core;

/// <summary>
/// A guard's reports of tries, sent to the vitals service a job card counts at.
/// </summary>
/// <remarks>
/// When a job card names this guard in <c>watchedBy</c> (the guard's own DID, from
/// <see cref="GuardOptions.Identity"/>), every call it refuses as outside the card
/// (<c>job.isTry</c>) is reported to the card's vitals service, with the signed call, its
/// arguments, its job pass and its session proof. The vitals service checks each one
/// again and may pause that agent. The report goes on a thread of its own: it never holds
/// up or changes the guard's answer. A report that cannot be sent is logged and sent again
/// with the next try. The core decides which calls go in a report (<c>job.reportNote</c>),
/// so every language reports the same calls. This is the Python
/// <c>vouch.guard._reports.TryReporter</c>, in .NET.
/// </remarks>
internal sealed class TryReporter
{
    /// <summary>The most tries one report carries (the core's limit).</summary>
    private const int MaxTries = 8;
    /// <summary>The most agents whose unsent tries are kept at once.</summary>
    private const int MaxKept = 1000;
    /// <summary>The most reports waiting to be sent.</summary>
    private const int MaxWaiting = 1000;

    private sealed record Send((string Job, string Member) Key, JsonObject Card);

    private readonly AgentIdentity _identity;
    private readonly VitalsJobStore _store;
    private readonly Action<string> _log;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _lock = new();
    private readonly Dictionary<(string, string), List<(string Mark, JsonObject Attempt)>> _unsent = new();
    private readonly LinkedList<(string, string)> _order = new();
    private readonly HashSet<string> _sent = new(StringComparer.Ordinal);
    private readonly Queue<string> _sentOrder = new();
    private readonly BlockingCollection<Send> _waiting = new(MaxWaiting);
    private Thread? _worker;
    private int _done;

    /// <summary><paramref name="clock"/> dates each report: the guard passes its own clock.</summary>
    internal TryReporter(AgentIdentity identity, IJobStore? store, Action<string> log, Func<DateTimeOffset> clock)
    {
        if (!identity.HoldsKey || !identity.Did.StartsWith("did:key:", StringComparison.Ordinal))
            throw new PolicyException("a guard's identity is a did:key with an Ed25519 key it holds");
        _store = store as VitalsJobStore
            ?? throw new PolicyException("a guard with an identity reports to a vitals service: give it a VitalsJobStore (JobStore)");
        _identity = identity;
        _log = log;
        _clock = clock;
    }

    /// <summary>How many reports were sent and signed as read.</summary>
    internal int Sent => Volatile.Read(ref _done);

    /// <summary>One refused call: reported when it is a try under a card that names this guard. Never blocks, never throws.</summary>
    internal void Note(string credential, JsonObject arguments, string? livePass, string? sessionProof, string? code)
    {
        try
        {
            var ask = new JsonObject
            {
                ["fn"] = "job.reportNote", ["guard"] = _identity.Did, ["code"] = code ?? "",
                ["credential"] = JsonNode.Parse(credential), ["arguments"] = arguments.DeepClone(),
            };
            if (ObjectOf(livePass) is JsonObject pass) ask["livePass"] = pass;
            if (ObjectOf(sessionProof) is JsonObject proof) ask["sessionProof"] = proof;
            if (Job.Ask(ask)["try"] is not JsonObject found) return;
            if (found["job"]?.GetValue<string>() is not string job || found["member"]?.GetValue<string>() is not string member
                || found["mark"]?.GetValue<string>() is not string mark || found["card"] is not JsonObject card
                || found["attempt"] is not JsonObject attempt)
                return;
            var key = (job, member);
            lock (_lock)
            {
                if (_sent.Contains(mark)) return;
                if (!_unsent.TryGetValue(key, out var tries))
                {
                    tries = new List<(string, JsonObject)>();
                    _unsent[key] = tries;
                    _order.AddLast(key);
                }
                if (tries.Any(t => t.Mark == mark)) return;
                tries.Add((mark, (JsonObject)attempt.DeepClone()));
                if (tries.Count > MaxTries) tries.RemoveRange(0, tries.Count - MaxTries);
                while (_order.Count > MaxKept)
                {
                    _unsent.Remove(_order.First!.Value);
                    _order.RemoveFirst();
                }
                if (!_waiting.TryAdd(new Send(key, (JsonObject)card.DeepClone())))
                {
                    _log("Vouch Protocol: too many reports waiting; this one goes with the next");
                    return;
                }
                if (_worker is null)
                {
                    _worker = new Thread(Run) { IsBackground = true, Name = "vouch-try-reports" };
                    _worker.Start();
                }
            }
        }
        catch (Exception e)
        {
            _log("Vouch Protocol: a try could not be noted for its report (" + e.Message + ")");
        }
    }

    private static JsonObject? ObjectOf(string? json)
    {
        if (string.IsNullOrEmpty(json)) return null;
        try
        {
            return JsonNode.Parse(json) as JsonObject;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private void Run()
    {
        foreach (Send next in _waiting.GetConsumingEnumerable())
        {
            try
            {
                Deliver(next);
            }
            catch (Exception e)
            {
                _log("Vouch Protocol: a report could not be sent (" + e.Message + ")");
            }
        }
    }

    private void Deliver(Send next)
    {
        List<(string Mark, JsonObject Attempt)> batch;
        lock (_lock)
        {
            batch = _unsent.TryGetValue(next.Key, out var tries) ? tries.ToList() : new();
        }
        if (batch.Count == 0) return;
        try
        {
            var tried = new JsonArray(batch.Select(t => (JsonNode)t.Attempt.DeepClone()).ToArray());
            string seed = _identity.OwnerSeedHex();
            JsonObject made = Job.Ask("job.reportBuild",
                ("kind", "guard"), ("by", _identity.Did), ("seed", seed), ("job", next.Key.Job),
                ("member", next.Key.Member), ("tries", tried), ("now", Job.Time(_clock())));
            if (made["report"] is not JsonObject report) throw new VouchException("the core built no report");
            _store.Report(report.ToJsonString(TrustNative.Writing), next.Card.ToJsonString(TrustNative.Writing));
        }
        catch (Exception e)
        {
            _log($"Vouch Protocol: a report of {batch.Count} tries by {next.Key.Member} could not be sent ({e.Message}); it goes with the next try");
            return;
        }
        lock (_lock)
        {
            var marks = new HashSet<string>(batch.Select(b => b.Mark), StringComparer.Ordinal);
            if (_unsent.TryGetValue(next.Key, out var tries))
            {
                tries.RemoveAll(t => marks.Contains(t.Mark));
                if (tries.Count == 0)
                {
                    _unsent.Remove(next.Key);
                    _order.Remove(next.Key);
                }
            }
            foreach (string mark in marks)
            {
                if (_sent.Add(mark)) _sentOrder.Enqueue(mark);
            }
            while (_sentOrder.Count > MaxKept * MaxTries) _sent.Remove(_sentOrder.Dequeue());
        }
        Interlocked.Increment(ref _done);
    }
}
