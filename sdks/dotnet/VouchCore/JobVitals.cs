using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;

namespace VouchProtocol.Core;

/// <summary>
/// A job store that counts signed calls somewhere else, such as a vitals service
/// (<see cref="VitalsJobStore"/>). A guard given one hands it the signed call in place of
/// <see cref="IJobStore.Take"/> and <see cref="IJobStore.Free"/>, and takes a last look there
/// right before it allows a call it counted. Everything goes in and out as JSON text.
/// </summary>
public interface ISignedCallCounter
{
    /// <summary>Count one signed call: <c>{"answer", "full"?, "request"?}</c>, as a take (or a free call) says it.</summary>
    /// <param name="credentialJson">The call's credential, as it came.</param>
    /// <param name="argumentsJson">The call's arguments, a JSON object.</param>
    /// <param name="livePassJson">The live pass that came with the call, or null.</param>
    /// <param name="sessionProofJson">The session proof that came with the call, or null.</param>
    /// <param name="now">A protocol time, or null for the clock.</param>
    string Count(string credentialJson, string argumentsJson, string? livePassJson, string? sessionProofJson, string? now);

    /// <summary>"allowed", "stopped", "paused" or "unavailable": the counter's word on the call's card right now. Nothing is counted.</summary>
    string LastLook(string credentialJson, string? now);
}

/// <summary>A counter elsewhere whose signed answers carry two signatures.</summary>
internal interface IVitalsKeyed : IJobStore, ISignedCallCounter
{
    /// <summary>The counter's did:key.</summary>
    string Vitals { get; }

    /// <summary>Its ML-DSA key, or null when nobody named it.</summary>
    string? MldsaKey { get; }

    /// <summary>This store, holding the counter's ML-DSA key too.</summary>
    IVitalsKeyed WithMldsaKey(string key);
}

/// <summary>
/// Count a job card at a vitals service, for guards on many servers. A card's limits hold for
/// the whole family of agents, so every guard counts in one place: the vitals service the card
/// counts at (<c>vouch vitals --counter</c>).
/// </summary>
/// <remarks>
/// <para>
/// For each call under the card, the guard sends the signed call to the vitals service
/// (<c>POST /count</c>). The vitals service checks the call again itself, counts it in its own
/// store, and signs its answer. The guard takes the answer only when it is that vitals service's
/// answer to this very call and this very request (the core's <c>job.countVerify</c>). Once the
/// count says yes, the guard takes a last look (<c>POST /still-allowed</c>) as its last step: a stop
/// that landed after the count, or a counter that cannot answer then, refuses the call.
/// </para>
/// <para>
/// When no answer comes within the timeout (2 seconds by default), the guard sends the very same
/// request once more: the vitals service keeps each answer for 30 seconds and gives a request sent
/// again the same answer, counted once. When that try gets no answer either, or an answer does not
/// check out, the call is refused as <c>job_store_unavailable</c>, free calls too.
/// </para>
/// <para>
/// A slot can be used by a call that never runs, and this is the only way the count and the calls
/// that ran can differ: the counter counted the call, and then the guard refused it, because
/// neither answer came back in time, or because the last look found the job stopped or got no
/// answer. A call never runs without its slot, so a limit is never passed.
/// </para>
/// <para>
/// Plain http goes only to this machine; use https for any other. The rules are the core's, so
/// this is the same store as Python's, TypeScript's, Go's, C++'s, Java's and Swift's.
/// </para>
/// <para>
/// Each answer carries two signatures, Ed25519 and ML-DSA (new in 5.1.0). A guard takes the service's ML-DSA
/// key from the store (mldsaKey), from the policy's trust.keys, or from a card whose owner the policy pins.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// var guard = new Guard(policy, new GuardOptions { JobStore = new VitalsJobStore("http://127.0.0.1:8088", vitalsDid, storeId) });
/// </code>
/// </example>
public sealed class VitalsJobStore : IJobStore, ISignedCallCounter, IVitalsKeyed
{
    private readonly string _url;
    private readonly string _vitals;
    private readonly string? _token;
    private readonly TimeSpan _timeout;
    private readonly VouchNetwork _network;

    /// <param name="url">The vitals service's address: http to this machine, or https.</param>
    /// <param name="vitals">The vitals service's did:key. Only its signed answers are believed.</param>
    /// <param name="storeId">The store it counts in: the card's <c>countedAt.store</c>, or the vitals DID when the card names <c>countedAt.vitals</c>.</param>
    /// <param name="token">The count token (VOUCH_VITALS_COUNT_TOKEN), sent as Authorization: Bearer, or null.</param>
    /// <param name="timeout">How long one try may take, at most 30 seconds. Left out, 2 seconds.</param>
    /// <param name="network">How to connect; left out, this computer's network.</param>
    /// <param name="mldsaKey">The vitals service's ML-DSA key ("u...", <c>vouch vitals</c> prints it when it starts), which checks the second signature of its answers (new in 5.1.0).</param>
    /// <param name="requirePostQuantum">False takes an answer on its Ed25519 signature alone, for a vitals service on an older version.</param>
    /// <exception cref="ArgumentException">An address a count may not go to, or a vitals DID that is no did:key.</exception>
    public VitalsJobStore(string url, string vitals, string storeId, string? token = null, TimeSpan? timeout = null, VouchNetwork? network = null,
        string? mldsaKey = null, bool requirePostQuantum = true)
    {
        if (mldsaKey is not null && !Multikey.AlgorithmOf(mldsaKey).StartsWith("ML-DSA", StringComparison.Ordinal))
            throw new ArgumentException("mldsaKey must be the vitals service's ML-DSA key (u...)", nameof(mldsaKey));
        MldsaKey = mldsaKey;
        _requirePostQuantum = requirePostQuantum;
        ArgumentNullException.ThrowIfNull(url);
        if (vitals is null || !vitals.StartsWith("did:key:", StringComparison.Ordinal))
            throw new ArgumentException("vitals must be the vitals service's did:key", nameof(vitals));
        if (string.IsNullOrEmpty(storeId)) throw new ArgumentException("storeId must be the store the card counts at", nameof(storeId));
        _timeout = timeout ?? TimeSpan.FromSeconds(2);
        if (_timeout <= TimeSpan.Zero || _timeout > TimeSpan.FromSeconds(30))
            throw new ArgumentException("timeout must be more than 0 and at most 30 seconds", nameof(timeout));
        _url = url;
        _vitals = vitals;
        StoreId = storeId;
        _token = string.IsNullOrWhiteSpace(token) ? null : token;
        _network = network ?? new VouchNetwork();
        if (Request("/count", new JsonObject())["refusal"] is JsonNode why) throw new ArgumentException(why.GetValue<string>(), nameof(url));
    }

    /// <inheritdoc/>
    public string StoreId { get; }

    private readonly bool _requirePostQuantum;

    string IVitalsKeyed.Vitals => _vitals;

    string? IVitalsKeyed.MldsaKey => MldsaKey;

    IVitalsKeyed IVitalsKeyed.WithMldsaKey(string key)
    {
        var copy = (VitalsJobStore)MemberwiseClone();
        copy.MldsaKey = key;
        return copy;
    }

    private string? MldsaKey { get; set; }

    /// <inheritdoc/>
    public string Count(string credentialJson, string argumentsJson, string? livePassJson, string? sessionProofJson, string? now)
    {
        try
        {
            JsonObject made = Job.Ask("job.countRequest",
                ("credential", Parse(credentialJson)), ("arguments", Parse(argumentsJson) ?? new JsonObject()),
                ("livePass", ObjectOrNull(livePassJson)), ("sessionProof", ProofOrNull(sessionProofJson)));
            JsonObject body = (JsonObject)made["request"]!;
            long asked = Stopwatch.GetTimestamp();
            JsonObject reply = PostOnceMore("/count", body);
            if (reply["answer"] is not JsonObject signedAnswer)
            {
                string said = reply["reasons"] is JsonArray reasons && reasons.Count > 0 && reasons[0] is JsonValue first
                    && first.TryGetValue(out string? text) ? text : "no answer";
                return Unavailable("the vitals service did not count the call: " + said);
            }
            return Verified("count", body, signedAnswer, now, asked).ToJsonString(TrustNative.Writing);
        }
        catch (Exception e)
        {
            return Unavailable(e.Message);
        }
    }

    /// <inheritdoc/>
    public string LastLook(string credentialJson, string? now)
    {
        try
        {
            JsonObject made = Job.Ask("job.countRequest", ("credential", Parse(credentialJson)), ("arguments", new JsonObject()));
            var look = new JsonObject { ["credential"] = Parse(credentialJson), ["nonce"] = made["nonce"]!.DeepClone() };
            long asked = Stopwatch.GetTimestamp();
            JsonObject reply = PostOnceMore("/still-allowed", look);
            if (reply["answer"] is not JsonObject signedAnswer) return "unavailable";
            string? answer = Verified("look", look, signedAnswer, now, asked)["answer"]?.GetValue<string>();
            return answer is "allowed" or "stopped" or "paused" ? answer : "unavailable";
        }
        catch (Exception)
        {
            return "unavailable";
        }
    }

    /// <summary>True only when the counter says, signed for this call, that calls under its card may still run.</summary>
    public bool StillAllowed(string credentialJson, string? now = null) => LastLook(credentialJson, now) == "allowed";

    /// <summary>A vitals counter needs the signed call, which a <see cref="Guard"/> given this store hands it.</summary>
    public string Take(string checkJson, string? argumentsJson, string? now = null)
        => Unavailable("a vitals counter needs the signed call: give this store to a Guard");

    /// <inheritdoc cref="Take"/>
    public string Free(string checkJson) => Take(checkJson, null);

    /// <summary>The owner stops the job at the vitals service, with the owner's key.</summary>
    /// <exception cref="VouchException">Always.</exception>
    public void Stop(string? stopJson = null, string? cardJson = null, string? now = null)
        => throw new VouchException("stop the job at the vitals service with the owner's key: vouch revoke <card file> --vitals <url>");

    /// <summary>The counts are at the vitals service.</summary>
    /// <exception cref="VouchException">Always.</exception>
    public string Read()
        => throw new VouchException("the counts are at the vitals service; the owner reads them there: vouch job approve <n> --vitals <url> --card <card file>");

    /// <summary>
    /// Send a signed report of tries (<c>job.reportBuild</c>) to the vitals service: <c>{counted, pause?}</c>, how many
    /// of its tries were new real ones, and the pause id when they paused the agent. A guard given
    /// <see cref="GuardOptions.Identity"/> sends these itself.
    /// </summary>
    /// <exception cref="VouchException">The vitals service refused it, could not be reached, or sent no signed answer to it.</exception>
    public string Report(string reportJson, string cardJson)
    {
        var body = new JsonObject { ["report"] = Parse(reportJson), ["card"] = Parse(cardJson) };
        JsonObject reply = PostOnceMore("/report", body);
        if (reply["answer"] is not JsonObject signedAnswer)
        {
            string said = reply["reasons"] is JsonArray reasons && reasons.Count > 0 && reasons[0] is JsonValue first
                && first.TryGetValue(out string? text) ? text : "refused";
            throw new VouchException("the vitals service said " + said);
        }
        JsonObject read = Verified("report", body, signedAnswer, null, 0);
        if (read["answer"]?.GetValue<string>() != "read") throw new VouchException("the vitals service did not say it read the report");
        var answer = new JsonObject { ["counted"] = read["counted"]?.DeepClone() };
        if (read["pause"] is JsonValue pause && pause.TryGetValue(out string? id)) answer["pause"] = id;
        return answer.ToJsonString(TrustNative.Writing);
    }

    /// <summary>The owner approves a request at the vitals service.</summary>
    /// <exception cref="VouchException">Always.</exception>
    public void Approve(long n, string approvalJson, string cardJson, string? now = null)
        => throw new VouchException("approve the request at the vitals service: vouch job approve <n> --vitals <url> --card <card file>");

    private static string Unavailable(string why) => new JsonObject { ["answer"] = "unavailable", ["why"] = why }.ToJsonString(TrustNative.Writing);

    private static JsonNode? Parse(string? json) => json is null ? null : JsonNode.Parse(json);

    private static JsonObject? ObjectOrNull(string? json)
    {
        if (string.IsNullOrEmpty(json)) return null;
        try
        {
            return JsonNode.Parse(json) as JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // A session proof as it goes in a request: one proof, or the list of two.
    private static JsonNode? ProofOrNull(string? json)
    {
        if (string.IsNullOrEmpty(json)) return null;
        try
        {
            JsonNode? read = JsonNode.Parse(json);
            return read is JsonObject or JsonArray ? read : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>The most seconds of waiting an answer's check counts (the core's MOST_WAITED_SECONDS): two tries at the longest wait, 30 seconds.</summary>
    private const long MostWaitedSeconds = 120;

    /// <summary>
    /// The vitals service's answer of <paramref name="kind"/> to the very body sent, from this store, fresh. Throws for anything
    /// else. With no <paramref name="now"/>, the time is the time now. <paramref name="asked"/> is when the body was sent
    /// (<see cref="Stopwatch.GetTimestamp"/>): an answer that came slowly, but within this store's wait, is checked as fresh
    /// when it came, <paramref name="now"/> plus the seconds waited.
    /// </summary>
    private JsonObject Verified(string kind, JsonObject sent, JsonObject signedAnswer, string? now, long asked)
    {
        long waited = 0;
        if (!string.IsNullOrEmpty(now) && asked != 0)
        {
            double seconds = (double)(Stopwatch.GetTimestamp() - asked) / Stopwatch.Frequency;
            waited = Math.Min(MostWaitedSeconds, Math.Max(0, (long)Math.Ceiling(seconds)));
        }
        if (_requirePostQuantum && MldsaKey is null)
            throw new VouchException("mldsa_key_missing: the ML-DSA key of the vitals service " + _vitals
                + " is not known, so the second signature of its answer cannot be checked. Give the one "
                + "`vouch vitals` prints when it starts: mldsaKey. For a service on an older version, set requirePostQuantum: false");
        return (JsonObject)Job.Ask("job.countVerify",
            ("answer", signedAnswer.DeepClone()), ("vitals", _vitals), ("kind", kind), ("request", sent.DeepClone()),
            ("mldsaPublicKey", MldsaKey), ("requirePostQuantum", _requirePostQuantum),
            ("store", StoreId), ("now", Job.Time(now)), ("waited", waited))["said"]!;
    }

    private JsonObject Request(string path, JsonObject body)
        => AgentIdentity.CoreRule(new JsonObject
        {
            ["fn"] = "vitalsRequest", ["url"] = _url, ["path"] = path, ["body"] = body.DeepClone(), ["token"] = _token,
        }.ToJsonString());

    /// <summary>Nothing came back in time: only such a request is sent once more.</summary>
    private sealed class NoReplyException : Exception
    {
        public NoReplyException(string message) : base(message) { }
    }

    private JsonObject PostOnceMore(string path, JsonObject body)
    {
        try
        {
            return Post(path, body);
        }
        catch (NoReplyException)
        {
            return Post(path, body);
        }
    }

    internal JsonObject Post(string path, JsonObject body)
    {
        JsonObject at = Request(path, body);
        if (at["refusal"] is JsonNode refused) throw new VouchException(refused.GetValue<string>());
        string host = at["host"]!.GetValue<string>();
        int port = at["port"]!.GetValue<int>();
        byte[] bytes = Convert.FromBase64String(at["bytesB64"]!.GetValue<string>());
        string text;
        using (var stop = new CancellationTokenSource(_timeout))
        {
            try
            {
                IPAddress[] found = at["addresses"] is JsonArray given
                    ? given.Select(a => IPAddress.Parse(a!.GetValue<string>())).ToArray()
                    : _network.Addresses(host, stop.Token).GetAwaiter().GetResult();
                using Stream stream = _network.Open(found, port, host, at["tls"]!.GetValue<bool>(), stop.Token).GetAwaiter().GetResult();
                text = VouchNetwork.Exchange(stream, bytes, "vitals", stop.Token).GetAwaiter().GetResult();
            }
            catch (SafeFetchException e) when (e.Status != 0)
            {
                throw new VouchException(e.Message);  // an answer this client does not read, such as a redirect
            }
            catch (Exception e) when (e is OperationCanceledException or SafeFetchException or IOException or SocketException or ArgumentException
                or System.Security.Authentication.AuthenticationException)
            {
                throw new NoReplyException("the vitals service could not be reached: " + e.Message);
            }
            finally
            {
                Array.Clear(bytes);  // it holds the count token
            }
        }
        try
        {
            return JsonNode.Parse(text) as JsonObject ?? throw new VouchException("the vitals service's answer is not a JSON object");
        }
        catch (JsonException)
        {
            throw new VouchException("the vitals service's answer is not JSON");
        }
    }
}
