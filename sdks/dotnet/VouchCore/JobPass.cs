// Job passes, on the agent's side. A call under a job card that a vitals service
// counts needs two things beside it: a job pass from that service, and a session
// proof by the agent's session key. agent.StartHeartbeatsAt opens the session, and
// agent.Call and agent.SignTools then send both.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>What <see cref="AgentIdentity.StartHeartbeatsAt"/> can also say. New in 5.1.0.</summary>
public sealed class HeartbeatsAtOptions
{
    /// <summary>The job card, as JSON. Left out, it is the one the agent holds.</summary>
    public string? Card { get; init; }

    /// <summary>How often to send, in seconds.</summary>
    public double Every { get; init; } = 60;

    /// <summary>Hears each refusal or failed send in plain words.</summary>
    public Action<string>? OnProblem { get; init; }

    /// <summary>How to reach the vitals service, when the usual way does not do.</summary>
    public VouchNetwork? Network { get; init; }
}

public partial class AgentIdentity
{
    // What the heartbeats keep for the job card they run under, in memory only.
    private sealed class JobBeats
    {
        public required JsonObject Card { get; init; }
        public required string Vitals { get; init; }
        public required VitalsJobStore Store { get; init; }
        public Action<string>? OnProblem { get; init; }
        public JsonNode? Key;   // the session's key, as job.sessionKeyFor gives it
        public JsonObject? Held;  // the latest job pass
    }

    /// <summary>
    /// Send heartbeats to the vitals service at <paramref name="url"/> that counts the job card this
    /// agent works under, until <see cref="StopHeartbeats"/>. Its calls under the card then carry the
    /// job pass and session proof that service gives: <see cref="Call(McpSession, string, string, CallOptions)"/>
    /// and wrapped tools send them. The service is the one the card names (countedAt.vitals). New in 5.1.0.
    /// </summary>
    /// <example>
    /// <code>
    /// AgentIdentity helper = lead.Helper(new[] { "look_up" });
    /// helper.StartHeartbeatsAt("http://127.0.0.1:8088");
    /// </code>
    /// </example>
    /// <exception cref="VouchException">The agent holds no card, or no vitals service counts it.</exception>
    public void StartHeartbeatsAt(string url, HeartbeatsAtOptions? options = null)
    {
        options ??= new HeartbeatsAtOptions();
        var card = (JsonObject)HeldChain(options.Card)[0]!.DeepClone();
        if (Job.PassContext(card.ToJsonString(TrustNative.Writing)) is not string context)
            throw new VouchException("the job card is not counted at a vitals service (countedAt.vitals)");
        string vitals = JsonNode.Parse(context)!["vitals"]!.GetValue<string>();
        // The key the card names beside its vitals service checks the second
        // signature of that service's answers, as the card's DID names it.
        JsonObject held = Job.Ask("job.heldVitalsKeys", ("card", card.DeepClone()));
        string? key = (held["keys"] as JsonObject)?["mldsa"]?.GetValue<string>();
        var store = new VitalsJobStore(url, vitals, vitals, timeout: TimeSpan.FromSeconds(10), network: options.Network,
            mldsaKey: key);
        StartBeats(vitals, heartbeat => store.Post("/heartbeat", heartbeat), options.Every, options.OnProblem,
            new JobBeats { Card = card, Vitals = vitals, Store = store, OnProblem = options.OnProblem });
    }

    private Beats? RunningBeats()
    {
        lock (BeatsLock) return BeatsByDid.GetValueOrDefault(_did);
    }

    /// <summary>
    /// The job pass for the card of <see cref="StartHeartbeatsAt"/>, as JSON, or null. It is asked for
    /// when there is none or it has 10 seconds left or less, so this may wait for the vitals service.
    /// Send it with each call under the card, together with <see cref="SessionProof"/>. New in 5.1.0.
    /// </summary>
    public string? JobPass()
    {
        if (RunningBeats() is not Beats beats) return null;
        JobBeats? job;
        string problem;
        lock (beats.JobLock)
        {
            job = beats.Job;
            if (job?.Key is null) return null;
            try
            {
                return AskJobPass(job, beats.Session.SessionId)?.ToJsonString(TrustNative.Writing);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                problem = "the vitals service gave no job pass: " + e.Message;
            }
        }
        Tell(job.OnProblem, problem);
        return null;
    }

    private JsonObject? AskJobPass(JobBeats job, string session)
    {
        JsonObject asked = Job.Ask("job.passAsk", ("agent", _did), ("sessionId", session), ("key", job.Key!.DeepClone()),
            ("card", job.Card.DeepClone()), ("held", job.Held?.DeepClone()), ("vitals", job.Vitals), ("now", HeartbeatCore.Now()));
        if (asked["signingInput"] is not JsonNode input) return asked["jobPass"] as JsonObject;
        byte[] signature = SignBytes(Convert.FromBase64String(HeartbeatCore.Text(input)));
        var send = new JsonObject
        {
            ["fn"] = "job.passSend", ["request"] = asked["request"]!.DeepClone(),
            ["signature"] = Convert.ToBase64String(signature), ["card"] = job.Card.DeepClone(),
        };
        // A session with an ML-DSA session key asks with both signatures.
        if (asked["request"]?["sessionMldsaKey"] is JsonValue) HeartbeatCore.AddMldsaKeys(this, send);
        JsonObject sent = Job.Ask(send);
        JsonObject answer = job.Store.Post("/job-pass", (JsonObject)sent["body"]!);
        JsonObject taken = Job.Ask("job.passTake", ("answer", answer.DeepClone()), ("agent", _did),
            ("key", job.Key!.DeepClone()), ("card", job.Card.DeepClone()));
        if (taken["jobPass"] is not JsonObject pass)
            throw new VouchException((answer["reasons"] as JsonArray)?.FirstOrDefault()?.ToString() ?? "its answer holds no pass for this agent");
        return job.Held = (JsonObject)pass.DeepClone();
    }

    /// <summary>
    /// The session proof of the signed call <paramref name="credential"/>, by this agent's session key:
    /// what a call under a card counted at a vitals service needs beside its job pass. Null before
    /// <see cref="StartHeartbeatsAt"/>. New in 5.1.0.
    /// </summary>
    public string? SessionProof(string credential)
    {
        if (RunningBeats() is not Beats beats) return null;
        JsonNode? key;
        lock (beats.JobLock) key = beats.Job?.Key?.DeepClone();
        if (key?["sessionSeed"] is not JsonNode seed) return null;
        // A session with an ML-DSA session key signs its proofs with both keys.
        JsonNode? secret = key["sessionMldsaSecretKey"];
        return Job.Ask("job.sessionProofBuild", ("call", JsonNode.Parse(credential)), ("sessionSeed", seed.DeepClone()),
            ("created", HeartbeatCore.Now()), ("postQuantum", secret is not null),
            ("mldsaSecretKey", secret?.DeepClone()), ("mldsaPublicKey", key["sessionMldsaPublicKey"]?.DeepClone()))
            ["sessionProof"]!.ToJsonString(TrustNative.Writing);
    }

    // What goes with a call under a job card that a vitals service counts: null for any other
    // call, and for an agent whose heartbeats do not run under a card.
    internal CheckCallOptions? PassesFor(string credential)
    {
        if (RunningBeats() is null || Job.PassContext(credential) is null) return null;
        return new CheckCallOptions { LivePass = JobPass(), SessionProof = SessionProof(credential) };
    }

    // The _meta of one signed call to an MCP server.
    private string CallMeta(string credential)
    {
        var meta = new JsonObject { ["com.vouch-protocol/credential"] = JsonNode.Parse(credential) };
        CheckCallOptions? passes = PassesFor(credential);
        if (passes?.LivePass is string pass) meta["com.vouch-protocol/live-pass"] = JsonNode.Parse(pass);
        if (passes?.SessionProof is string proof) meta["com.vouch-protocol/session-proof"] = JsonNode.Parse(proof);
        return meta.ToJsonString();
    }

    // The session's signed last heartbeat, best effort: without it the session lapses as before.
    // Gives back the session's key, when it had one.
    private static JsonNode? LastJobBeat(Beats beats, string session)
    {
        lock (beats.JobLock)
        {
            JobBeats? job = beats.Job;
            beats.Job = null;
            if (job?.Key?["sessionId"]?.ToString() != session) return null;
            if (beats.Session.IntervalIndex > 0 && !beats.Resend)
            {
                try
                {
                    job.Store.Post("/heartbeat", beats.Session.Build(end: true));
                }
                catch (Exception e) when (e is not OutOfMemoryException)
                {
                    // Nobody waits for this answer.
                }
            }
            return job.Key;
        }
    }
}
