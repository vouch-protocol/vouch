using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>One HTTP request, as your server received it (new in the next release).</summary>
public sealed class HttpCall
{
    /// <summary>"GET", "POST" and so on.</summary>
    public required string Method { get; init; }

    /// <summary>"http" or "https".</summary>
    public required string Scheme { get; init; }

    /// <summary>The path and query as the client sent them, such as "/items?page=2".</summary>
    public required string Target { get; init; }

    /// <summary>The path your router matched, decoded. Leave it out to read it from <see cref="Target"/>.</summary>
    public string? RoutePath { get; init; }

    /// <summary>Every header line, in order.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = Array.Empty<KeyValuePair<string, string>>();

    /// <summary>Your server's own host and port, for a request with no Host header.</summary>
    public (string Host, int Port)? Server { get; init; }

    /// <summary>
    /// Reads the request body: give it at most the number of bytes asked for, plus one more when there is more,
    /// and an empty array when the request has no body. Return null when something read the body before the guard.
    /// Without it the guard takes the body as gone, so a method that binds its body is refused.
    /// </summary>
    public Func<int, byte[]?>? ReadBody { get; init; }

    /// <summary>
    /// The client certificate your TLS layer verified, in DER, leaf first. A guard with
    /// <see cref="GuardOptions.PeerCertificate"/> reads the caller's workload from it, and from nothing else.
    /// </summary>
    public IReadOnlyList<byte[]>? PeerCertificate { get; init; }
}

/// <summary>The answer on one request (new in the next release).</summary>
public sealed class HttpDecision
{
    internal HttpDecision(Decision decision, int status, string contentType, string body, byte[]? requestBody)
    {
        Decision = decision;
        Status = status;
        ContentType = contentType;
        Body = body;
        RequestBody = requestBody;
    }

    /// <summary>The guard's answer.</summary>
    public Decision Decision { get; }

    /// <summary>Whether the handler may run.</summary>
    public bool Allowed => Decision.Allowed;

    /// <summary>200 when allowed, else 401, 403, 413 or 503.</summary>
    public int Status { get; }

    /// <summary>The type of <see cref="Body"/>. Empty when allowed.</summary>
    public string ContentType { get; }

    /// <summary>The refusal to send back, as JSON text. Empty when allowed.</summary>
    public string Body { get; }

    /// <summary>The bytes that were checked, when the guard read the body. Give these to the handler.</summary>
    public byte[]? RequestBody { get; }
}

/// <summary>
/// Checks an HTTP request before its handler runs (new in the next release).
/// <code>
/// var http = new HttpGuard(gate);
/// HttpDecision d = http.Check(new HttpCall { Method = ..., Scheme = ..., Target = rawTarget, Headers = lines, ReadBody = max => ... },
///                             action: "charge", amount: "total");
/// if (!d.Allowed) return Results.Text(d.Body, d.ContentType, statusCode: d.Status);
/// </code>
/// </summary>
public sealed class HttpGuard
{
    private readonly Guard _guard;

    /// <summary>A checker over <paramref name="guard"/>.</summary>
    public HttpGuard(Guard guard) => _guard = guard ?? throw new ArgumentNullException(nameof(guard));

    /// <summary>Whether <paramref name="call"/> may run. It never throws: what goes wrong is a refusal.</summary>
    /// <param name="call">The request as received.</param>
    /// <param name="action">The action a credential must name.</param>
    /// <param name="resource">What the route acts on, such as "reports" or "reports/{name}". Leave it out to bind the method, the URL and, for a method that carries one, the body.</param>
    /// <param name="parameters">The route's path parameters.</param>
    /// <param name="bindBody">Whether the default resource binds the body.</param>
    /// <param name="amount">What the request spends: a path parameter, a member of the JSON body, a query parameter, or "query:name".</param>
    /// <param name="header">The header that carries the credential.</param>
    /// <param name="livePassHeader">The header that carries a LivePass.</param>
    public HttpDecision Check(
        HttpCall call,
        string action,
        string? resource = null,
        IReadOnlyDictionary<string, string>? parameters = null,
        bool bindBody = true,
        string? amount = null,
        string header = "Vouch-Credential",
        string livePassHeader = "Vouch-Live-Pass")
        => _guard.CheckHttp(call, action, resource, parameters, bindBody, amount, header, livePassHeader);
}

public sealed partial class Guard
{
    // The call the core read from a request, with the workload from the client certificate alone: an ID that
    // came any other way never counts.
    private string WithHttpPeer(JsonElement call, IReadOnlyList<byte[]>? chain)
    {
        string? id = ReadPeer(chain);
        if (id is null && !call.TryGetProperty("peerSpiffeId", out _)) return call.GetRawText();
        JsonObject with = JsonNode.Parse(call.GetRawText())!.AsObject();
        with.Remove("peerSpiffeId");
        if (id is not null) with["peerSpiffeId"] = id;
        return with.ToJsonString();
    }

    private static readonly ConcurrentDictionary<string, bool> Advised = new();

    internal HttpDecision CheckHttp(
        HttpCall call, string action, string? resource, IReadOnlyDictionary<string, string>? parameters,
        bool bindBody, string? amount, string header, string livePassHeader)
    {
        byte[]? read = null;
        var seen = new JsonObject
        {
            ["action"] = action,
            ["logResource"] = call is null ? null : $"{call.Method} {call.Target?.Split('?')[0]}",
        };
        Decision decision = Answer("http", action, null, () =>
        {
            ArgumentNullException.ThrowIfNull(call);
            byte[]? body = null;
            string sent = "unread";
            for (int round = 0; round < 2; round++)
            {
                JsonElement asked = GuardNative.Parse(_core(GuardNative.Request("httpCall", w =>
                {
                    w.WriteString("policy", _policy);
                    w.WriteText("action", action);
                    w.WriteStartObject("request");
                    w.WriteText("method", call.Method);
                    w.WriteText("scheme", call.Scheme);
                    w.WriteText("target", call.Target);
                    w.WriteText("routePath", call.RoutePath);
                    w.WriteStartArray("headers");
                    foreach (KeyValuePair<string, string> line in call.Headers)
                    {
                        w.WriteStartArray();
                        w.WriteStringValue(line.Key);
                        w.WriteStringValue(line.Value);
                        w.WriteEndArray();
                    }
                    w.WriteEndArray();
                    if (call.Server is { } server)
                    {
                        w.WriteStartObject("server");
                        w.WriteString("host", server.Host);
                        w.WriteNumber("port", server.Port);
                        w.WriteEndObject();
                    }
                    else
                    {
                        w.WriteNull("server");
                    }
                    if (body is not null)
                    {
                        w.WriteStartObject("body");
                        w.WriteBase64String("b64", body);
                        w.WriteEndObject();
                    }
                    else
                    {
                        w.WriteString("body", sent);
                    }
                    w.WriteEndObject();
                    w.WriteStartObject("route");
                    w.WriteText("resource", resource);
                    w.WriteStartObject("params");
                    foreach ((string name, string value) in parameters ?? new Dictionary<string, string>()) w.WriteString(name, value);
                    w.WriteEndObject();
                    w.WriteBoolean("bindBody", bindBody);
                    w.WriteText("amount", amount);
                    w.WriteText("header", header);
                    w.WriteText("livePassHeader", livePassHeader);
                    w.WriteEndObject();
                })));
                string? next = asked.Text("next");
                if (next == "body")
                {
                    int limit = asked.GetProperty("limit").GetInt32();
                    byte[]? got = call.ReadBody?.Invoke(limit);
                    if (got is null) sent = "gone";
                    else if (got.Length > limit) sent = "tooLarge";
                    else body = read = got;
                    continue;
                }
                foreach (JsonElement advice in asked.GetProperty("advice").EnumerateArray())
                {
                    string text = "Vouch Protocol: " + advice.GetString();
                    if (Advised.Count < 1000 && Advised.TryAdd(text, true)) _say("warning", text);
                }
                if (next == "done") return Decision.Read(asked.GetProperty("decision"));
                JsonElement made = asked.GetProperty("call");
                Shown(seen, ToolSeen(made));
                return DecideRaw(asked.GetProperty("credential").GetString(), WithHttpPeer(made, call.PeerCertificate), default);
            }
            throw new JsonException("the body was asked for twice");
        }, seen);
        if (decision.Allowed) return new HttpDecision(decision, 200, "", "", read);
        try
        {
            JsonElement answer = GuardNative.Parse(_core(GuardNative.Request("httpAnswer", w =>
            {
                w.WriteStartObject("decision");
                w.WriteText("reason", decision.Reason);
                w.WriteText("detail", decision.Detail);
                w.WriteEndObject();
                w.WriteText("action", action);
            })));
            return new HttpDecision(decision, answer.GetProperty("status").GetInt32(), answer.Text("contentType")!, answer.Text("body")!, read);
        }
        catch (Exception)
        {
            return new HttpDecision(decision, 403, "application/json", "{\"error\":\"refused\"}", read);
        }
    }
}
