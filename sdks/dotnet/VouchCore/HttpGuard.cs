using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>One HTTP request, as your server received it (new in 5.1.0).</summary>
public sealed class HttpCall
{
    /// <summary>"GET", "POST" and so on.</summary>
    public required string Method { get; init; }

    /// <summary>"http" or "https".</summary>
    public required string Scheme { get; init; }

    /// <summary>
    /// The path and query as the client sent them, such as "/items?page=2". In ASP.NET Core, that is
    /// <c>context.Features.Get&lt;IHttpRequestFeature&gt;()!.RawTarget</c>. Do not build it from PathBase and Path: those
    /// are decoded, so a "?" that the client wrote as "%3F" would start the query in another place.
    /// </summary>
    public required string Target { get; init; }

    /// <summary>
    /// The path your router matched, decoded: <c>context.Request.Path.Value</c> in ASP.NET Core. It must be the end of
    /// the path in <see cref="Target"/>, or the request is refused. Give it, so that a target that names another path
    /// than the one your router took is found.
    /// </summary>
    public string? RoutePath { get; init; }

    /// <summary>Every header line, in order.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = Array.Empty<KeyValuePair<string, string>>();

    /// <summary>Your server's own host and port, for a request with no Host header.</summary>
    public (string Host, int Port)? Server { get; init; }

    /// <summary>
    /// Reads the request body: give it at most the number of bytes asked for, plus one more when there is more,
    /// and an empty array when the request has no body. Return null, or throw, when the body cannot be read, or
    /// something read it before the guard: the request is then refused. Without it, a request that needs its body or
    /// says it has one is refused. Give it for every method: over HTTP/2 a GET can have a body that its headers do
    /// not mention, and the guard cannot see it.
    /// </summary>
    public Func<int, byte[]?>? ReadBody { get; init; }

    /// <summary>
    /// The client certificate your TLS layer verified, in DER, leaf first. A guard with
    /// <see cref="GuardOptions.PeerCertificate"/> reads the caller's workload from it, and from nothing else.
    /// </summary>
    public IReadOnlyList<byte[]>? PeerCertificate { get; init; }
}

/// <summary>What one route asks of a request (new in 5.1.0).</summary>
public sealed class HttpRoute
{
    private readonly string? _resource;
    private readonly string? _amount;

    /// <summary>A route whose requests need a credential for <paramref name="action"/>.</summary>
    public HttpRoute(string action) => Action = action ?? throw new ArgumentNullException(nameof(action));

    /// <summary>What a credential must name.</summary>
    public string Action { get; }

    /// <summary>
    /// What the route acts on, such as "reports" or "reports/{name}". Leave it out to bind the method, the URL and,
    /// for a method that carries one, the body.
    /// </summary>
    /// <exception cref="ArgumentException">The template could not work, such as "files/{path...}".</exception>
    public string? Resource
    {
        get => _resource;
        init => _resource = Checked("resource", value);
    }

    /// <summary>The route's path parameters.</summary>
    public IReadOnlyDictionary<string, string> Parameters { get; init; } = new Dictionary<string, string>();

    /// <summary>Whether the default resource binds the body.</summary>
    public bool BindBody { get; init; } = true;

    /// <summary>
    /// What the request spends. "total" is the path parameter of that name in <see cref="Parameters"/>, or else a
    /// member of the JSON body, or a query parameter on a GET. To say the place yourself, write "path:total",
    /// "body:total" or "query:total". Take it in the handler with [FromRoute], [FromBody] or [FromQuery], so that
    /// no other place can say another one.
    /// </summary>
    /// <exception cref="ArgumentException">This is no name.</exception>
    public string? Amount
    {
        get => _amount;
        init => _amount = Checked("amount", value);
    }

    /// <summary>
    /// Whether the handler never takes the amount from the body. Set it on a route with its amount in the URL that
    /// takes a body the guard cannot look into, such as an upload. Such a body is refused otherwise. A plain name is
    /// then a path parameter only. With "body:total" it changes nothing.
    /// </summary>
    public bool BodyHasNoAmount { get; init; }

    /// <summary>
    /// Whether a route with <see cref="Resource"/>, or with <see cref="BindBody"/> off, takes a credential from the JSON
    /// body too, as any other route does. The guard then reads every body to its end, and refuses one that is not plain
    /// JSON or is over the limit, a body sent with a GET, and a request that uses both places (new in 5.1.0).
    /// </summary>
    public bool BodyCredential { get; init; }

    /// <summary>
    /// Whether the handler takes its path parameters from the path alone, with [FromRoute]. An MVC action without it
    /// takes a form field of the same name first. So the guard reads the fields of a form or an upload, and refuses one
    /// where a field named in <see cref="Resource"/> has another value than the path, or where it cannot read a field's
    /// name. A photo or another file is fine. The whole upload has to fit in the policy's credential.maxBytes. Set this
    /// when every path parameter has [FromRoute]: the guard then does not look into the form for this.
    /// </summary>
    public bool PathOnly { get; init; }

    /// <summary>The header that carries the credential.</summary>
    public string Header { get; init; } = "Vouch-Credential";

    /// <summary>The header that carries a LivePass.</summary>
    public string LivePassHeader { get; init; } = "Vouch-Live-Pass";

    private static string? Checked(string member, string? value)
    {
        string? problem = GuardNative.Parse(GuardNative.GuardRules(
            GuardNative.Request("httpRoute", w => w.WriteText(member, value)))).Text("problem");
        return problem is null ? value : throw new ArgumentException(problem);
    }
}

/// <summary>The answer on one request (new in 5.1.0).</summary>
public sealed class HttpDecision
{
    internal HttpDecision(Decision decision, int status, string contentType, string body, byte[]? requestBody, bool lookedInBody)
    {
        Decision = decision;
        Status = status;
        ContentType = contentType;
        Body = body;
        RequestBody = requestBody;
        LookedInBody = lookedInBody;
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

    /// <summary>
    /// Whether the guard looked for a credential in the body. When it is false, nobody checked a "vouchProtocol" member
    /// there, so do not use one (new in 5.1.0).
    /// </summary>
    public bool LookedInBody { get; }
}

/// <summary>
/// Checks an HTTP request before its handler runs (new in 5.1.0).
/// <code>
/// var http = new HttpGuard(gate);
/// HttpDecision d = http.Check(new HttpCall { Method = ..., Scheme = ..., Target = rawTarget, Headers = lines, ReadBody = max => ... },
///                             new HttpRoute("charge") { Amount = "body:total" });
/// if (!d.Allowed) return Results.Text(d.Body, d.ContentType, statusCode: d.Status);
/// </code>
/// </summary>
public sealed class HttpGuard
{
    private readonly Guard _guard;

    /// <summary>A checker over <paramref name="guard"/>.</summary>
    public HttpGuard(Guard guard) => _guard = guard ?? throw new ArgumentNullException(nameof(guard));

    /// <summary>Whether <paramref name="call"/> may run. It never throws for what a request holds: that is a refusal.</summary>
    /// <param name="call">The request as received.</param>
    /// <param name="route">What the route asks for.</param>
    public HttpDecision Check(HttpCall call, HttpRoute route) => _guard.CheckHttp(call, route);
}

public sealed partial class Guard
{
    private static readonly ConcurrentDictionary<string, bool> Advised = new();

    internal HttpDecision CheckHttp(HttpCall call, HttpRoute route)
    {
        ArgumentNullException.ThrowIfNull(route);
        string action = route.Action;
        byte[]? read = null;
        bool looked = false;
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
                    w.WriteText("resource", route.Resource);
                    w.WriteStartObject("params");
                    foreach ((string name, string value) in route.Parameters) w.WriteString(name, value);
                    w.WriteEndObject();
                    w.WriteBoolean("bindBody", route.BindBody);
                    w.WriteText("amount", route.Amount);
                    w.WriteBoolean("bodyHasNoAmount", route.BodyHasNoAmount);
                    w.WriteBoolean("bodyCredential", route.BodyCredential);
                    w.WriteText("amountLine", "Amount = \"{}\"");
                    w.WriteStartArray("overPath");
                    if (!route.PathOnly) w.WriteStringValue("form");
                    w.WriteEndArray();
                    w.WriteText("header", route.Header);
                    w.WriteText("livePassHeader", route.LivePassHeader);
                    w.WriteEndObject();
                })));
                string? next = asked.Text("next");
                if (next == "body")
                {
                    int limit = asked.GetProperty("limit").GetInt32();
                    byte[]? got = call.ReadBody?.Invoke(limit);
                    if (got is null) sent = call.ReadBody is null ? "gone" : "failed";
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
                looked = asked.GetProperty("lookedInBody").GetBoolean();
                JsonElement made = asked.GetProperty("call");
                Shown(seen, ToolSeen(made));
                return DecideRaw(asked.GetProperty("credential").GetString(), WithPeer(made.GetRawText(), call.PeerCertificate), default);
            }
            throw new JsonException("the body was asked for twice");
        }, seen);
        if (decision.Allowed) return new HttpDecision(decision, 200, "", "", read, looked);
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
            return new HttpDecision(decision, answer.GetProperty("status").GetInt32(), answer.Text("contentType")!, answer.Text("body")!, read, looked);
        }
        catch (Exception)
        {
            return new HttpDecision(decision, 403, "application/json", "{\"error\":\"refused\"}", read, looked);
        }
    }
}
