using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace VouchProtocol.Core;

/// <summary>The sidecar refused a request, or could not be reached (status 0).</summary>
public sealed class SidecarException : Exception
{
    public SidecarException(int status, string reason)
        : base(status != 0 ? $"sidecar answered {status}: {reason}" : reason)
    {
        Status = status;
        Reason = reason;
    }

    public int Status { get; }

    public string Reason { get; }

    /// <summary>What to do next, or null.</summary>
    public string? Help => Vouch.HelpFor(Reason);

    /// <summary>One fixed word when a grant is the reason, or null.</summary>
    public string? Code => Vouch.CodeFor(Reason);
}

/// <summary>What <see cref="SidecarClient.SignAsync"/> can also say.</summary>
public sealed class SidecarSignOptions
{
    public int? ValidSeconds { get; init; }

    /// <summary>The grant, or the grant chain root first, to act under, as JSON.</summary>
    public string? ParentCredential { get; init; }

    public int? ReputationScore { get; init; }

    public string? CredentialStatus { get; init; }

    /// <summary>Ask for post-quantum signatures too. Default: true. False asks for the Ed25519 signature alone.</summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>
/// Asks the signing sidecar to sign, so the key stays out of this program. A
/// token goes over https to any host, and over plain http only to a nearby
/// sidecar: this machine, a private or link-local address, or a one-word name
/// whose addresses are all filtered to those. No proxy is used and no redirect
/// is followed.
/// </summary>
public sealed class SidecarClient
{
    private readonly string _url;
    private readonly string? _token;
    private readonly bool _fromFile;
    private readonly double _timeoutSeconds;
    private readonly VouchNetwork _network;
    private readonly string? _problem;

    /// <param name="url">The sidecar's address. Left out, VOUCH_SIDECAR_URL, else http://127.0.0.1:8877.</param>
    /// <param name="token">The bearer token; "" for none. Left out, VOUCH_SIDECAR_TOKEN, else the saved token file, which is sent to this machine only.</param>
    /// <param name="timeoutSeconds">How long one call may take; infinity for no limit.</param>
    public SidecarClient(string? url = null, string? token = null, double timeoutSeconds = 10, VouchNetwork? network = null)
    {
        string? fromEnvironment = Environment.GetEnvironmentVariable("VOUCH_SIDECAR_URL");
        _url = (!string.IsNullOrEmpty(url) ? url : !string.IsNullOrEmpty(fromEnvironment) ? fromEnvironment : "http://127.0.0.1:8877").TrimEnd('/');
        _network = network ?? new VouchNetwork();
        if (double.IsNaN(timeoutSeconds) || timeoutSeconds < 0) throw new ArgumentException("timeout is a number of seconds, or infinity for no limit");
        _timeoutSeconds = timeoutSeconds;
        if (token is not null)
        {
            _token = token.Trim();
            return;
        }
        _token = Environment.GetEnvironmentVariable("VOUCH_SIDECAR_TOKEN")?.Trim();
        if (!string.IsNullOrEmpty(_token)) return;
        try
        {
            _token = AgentIdentity.CoreStore(new JsonObject { ["fn"] = "sidecarToken" })["token"]?.GetValue<string>();
            _fromFile = _token is not null;
        }
        catch (VouchException e)
        {
            _problem = e.Message;
        }
    }

    /// <summary>Ask the sidecar to sign <paramref name="intent"/> (JSON). Returns the credential, or the whole grant chain when the intent names a delegatee.</summary>
    public Task<string> SignAsync(string intent, SidecarSignOptions? options = null)
    {
        options ??= new SidecarSignOptions();
        var body = new JsonObject { ["intent"] = Read(intent, "intent") };
        if (options.ValidSeconds is int valid) body["validSeconds"] = valid;
        if (options.ParentCredential is string parent) body["parentCredential"] = Read(parent, "parent_credential");
        if (options.ReputationScore is int score) body["reputationScore"] = score;
        if (options.CredentialStatus is string status) body["credentialStatus"] = Read(status, "credential_status");
        return Call("POST", options.PostQuantum ? "/sign/hybrid" : "/sign", body);
    }

    /// <summary>Ask the sidecar to sign a piece of text.</summary>
    public Task<string> SignContentAsync(string content) => Call("POST", "/sign/content", new JsonObject { ["content"] = content });

    public Task<string> HealthAsync() => Call("GET", "/health", null);

    public Task<string> DidAsync() => Call("GET", "/did", null);

    public Task<string> PublicKeysAsync() => Call("GET", "/pubkey", null);

    private static JsonNode Read(string json, string name)
    {
        try { return JsonNode.Parse(json) ?? throw new JsonException(); }
        catch (JsonException) { throw new SidecarException(0, name + " is not valid JSON"); }
    }

    private async Task<string> Call(string method, string path, JsonObject? body)
    {
        if (_problem is not null) throw new SidecarException(0, _problem);
        SidecarException Unreachable(string why) => new(0, $"cannot reach the sidecar at {_url}: {why}");
        JsonObject at;
        try
        {
            at = AgentIdentity.CoreRule(new JsonObject
            {
                ["fn"] = "sidecarRequest", ["url"] = _url, ["method"] = method, ["path"] = path, ["body"] = body,
                ["token"] = string.IsNullOrEmpty(_token) ? null : _token, ["savedToken"] = _fromFile,
            }.ToJsonString());
        }
        catch (VouchException e) { throw new SidecarException(0, e.Message); }
        if (at["refusal"] is JsonNode refused) throw new SidecarException(0, refused.GetValue<string>());
        string host = at["host"]!.GetValue<string>();
        int port = at["port"]!.GetValue<int>();
        using var stop = double.IsPositiveInfinity(_timeoutSeconds) || _timeoutSeconds > 1_000_000
            ? new CancellationTokenSource()
            : new CancellationTokenSource(TimeSpan.FromSeconds(_timeoutSeconds));
        try
        {
            IPAddress[] found = at["addresses"] is JsonArray given
                ? Parse(given)
                : await _network.Addresses(host, stop.Token).ConfigureAwait(false);
            if (at["privateOnly"] is not null)
            {
                var ips = new JsonArray();
                foreach (IPAddress ip in found) ips.Add(ip.ToString());
                JsonObject kept = AgentIdentity.CoreRule(new JsonObject { ["fn"] = "nearbyAddresses", ["ips"] = ips, ["host"] = host }.ToJsonString());
                if (kept["refusal"] is JsonNode why) throw new SidecarException(0, why.GetValue<string>());
                found = Parse((JsonArray)kept["ips"]!);
            }
            byte[] bytes = Convert.FromBase64String(at["bytesB64"]!.GetValue<string>());
            try
            {
                await using Stream stream = await _network.Open(found, port, host, at["tls"]!.GetValue<bool>(), stop.Token).ConfigureAwait(false);
                string text = await VouchNetwork.Exchange(stream, bytes, "sidecar", stop.Token).ConfigureAwait(false);
                try { using JsonDocument read = JsonDocument.Parse(text); }
                catch (JsonException) { throw Unreachable("the answer cannot be read as JSON"); }
                return text;
            }
            finally
            {
                Array.Clear(bytes);
            }
        }
        catch (SafeFetchException e) when (e.Status >= 400 && e.Status < 600)
        {
            string why = e.Message;
            if (e.Status == 401 && !string.IsNullOrEmpty(_token) && at["tokenSent"]?.GetValue<bool>() != true)
                why += " (the token in ~/.vouch/sidecar-token is sent only to a sidecar on this machine: pass the token as token or VOUCH_SIDECAR_TOKEN)";
            throw new SidecarException(e.Status, why);
        }
        catch (OperationCanceledException) { throw Unreachable($"it did not answer within {_timeoutSeconds} seconds"); }
        // ArgumentException: a host name TLS cannot write.
        catch (Exception e) when (e is SafeFetchException or IOException or SocketException or VouchException or ArgumentException or System.Security.Authentication.AuthenticationException)
        {
            throw Unreachable(e.Message);
        }
    }

    private static IPAddress[] Parse(JsonArray given)
    {
        var out_ = new IPAddress[given.Count];
        for (int i = 0; i < given.Count; i++) out_[i] = IPAddress.Parse(given[i]!.GetValue<string>());
        return out_;
    }
}
