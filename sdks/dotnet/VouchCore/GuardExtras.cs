using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>
/// Where your own revocations are kept. <see cref="MemoryRevocationStore"/> keeps them in this
/// process. Write your own over Redis or a database to share them between servers, or to keep
/// them over a restart.
/// </summary>
public interface IRevocationStore
{
    /// <summary>Whether <paramref name="did"/> is revoked now. Throw when the store cannot say: the guard then refuses the call.</summary>
    bool IsRevoked(string did);

    /// <summary>Revoke a DID, at once or from a time.</summary>
    void Revoke(string did, DateTimeOffset? effectiveFrom);

    /// <summary>Take a DID off the list.</summary>
    void Reinstate(string did);
}

/// <summary>Revocations kept in this process. They are gone after a restart.</summary>
public sealed class MemoryRevocationStore : IRevocationStore
{
    private readonly object _lock = new();
    // By DID, the moment from which the revocation counts.
    private readonly Dictionary<string, DateTimeOffset?> _own = new(StringComparer.Ordinal);
    private readonly Func<DateTimeOffset> _clock;

    /// <param name="clock">The time now. Leave it out for the computer's clock.</param>
    public MemoryRevocationStore(Func<DateTimeOffset>? clock = null) => _clock = clock ?? (() => DateTimeOffset.UtcNow);

    /// <inheritdoc/>
    public bool IsRevoked(string did)
    {
        DateTimeOffset now = _clock();
        lock (_lock) return _own.TryGetValue(did, out DateTimeOffset? from) && (from is null || now >= from);
    }

    /// <inheritdoc/>
    public void Revoke(string did, DateTimeOffset? effectiveFrom)
    {
        lock (_lock) _own[did] = effectiveFrom;
    }

    /// <inheritdoc/>
    public void Reinstate(string did)
    {
        lock (_lock) _own.Remove(did);
    }
}

/// <summary>
/// DIDs you revoked, and the lists that domains publish about their own agents.
/// Give it to a guard as <c>new GuardOptions { RevocationRegistry = registry.IsRevoked }</c>.
/// </summary>
public sealed class RevocationRegistry
{
    private readonly IRevocationStore _own;
    private readonly Func<string, (int Status, byte[] Body)>? _fetch;
    private readonly Func<DateTimeOffset> _clock;

    /// <param name="domainLists">
    /// Also ask the domain of a did:web or did:webvh for its list at <c>/.well-known/did-revocations.json</c>.
    /// It gets one https address and gives the HTTP status and the body. Follow no redirect, limit the
    /// time and the size, and throw when it cannot.
    /// </param>
    /// <param name="clock">The time now. Leave it out for the computer's clock.</param>
    /// <param name="store">Where your own revocations are kept. Leave it out to keep them in memory.</param>
    public RevocationRegistry(Func<string, (int Status, byte[] Body)>? domainLists = null, Func<DateTimeOffset>? clock = null,
        IRevocationStore? store = null)
    {
        _fetch = domainLists;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _own = store ?? new MemoryRevocationStore(_clock);
    }

    /// <summary>Revoke a DID, at once or from a time.</summary>
    public void Revoke(string did, DateTimeOffset? effectiveFrom = null) => _own.Revoke(did, effectiveFrom);

    /// <summary>Take a DID off your own list. A domain's list is not changed.</summary>
    public void Reinstate(string did) => _own.Reinstate(did);

    /// <summary>Whether <paramref name="did"/> is revoked.</summary>
    /// <exception cref="Exception">Nobody knows: the list cannot be fetched or used.</exception>
    public bool IsRevoked(string did)
    {
        if (_own.IsRevoked(did)) return true;
        DateTimeOffset now = _clock();
        if (_fetch is null) return false;
        JsonElement address = GuardNative.Parse(GuardNative.GuardRules(GuardNative.Request("registryAddress", w => w.WriteText("did", did))));
        if (address.GetProperty("url").GetString() is not string url) return false;
        (int status, byte[] body) = _fetch(url);
        JsonElement read = GuardNative.Parse(GuardNative.GuardRules(GuardNative.Request("registryRead", w =>
        {
            w.WriteText("did", did);
            w.WriteNumber("status", status);
            w.WriteStartObject("body");
            w.WriteBase64String("b64", body);
            w.WriteEndObject();
            w.WriteString("now", Guard.Time(now));
        })));
        return read.GetProperty("revoked").GetBoolean();
    }
}

/// <summary>
/// The highest authority epoch verified for each DID, from the AuthorityStates its trusted
/// authorities publish. Give it to a guard as <see cref="GuardOptions.AuthorityEpochs"/>: each
/// grant of a chain must then hold its delegate's current epoch.
/// </summary>
public sealed class AuthorityEpochs
{
    private const string Refused = "the authority state does not verify under a trusted authority";

    private readonly string _trusted;
    private readonly bool _requirePostQuantum;
    private readonly object _lock = new();
    // Subject DID, then authority DID: the highest epoch it said.
    private readonly Dictionary<string, Dictionary<string, long>> _highest = new(StringComparer.Ordinal);

    /// <param name="trustedJson"><c>{authority DID: {"ed25519": base64 key or null for a did:key, "mldsa": "u" Multikey}}</c>:
    /// the authorities whose states count, with both their keys. A key alone (base64, or null), or a list of did:key
    /// DIDs, names the Ed25519 key only, for authorities that sign with one.</param>
    /// <param name="requirePostQuantum">Ask for both signatures (true by default). False takes states with one
    /// signature, from an authority on 5.0.0 or older (new in 5.1.0).</param>
    /// <exception cref="VouchException">Nobody is named, or it cannot be read.</exception>
    public AuthorityEpochs(string trustedJson, bool requirePostQuantum = true)
    {
        _requirePostQuantum = requirePostQuantum;
        bool some;
        try
        {
            using JsonDocument read = JsonDocument.Parse(trustedJson);
            some = read.RootElement.ValueKind == JsonValueKind.Object ? read.RootElement.EnumerateObject().Any()
                : read.RootElement.ValueKind == JsonValueKind.Array && read.RootElement.GetArrayLength() > 0;
        }
        catch (JsonException)
        {
            throw new VouchException("trustedAuthorities cannot be read");
        }
        if (!some) throw new VouchException("trustedAuthorities is empty");
        _trusted = trustedJson;
    }

    /// <summary>Verify a state (JSON text) under a trusted authority and keep its epoch.</summary>
    /// <returns>Its subject's highest epoch, which never goes down.</returns>
    /// <exception cref="VouchException">The state does not verify under a trusted authority.</exception>
    public long Publish(string stateJson)
    {
        var request = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(request))
        {
            w.WriteStartObject();
            w.WriteJson("trustedAuthorities", _trusted);
            w.WriteString("nowIso", Guard.Time(DateTimeOffset.UtcNow));
            w.WriteNumber("clockSkewSeconds", 30);
            w.WriteBoolean("requirePostQuantum", _requirePostQuantum);
            w.WriteEndObject();
        }
        if (stateJson.Contains('\0')) throw new VouchException(Refused);
        JsonElement answer = GuardNative.Parse(Vouch.VerifyAuthorityStateBound(stateJson, Encoding.UTF8.GetString(request.WrittenSpan)));
        if (!answer.GetProperty("valid").GetBoolean()) throw new VouchException(Refused);
        JsonElement passport = answer.GetProperty("passport");
        string subject = passport.GetProperty("subjectDid").GetString()!;
        string issuer = passport.GetProperty("issuerDid").GetString()!;
        long epoch = passport.GetProperty("authorityEpoch").GetInt64();
        lock (_lock)
        {
            if (!_highest.TryGetValue(subject, out Dictionary<string, long>? said)) _highest[subject] = said = new(StringComparer.Ordinal);
            said[issuer] = said.TryGetValue(issuer, out long before) ? Math.Max(before, epoch) : epoch;
            return said.Values.Max();
        }
    }

    /// <summary>The highest epoch verified for <paramref name="did"/>, or null when none was.</summary>
    public long? Epoch(string did)
    {
        lock (_lock) return _highest.TryGetValue(did, out Dictionary<string, long>? said) ? said.Values.Max() : null;
    }

    /// <summary>What each authority said of <paramref name="did"/>.</summary>
    internal IReadOnlyDictionary<string, long> Said(string did)
    {
        lock (_lock) return _highest.TryGetValue(did, out Dictionary<string, long>? said) ? new Dictionary<string, long>(said) : new Dictionary<string, long>();
    }
}

/// <summary>
/// The SPIFFE bindings a guard accepts. Give it to a guard as <see cref="GuardOptions.Spiffe"/>,
/// and set <see cref="Call.PeerSpiffeId"/> on each call.
/// </summary>
public sealed class SpiffeBindings
{
    private const int MaxFile = 8 * 1024 * 1024;

    private readonly string[] _bindings;
    private readonly string? _file;

    /// <summary>The binding credentials themselves, each as JSON.</summary>
    public SpiffeBindings(params string[] bindingsJson) => _bindings = (string[])bindingsJson.Clone();

    private SpiffeBindings(string file, bool fromFile)
    {
        _bindings = Array.Empty<string>();
        _file = file;
    }

    /// <summary>The file that <c>vouch bind</c> writes. It is read at every check.</summary>
    public static SpiffeBindings FromFile(string path) => new(path, true);

    /// <summary>The only trust domains accepted. Null: any.</summary>
    public IReadOnlyList<string>? TrustDomains { get; init; }

    /// <summary>Also accept a binding that comes with the call.</summary>
    public bool AcceptPresented { get; init; }

    /// <summary>Allowed clock drift for a binding's window.</summary>
    public ulong ClockSkewSeconds { get; init; } = 30;

    /// <summary>As the core takes them. It throws for a binding that is not JSON.</summary>
    internal string ToJson()
    {
        var text = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(text))
        {
            w.WriteStartObject();
            w.WriteStartArray("bindings");
            foreach (string one in _bindings) w.WriteRawValue(one);
            // While the file cannot be used, nothing in it counts.
            foreach (string one in ReadFile()) w.WriteRawValue(one);
            w.WriteEndArray();
            if (TrustDomains is null) w.WriteNull("trustDomains");
            else w.WriteTexts("trustDomains", TrustDomains);
            w.WriteBoolean("acceptPresented", AcceptPresented);
            w.WriteNumber("clockSkewSeconds", ClockSkewSeconds);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(text.WrittenSpan);
    }

    private List<string> ReadFile()
    {
        var none = new List<string>();
        if (_file is null) return none;
        try
        {
            // A pipe has no length, and opening one could wait for ever.
            var info = new FileInfo(_file);
            if (!info.Exists || info.Length == 0 || (File.ResolveLinkTarget(_file, true) is FileInfo end && end.Length == 0)) return none;
            byte[] read;
            using (var stream = new FileStream(_file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                var buffer = new MemoryStream();
                var block = new byte[16384];
                for (int got; (got = stream.Read(block, 0, block.Length)) > 0;)
                {
                    buffer.Write(block, 0, got);
                    if (buffer.Length > MaxFile) return none;
                }
                read = buffer.ToArray();
            }
            string text = GuardNative.Utf8.GetString(read).TrimStart('\uFEFF');
            using JsonDocument document = JsonDocument.Parse(text);
            JsonElement root = document.RootElement;
            if (!OneReading(root)) return none;
            return root.ValueKind switch
            {
                JsonValueKind.Array => root.EnumerateArray().Select(b => b.GetRawText()).ToList(),
                JsonValueKind.Object => new List<string> { root.GetRawText() },
                _ => none,
            };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or ArgumentException or NotSupportedException)
        {
            return none;
        }
    }

    /// <summary>Whether no object names a thing twice.</summary>
    private static bool OneReading(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Array) return value.EnumerateArray().All(OneReading);
        if (value.ValueKind != JsonValueKind.Object) return true;
        var names = new HashSet<string>(StringComparer.Ordinal);
        return value.EnumerateObject().All(m => names.Add(m.Name) && OneReading(m.Value));
    }
}

/// <summary>What the Hasura webhook answers a request with.</summary>
/// <param name="Allowed">Whether the request passed the guard.</param>
/// <param name="Status">200 or 401.</param>
/// <param name="Body">The JSON body: the session variables, or <c>{"error": reason}</c>.</param>
public sealed record HasuraResponse(bool Allowed, int Status, string Body)
{
    /// <summary>The type of the body.</summary>
    public string ContentType => "application/json";
}

/// <summary>
/// The auth webhook Hasura GraphQL Engine calls for each request. Serve <see cref="Authenticate"/>
/// with the server of your choice.
/// </summary>
public sealed class HasuraWebhook
{
    private readonly Guard _guard;
    private readonly string _resource;
    private readonly string _roles;

    /// <param name="guard">The guard that decides.</param>
    /// <param name="resource">The GraphQL endpoint URL the agents sign for.</param>
    /// <param name="rolesJson">Which signer has which role: <c>{"didRoles", "orgRoles", "orgPrefixRoles", "defaultRole", "delegatedRole"}</c>, or null.</param>
    /// <exception cref="PolicyException">No resource, or a policy with no target.</exception>
    /// <exception cref="VouchException">Roles that cannot be read.</exception>
    public HasuraWebhook(Guard guard, string resource, string? rolesJson = null)
    {
        ArgumentNullException.ThrowIfNull(guard);
        if (string.IsNullOrEmpty(resource)) throw new PolicyException("HasuraWebhook needs resource: the GraphQL endpoint URL agents sign for");
        if (string.IsNullOrEmpty(guard.Target)) throw new PolicyException("the policy has no target, the name callers sign for");
        _guard = guard;
        _resource = resource;
        _roles = rolesJson ?? "null";
        // Roles that cannot be read are found now, not at the first request.
        Session(w =>
        {
            w.WriteBoolean("allowed", false);
            w.WriteNull("reason");
        });
    }

    /// <summary>The request header that carries the credential, when it is not <c>Vouch-Credential</c>.</summary>
    public string? Header { get; init; }

    /// <summary>Decide one request from its header lines, one pair for each line. It never throws.</summary>
    public HasuraResponse Authenticate(IEnumerable<(string Name, string Value)> headers)
    {
        var refused = new HasuraResponse(false, 401, "{\"error\":\"" + GuardReason.DidNotVerify + "\"}");
        try
        {
            JsonElement read = GuardNative.Parse(_guard.Core(GuardNative.Request("hasuraCall", w =>
            {
                w.WriteStartArray("headers");
                foreach ((string name, string value) in headers)
                {
                    w.WriteStartArray();
                    w.WriteStringValue(GuardNative.Utf8.GetBytes(name));
                    w.WriteStringValue(GuardNative.Utf8.GetBytes(value));
                    w.WriteEndArray();
                }
                w.WriteEndArray();
                w.WriteText("resource", _resource);
                // The DIDs that have a role here: the guard then takes no key for
                // one of them that only a grant further down names.
                w.WriteJson("roles", _roles);
                if (Header is not null) w.WriteText("header", Header);
            })));
            Decision decision = _guard.DecideHasura(read.GetProperty("credential").GetString(), read.GetProperty("call"));
            JsonElement answer = Session(w =>
            {
                w.WriteBoolean("allowed", decision.Allowed);
                w.WriteText("reason", decision.Reason);
                w.WritePropertyName("passport");
                if (decision.Passport.ValueKind == JsonValueKind.Undefined) w.WriteNullValue();
                else decision.Passport.WriteTo(w);
            });
            if (answer.GetProperty("allowed").GetBoolean() != decision.Allowed) return refused;
            return new HasuraResponse(decision.Allowed, answer.GetProperty("status").GetInt32(), answer.GetProperty("body").GetString()!);
        }
        catch (Exception)
        {
            return refused;
        }
    }

    private JsonElement Session(Action<Utf8JsonWriter> decision)
        => GuardNative.Parse(_guard.Core(GuardNative.Request("hasuraSession", w =>
        {
            w.WriteStartObject("decision");
            decision(w);
            w.WriteEndObject();
            w.WriteJson("roles", _roles);
        })));
}
