using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace VouchProtocol.Core;

/// <summary>A fetch the rules refuse, or one that failed.</summary>
public sealed class SafeFetchException : Exception
{
    public SafeFetchException(string message, int status = 0) : base(message) => Status = status;

    /// <summary>The HTTP status, when the server answered with one that is refused; else 0.</summary>
    public int Status { get; }

    /// <summary>The server answered, and it is no document or log.</summary>
    internal bool Unusable { get; init; }
}

/// <summary>
/// How names are looked up and connections are made. Left as it is, it uses the
/// system's. Connect is only ever given an address that has passed the checks,
/// and certificates are always checked for the host of the address.
/// </summary>
public sealed class VouchNetwork
{
    public Func<string, CancellationToken, Task<IPAddress[]>>? Resolve { get; init; }

    public Func<IPAddress, int, CancellationToken, Task<Stream>>? Connect { get; init; }

    // For tests only: how a certificate is judged.
    internal RemoteCertificateValidationCallback? Certificate { get; init; }

    internal async Task<IPAddress[]> Addresses(string host, CancellationToken stop)
    {
        if (IPAddress.TryParse(host, out IPAddress? one)) return new[] { one };
        try
        {
            return Resolve is null
                ? await Dns.GetHostAddressesAsync(host, stop).ConfigureAwait(false)
                : await Resolve(host, stop).WaitAsync(stop).ConfigureAwait(false);
        }
        catch (SocketException e)
        {
            throw new IOException("the host could not be resolved: " + e.Message);
        }
    }

    // Connect to the first address that answers, then TLS when asked.
    internal async Task<Stream> Open(IPAddress[] addresses, int port, string host, bool secure, CancellationToken stop)
    {
        Exception last = new IOException("no address was found");
        foreach (IPAddress address in addresses)
        {
            Stream stream;
            try
            {
                if (Connect is null)
                {
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    try { await socket.ConnectAsync(address, port, stop).ConfigureAwait(false); }
                    catch { socket.Dispose(); throw; }
                    stream = new NetworkStream(socket, ownsSocket: true);
                }
                else
                {
                    stream = await Connect(address, port, stop).ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is SocketException or IOException)
            {
                last = e;
                continue;
            }
            if (!secure) return stream;
            var tls = new SslStream(stream, leaveInnerStreamOpen: false);
            try
            {
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = host,
                    RemoteCertificateValidationCallback = Certificate,
                }, stop).ConfigureAwait(false);
            }
            catch
            {
                tls.Dispose();
                throw;
            }
            return tls;
        }
        throw last;
    }

    // Send the request and read the answer, which the core reads as it comes.
    internal static async Task<string> Exchange(Stream stream, byte[] request, string kind, CancellationToken stop)
    {
        await stream.WriteAsync(request, stop).ConfigureAwait(false);
        await stream.FlushAsync(stop).ConfigureAwait(false);
        var got = new MemoryStream();
        var buffer = new byte[64 * 1024];
        long needed = 0;
        while (true)
        {
            int read = await stream.ReadAsync(buffer, stop).ConfigureAwait(false);
            // A connection shut at the deadline can read as a clean end.
            if (read == 0) stop.ThrowIfCancellationRequested();
            got.Write(buffer, 0, read);
            if (read != 0 && got.Length < needed) continue;
            JsonObject answer = AgentIdentity.CoreRule(new JsonObject
            {
                ["fn"] = "httpAnswer", ["kind"] = kind,
                ["bytesB64"] = Convert.ToBase64String(got.GetBuffer(), 0, (int)got.Length), ["ended"] = read == 0,
            }.ToJsonString());
            if (answer["refusal"] is JsonNode why)
                throw new SafeFetchException(why.GetValue<string>(), answer["status"]?.GetValue<int>() ?? 0) { Unusable = answer["unusable"] is not null };
            if (answer["text"] is JsonNode text) return text.GetValue<string>();
            if (read == 0) throw new IOException("the answer ended early");
            needed = got.Length + Math.Min(answer["more"]?.GetValue<long>() ?? 0, 8 << 20);
        }
    }
}

/// <summary>
/// Gets DID documents, did:webvh logs and status lists from the web safely:
/// https only, public addresses only, one look-up whose addresses are all
/// checked, no proxy, no redirect, one deadline and a size limit.
/// </summary>
public static class VouchFetch
{
    /// <summary>A JSON object at an https address, such as a status list: at most 5 MiB.</summary>
    public static Task<string> SafeFetchJsonAsync(string url, VouchNetwork? network = null)
        => Fetch(new JsonObject { ["fn"] = "fetchUrl", ["kind"] = "statusList", ["url"] = url }, "statusList", network);

    /// <summary>The DID document of a did:web DID. hosts, when not empty, are the only hosts it may come from.</summary>
    public static Task<string> SafeFetchDidDocumentAsync(string did, string[]? hosts = null, VouchNetwork? network = null)
        => Fetch(Did("document", did, hosts), "document", network);

    /// <summary>The log of a did:webvh DID. Verify it before you use it.</summary>
    public static Task<string> SafeFetchDidLogAsync(string did, string[]? hosts = null, VouchNetwork? network = null)
        => Fetch(Did("log", did, hosts), "log", network);

    private static JsonObject Did(string kind, string did, string[]? hosts)
    {
        var list = new JsonArray();
        foreach (string host in hosts ?? Array.Empty<string>()) list.Add(host);
        return new JsonObject { ["fn"] = "fetchUrl", ["kind"] = kind, ["did"] = did, ["hosts"] = list };
    }

    private static async Task<string> Fetch(JsonObject request, string kind, VouchNetwork? network)
    {
        network ??= new VouchNetwork();
        try
        {
            JsonObject at = AgentIdentity.CoreRule(request.ToJsonString());
            if (at["refusal"] is JsonNode refused) throw new SafeFetchException(refused.GetValue<string>());
            string host = at["host"]!.GetValue<string>();
            int port = at["port"]!.GetValue<int>();
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(at["seconds"]!.GetValue<int>()));
            try
            {
                IPAddress[] found = await network.Addresses(host, stop.Token).ConfigureAwait(false);
                var ips = new JsonArray();
                foreach (IPAddress ip in found) ips.Add(ip.ToString());
                JsonObject allowed = AgentIdentity.CoreRule(new JsonObject { ["fn"] = "addresses", ["ips"] = ips }.ToJsonString());
                if (allowed["refusal"] is JsonNode why) throw new SafeFetchException(why.GetValue<string>());
                await using Stream stream = await network.Open(found, port, host, true, stop.Token).ConfigureAwait(false);
                return await VouchNetwork.Exchange(stream, Convert.FromBase64String(at["request"]!.GetValue<string>()), kind, stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw new SafeFetchException("it did not answer in time");
            }
        }
        catch (Exception e) when (e is IOException or SocketException or VouchException or ArgumentException or System.Security.Authentication.AuthenticationException)
        {
            throw new SafeFetchException(e.Message);
        }
    }
}
