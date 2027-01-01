using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

// The safe fetch and the sidecar client against the shared vectors:
// test-vectors/safe-fetch, sidecar-client and sidecar-token-hosts. These are
// methods of VouchCallsTests so that nothing else there changes HOME meanwhile.
public partial class VouchCallsTests
{
    private static JsonObject VectorFile(string path)
    {
        var at = new DirectoryInfo(AppContext.BaseDirectory);
        while (at is not null && !Directory.Exists(Path.Combine(at.FullName, "test-vectors"))) at = at.Parent;
        return (JsonObject)JsonNode.Parse(File.ReadAllText(Path.Combine(at!.FullName, "test-vectors", path)))!;
    }

    // A server on this machine that stands for every address: it keeps what was
    // sent and answers with Reply, over TLS when TLS is offered.
    private sealed class Wire : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2 _certificate;
        public volatile byte[] Reply = Array.Empty<byte>();
        public readonly List<string> Requests = new();
        public readonly List<(string Ip, int Port)> Dialed = new();
        public int Secured;

        public Wire()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var ask = new CertificateRequest("CN=wire", key, HashAlgorithmName.SHA256);
            using X509Certificate2 made = ask.CreateSelfSigned(DateTimeOffset.Now.AddHours(-1), DateTimeOffset.Now.AddHours(1));
            _certificate = new X509Certificate2(made.Export(X509ContentType.Pfx));
            _listener.Start();
            _ = Task.Run(Serve);
        }

        private async Task Serve()
        {
            while (true)
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync();
                client.ReceiveTimeout = 5000;
                try
                {
                    var first = new byte[1];
                    if (await client.Client.ReceiveAsync(first, SocketFlags.Peek) == 0) continue;
                    Stream stream = client.GetStream();
                    if (first[0] == 0x16)
                    {
                        var tls = new SslStream(stream);
                        await tls.AuthenticateAsServerAsync(_certificate);
                        stream = tls;
                    }
                    var got = new MemoryStream();
                    var buffer = new byte[65536];
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer);
                        if (read == 0) break;
                        got.Write(buffer, 0, read);
                        string text = Encoding.Latin1.GetString(got.ToArray());
                        int head = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        if (head < 0) continue;
                        Match length = Regex.Match(text, "Content-Length: (\\d+)");
                        if (!length.Success || text.Length - head - 4 >= int.Parse(length.Groups[1].Value)) break;
                    }
                    Requests.Add(Encoding.UTF8.GetString(got.ToArray()));
                    await stream.WriteAsync(Reply);
                    await stream.FlushAsync();
                    await stream.DisposeAsync();
                }
                // The client went away: it may stop reading once it has enough.
                catch (Exception e) when (e is IOException or SocketException or System.Security.Authentication.AuthenticationException) { }
            }
        }

        public void Answer(byte[] reply)
        {
            Reply = reply;
            Requests.Clear();
            Dialed.Clear();
            Secured = 0;
        }

        public static byte[] Ok(byte[] body)
            => Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n").Concat(body).ToArray();

        public VouchNetwork Network(params string[] found) => new()
        {
            Resolve = (host, _) => host.Contains('%')
                ? Task.FromException<IPAddress[]>(new SocketException())
                : Task.FromResult(found.Select(IPAddress.Parse).ToArray()),
            Connect = async (ip, port, stop) =>
            {
                Dialed.Add((ip.ToString(), port));
                var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)_listener.LocalEndpoint).Port, stop);
                return client.GetStream();
            },
            Certificate = (_, _, _, _) => { Secured++; return true; },
        };

        public void Dispose()
        {
            _listener.Stop();
            _certificate.Dispose();
        }
    }

    private static readonly Dictionary<string, string> FetchedAt = new()
    {
        ["document"] = "did:web:example.com",
        ["log"] = "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com",
        ["statusList"] = "https://example.com/status/1",
    };

    private static string? Text(JsonNode? node) => node?.GetValue<string>();

    // The answer, or null and why not.
    private static async Task<(string? Got, string? Said)> Tried(string kind, string at, JsonNode? hosts, VouchNetwork network)
    {
        string[]? only = (hosts as JsonArray)?.Select(h => h!.GetValue<string>()).ToArray();
        try
        {
            return (kind switch
            {
                "document" => await VouchFetch.SafeFetchDidDocumentAsync(at, only, network),
                "log" => await VouchFetch.SafeFetchDidLogAsync(at, only, network),
                _ => await VouchFetch.SafeFetchJsonAsync(at, network),
            }, null);
        }
        catch (SafeFetchException e) { return (null, e.Message); }
    }

    private static byte[] Parts(JsonNode one)
    {
        var out_ = new MemoryStream();
        foreach (JsonNode? part in (JsonArray)one["parts"]!)
        {
            byte[] bytes = Convert.FromBase64String(part!["b64"]!.GetValue<string>());
            for (int i = 0; i < (part["count"]?.GetValue<int>() ?? 1); i++) out_.Write(bytes);
        }
        return out_.ToArray();
    }

    private static bool SameText(string text, JsonNode expect, string prefix)
    {
        if (Text(expect[prefix]) is string all) return text == all;
        if (Text(expect[prefix + "B64"]) is string b64) return text == Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant() == Text(expect[prefix + "Sha256"]);
    }

    [Fact]
    public async Task SafeFetchMatchesTheSharedUrls()
    {
        using var wire = new Wire();
        var file = VectorFile("safe-fetch/urls.json");
        var wrong = new List<string>();
        foreach (JsonNode? one in (JsonArray)file["cases"]!)
        {
            string name = Text(one!["name"])!, kind = Text(one["kind"])!;
            JsonNode expect = one["expect"]!;
            // The status list's host list is a verifier setting, not part of this call.
            if (kind == "statusList" && one["hosts"] is not null) continue;
            wire.Answer(Wire.Ok("{}"u8.ToArray()));
            var (got, said) = await Tried(kind, Text(one["did"] ?? one["url"])!, one["hosts"], wire.Network(Text(file["lookedUp"])!));
            if (Text(expect["refusal"]) is string why)
            {
                bool words = one["freeWords"] is null && Text(expect["stage"]) != "lookup";
                if (got is not null || wire.Dialed.Count != 0) wrong.Add($"{name}: not refused");
                else if (words && said != why) wrong.Add($"{name}: {said}");
            }
            else if (got is null)
            {
                if (one["mayRefuse"] is null) wrong.Add($"{name}: {said}");
            }
            else if (wire.Requests[0] != Text(expect["request"]) || wire.Dialed[0].Port != expect["port"]!.GetValue<int>())
                wrong.Add($"{name}: sent {wire.Requests[0]}");
        }
        Assert.Empty(wrong);
    }

    // .NET reads more spellings of an address than a look-up gives back.
    private static bool LookupCanGive(string ip)
        => Regex.IsMatch(ip, "\\A[0-9a-fA-F.]*:[0-9a-fA-F:.]*\\z") ? IPAddress.TryParse(ip, out _)
            : Regex.IsMatch(ip, "\\A((0|[1-9][0-9]{0,2})\\.){3}(0|[1-9][0-9]{0,2})\\z") && IPAddress.TryParse(ip, out _);

    [Fact]
    public async Task SafeFetchMatchesTheSharedAddresses()
    {
        using var wire = new Wire();
        var wrong = new List<string>();
        foreach (JsonNode? one in (JsonArray)VectorFile("safe-fetch/addresses.json")["cases"]!)
        {
            var given = (JsonArray)one!["ips"]!;
            if (!given.All(ip => ip!.GetValueKind() == System.Text.Json.JsonValueKind.String && LookupCanGive(ip.GetValue<string>()))) continue;
            string[] ips = given.Select(ip => ip!.GetValue<string>()).ToArray();
            bool allowed = one["expect"]!["allowed"]!.GetValue<bool>();
            wire.Answer(Wire.Ok("{}"u8.ToArray()));
            var (got, said) = await Tried("statusList", "https://status.example/list", null, wire.Network(ips));
            if ((got is not null) != allowed && !(one["mayRefuse"] is not null && got is null)) wrong.Add($"{one["name"]}: {said}");
            if ((wire.Dialed.Count == 0) != (got is null)) wrong.Add($"{one["name"]}: dialed {wire.Dialed.Count}");
        }
        Assert.Empty(wrong);
    }

    [Fact]
    public async Task SafeFetchMatchesTheSharedAnswers()
    {
        using var wire = new Wire();
        var file = VectorFile("safe-fetch/answers.json");
        VouchNetwork network = wire.Network("93.184.215.14");
        var wrong = new List<string>();
        foreach (JsonNode? one in (JsonArray)file["answers"]!)
        {
            string kind = Text(one!["kind"])!;
            JsonNode expect = one["expect"]!;
            wire.Answer(Parts(one));
            var (got, said) = await Tried(kind, FetchedAt[kind], null, network);
            if (Text(expect["refusal"]) is string why)
            {
                if (said != why) wrong.Add($"{one["name"]}: {said}");
            }
            else if (expect["status"]!.GetValue<int>() != 200)
            {
                if (got is not null) wrong.Add($"{one["name"]}: taken");
            }
            else if (got is not null)
            {
                if (!SameText(got, expect, "body")) wrong.Add($"{one["name"]}: another body");
            }
            else if (kind == "log") wrong.Add($"{one["name"]}: {said}"); // Other bodies have rules of their own: see bodies.
        }
        foreach (JsonNode? one in (JsonArray)file["bodies"]!)
        {
            string kind = Text(one!["kind"])!;
            JsonNode expect = one["expect"]!;
            bool may = one["mayRefuse"] is not null;
            wire.Answer(Wire.Ok(Parts(one)));
            var (got, said) = await Tried(kind, FetchedAt[kind], null, network);
            if (Text(expect["refusal"]) is string why)
            {
                if (!may && said != why) wrong.Add($"{one["name"]}: {said}");
            }
            else if (got is null)
            {
                if (!may) wrong.Add($"{one["name"]}: {said}");
            }
            else if (!SameText(got, expect, "text")) wrong.Add($"{one["name"]}: another text");
        }
        Assert.Empty(wrong);
    }

    // A server that answers with no document or log did answer: a guard refuses the agent, also
    // with both of its keys pinned. An error page is a fetch that failed, and then the pins count.
    [Theory]
    [InlineData("a-did-document-that-is-not-json-and-both-pins", "PGh0bWw+")]
    [InlineData("a-did-log-that-is-an-empty-body-and-both-pins", "/w==")]
    public void AGuardTellsAnUnusableAnswerFromAFailedFetch(string name, string body)
    {
        using var wire = new Wire();
        VouchNetwork network = wire.Network("93.184.215.14");
        JsonObject vector = JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "delegatee-keys.json")))!.AsObject();
        JsonNode given = vector["guards"]!.AsArray().Single(one => Text(one!["name"]) == name)!;
        DateTimeOffset now = ProtocolTime.ParseProtocolTime(Text(given["now"])!);
        string request = new JsonObject
        {
            ["action"] = given["action"]!.DeepClone(), ["arguments"] = given["arguments"]!.DeepClone(), ["credential"] = given["credential"]!.DeepClone(),
        }.ToJsonString();
        foreach (bool down in new[] { false, true })
        {
            wire.Answer(down ? Encoding.ASCII.GetBytes("HTTP/1.1 500 Down\r\nContent-Length: 0\r\n\r\n") : Wire.Ok(Convert.FromBase64String(body)));
            var guard = new Guard(Policy.FromJson(given["policy"]!.ToJsonString()), new GuardOptions
            {
                ReplayStore = new MemoryReplayStore(), Audit = Audit.Off, Log = _ => { }, Clock = () => now,
                JobStore = new MemoryJobStore(Text(given["storeId"])!),
                FetchDocument = did => VouchFetch.SafeFetchDidDocumentAsync(did, null, network).GetAwaiter().GetResult(),
                FetchDidLog = did => VouchFetch.SafeFetchDidLogAsync(did, null, network).GetAwaiter().GetResult(),
            });
            Decision d = guard.CheckCall(request);
            Assert.True(d.Allowed == down, $"{name}: {d.Reason} {d.Detail}");
        }
    }

    // Null when this API cannot make the case's request.
    private static Func<Task<string>>? Call(SidecarClient client, JsonNode one)
    {
        var body = one["body"] as JsonObject;
        switch (Text(one["path"]))
        {
            case "/health": return () => client.HealthAsync();
            case "/did": return () => client.DidAsync();
            case "/pubkey": return () => client.PublicKeysAsync();
            case "/sign/content": return () => client.SignContentAsync(Text(body!["content"])!);
        }
        if (body!["intent"] is null) return null;
        var options = new SidecarSignOptions
        {
            ValidSeconds = body["validSeconds"]?.GetValue<int>(),
            ReputationScore = body["reputationScore"]?.GetValue<int>(),
            ParentCredential = body["parentCredential"]?.ToJsonString(),
            CredentialStatus = body["credentialStatus"]?.ToJsonString(),
            PostQuantum = Text(one["path"]) == "/sign/hybrid",
        };
        return () => client.SignAsync(body["intent"]!.ToJsonString(), options);
    }

    private static async Task<string?> Said(Func<Task<string>> call)
    {
        try
        {
            await call();
            return null;
        }
        catch (SidecarException e) { return e.Reason; }
    }

    // The head byte for byte, the body as the same JSON.
    private static bool SameRequest(string sent, string expected)
    {
        int a = sent.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4;
        int b = expected.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4;
        if (sent[..a] != expected[..b]) return false;
        string body = sent[a..], want = expected[b..];
        if (want.Length == 0 || body.Length == 0) return want == body;
        return Same(JsonNode.Parse(body), JsonNode.Parse(want));
    }

    [Fact]
    public async Task SidecarClientMatchesTheSharedVectors()
    {
        if (OperatingSystem.IsWindows()) return; // The saved token file is checked by Unix permissions.
        string home = Directory.CreateTempSubdirectory().FullName;
        string? before = Environment.GetEnvironmentVariable("HOME");
        Environment.SetEnvironmentVariable("HOME", home);
        Environment.SetEnvironmentVariable("VOUCH_SIDECAR_TOKEN", null);
        Environment.SetEnvironmentVariable("VOUCH_SIDECAR_URL", null);
        string folder = Path.Combine(home, ".vouch"), file = Path.Combine(folder, "sidecar-token");
        void Save(string token)
        {
            Directory.CreateDirectory(folder);
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.WriteAllText(file, token + "\n");
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        try
        {
            using var wire = new Wire();
            var vector = VectorFile("sidecar-client/requests.json");
            byte[] answer = Convert.FromBase64String(Text(vector["answer"])!);
            var wrong = new List<string>();
            foreach (JsonNode? one in (JsonArray)vector["cases"]!)
            {
                string name = Text(one!["name"])!;
                JsonNode expect = one["expect"]!;
                bool saved = one["tokenSaved"] is not null;
                string? token = Text(one["token"]);
                if (saved) Save(token!);
                wire.Answer(answer);
                var call = Call(new SidecarClient(Text(one["url"]), saved ? null : token ?? "",
                    network: wire.Network("8.8.8.8", "10.0.0.5")), one);
                if (call is null) continue;
                string? said = await Said(call);
                if (File.Exists(file)) File.Delete(file);
                if (Text(expect["refusal"]) is string why)
                {
                    if (said != why || wire.Dialed.Count != 0) wrong.Add($"{name}: {said}");
                    continue;
                }
                if (one["mayRefuse"] is not null && said is not null) continue;
                if (said is not null || wire.Requests.Count != 1)
                {
                    wrong.Add($"{name}: {said}");
                    continue;
                }
                if (!SameRequest(wire.Requests[0], Encoding.UTF8.GetString(Convert.FromBase64String(Text(expect["bytesB64"])!))))
                    wrong.Add($"{name}: sent {wire.Requests[0]}");
                if (wire.Dialed[0].Port != expect["port"]!.GetValue<int>()) wrong.Add($"{name}: port {wire.Dialed[0].Port}");
                if (expect["privateOnly"] is not null && wire.Dialed[0].Ip != "10.0.0.5") wrong.Add($"{name}: dialed {wire.Dialed[0].Ip}");
            }

            // Whether the request that went out held the token. Nothing sent is no.
            async Task<bool> Carries(string url, string? token)
            {
                wire.Answer(answer);
                await Said(() => new SidecarClient(url, token, network: wire.Network("10.0.0.5")).HealthAsync());
                return wire.Requests.Any(r => r.Contains("Bearer t0k3n"));
            }
            foreach (JsonNode? one in (JsonArray)VectorFile("sidecar-token-hosts/vector.json")["cases"]!)
            {
                string url = Text(one!["url"])!, secure = "https" + url["http".Length..];
                bool nearby = one["nearby"]!.GetValue<bool>(), here = one["thisMachine"]!.GetValue<bool>();
                if (await Carries(url, "t0k3n") != nearby) wrong.Add($"{url}: a given token");
                if (nearby && !await Carries(secure, "t0k3n")) wrong.Add($"{secure}: a given token");
                Save("t0k3n");
                if (await Carries(url, null) != here) wrong.Add($"{url}: the saved token");
                if (await Carries(secure, null) != here) wrong.Add($"{secure}: the saved token");
                if (File.Exists(file)) File.Delete(file);
            }
            Assert.Empty(wrong);
        }
        finally
        {
            Environment.SetEnvironmentVariable("HOME", before);
            Directory.Delete(home, true);
        }
    }
}
