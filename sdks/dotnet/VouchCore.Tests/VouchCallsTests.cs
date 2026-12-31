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
using System.Threading;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

public partial class VouchCallsTests
{
    private static string Vector(string name)
    {
        var at = new DirectoryInfo(AppContext.BaseDirectory);
        while (at is not null && !Directory.Exists(Path.Combine(at.FullName, "test-vectors"))) at = at.Parent;
        return File.ReadAllText(Path.Combine(at!.FullName, "test-vectors", name, "vector.json"));
    }

    // The Ed25519 key inside a did:key.
    private static string PublicKey(string did)
    {
        System.Numerics.BigInteger value = 0;
        foreach (char c in did["did:key:z".Length..])
            value = value * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".IndexOf(c);
        return Convert.ToBase64String(value.ToByteArray(isUnsigned: true, isBigEndian: true)[2..]);
    }

    // Equal as values: 1e21 and 1e+21 are one number.
    private static bool Same(JsonNode? a, JsonNode? b) => (a, b) switch
    {
        (JsonObject x, JsonObject y) => x.Count == y.Count && x.All(one => y.ContainsKey(one.Key) && Same(one.Value, y[one.Key])),
        (JsonArray x, JsonArray y) => x.Count == y.Count && x.Zip(y).All(pair => Same(pair.First, pair.Second)),
        (JsonValue x, JsonValue y) when x.GetValueKind() == System.Text.Json.JsonValueKind.Number && y.GetValueKind() == System.Text.Json.JsonValueKind.Number
            => double.Parse(x.ToJsonString(), System.Globalization.CultureInfo.InvariantCulture) == double.Parse(y.ToJsonString(), System.Globalization.CultureInfo.InvariantCulture),
        _ => JsonNode.DeepEquals(a, b),
    };

    private static McpSession Session(Func<JsonArray> pages, List<ToolRequest> sent, Func<int, string>? answers = null, bool rounds = false)
    {
        return new McpSession(
            cursor =>
            {
                int at = cursor is null ? 0 : int.Parse(cursor);
                var tools = new JsonArray();
                foreach (JsonNode? tool in (JsonArray)pages()[at]!)
                {
                    if (tool is JsonObject o && o["manyTools"] is JsonNode many)
                        for (int i = 0; i < many.GetValue<int>(); i++)
                            tools.Add(JsonNode.Parse($"{{\"name\":\"t{i}\",\"inputSchema\":{{\"type\":\"object\"}},\"_meta\":{{\"com.vouch-protocol/intent\":{{\"arguments\":\"all\"}}}}}}"));
                    else tools.Add(tool?.DeepClone());
                }
                var page = new JsonObject { ["tools"] = tools };
                if (at + 1 < pages().Count) page["nextCursor"] = (at + 1).ToString();
                return Task.FromResult(page.ToJsonString());
            },
            request =>
            {
                sent.Add(request);
                return Task.FromResult(answers?.Invoke(sent.Count) ?? "{\"content\":[]}");
            })
        { AnswerInput = rounds ? _ => Task.FromResult("{\"q\":{\"action\":\"accept\"}}") : null };
    }

    // The same calls sent as Python, with the same intent, and nothing sent
    // where Python sends nothing. A grant in the file was made at the file's own
    // time, so those cases are checked only where Python refuses.
    [Fact]
    public async Task CallMatchesTheSharedVectors()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        var vector = (JsonObject)JsonNode.Parse(Vector("mcp-call"))!;
        string did = vector["agent"]!.GetValue<string>();
        AgentIdentity agent = AgentIdentity.Load(did, vector["agentSeed"]!.GetValue<string>(), PublicKey(did));
        int ran = 0;
        foreach (JsonNode? one in (JsonArray)vector["cases"]!)
        {
            string name = one!["name"]!.GetValue<string>();
            JsonArray pages = new();
            var sent = new List<ToolRequest>();
            McpSession session = Session(() => pages, sent);
            foreach (JsonNode? call in (JsonArray)one["calls"]!)
            {
                pages = (JsonArray)call!["pages"]!;
                var expect = (JsonObject)call["expect"]!;
                bool refused = expect["refusal"] is not null || expect["mistake"] is not null;
                if (call["argumentsText"] is not null || call["tool"] is not JsonValue toolValue || !toolValue.TryGetValue(out string? tool)) continue;
                JsonNode? arguments = call["arguments"];
                JsonNode? parent = call["parentCredential"];
                if (parent is not null && !refused) continue;
                int before = sent.Count;
                ran++;
                try
                {
                    await agent.CallAsync(session, tool, arguments?.ToJsonString() ?? "{}",
                        new CallOptions
                        {
                            Target = call["target"]?.GetValue<string>(), ParentCredential = parent?.ToJsonString(),
                            // The shared agent holds the Ed25519 key alone.
                            PostQuantum = false,
                        });
                }
                catch (Exception e) when (e is CallNotSentException or ArgumentException)
                {
                    Assert.True(refused, $"{name}: {e.Message}");
                    Assert.Equal(before, sent.Count);
                    continue;
                }
                Assert.False(refused, $"{name}: sent, and Python refuses");
                JsonNode intent = JsonNode.Parse(sent[^1].Meta)!["com.vouch-protocol/credential"]!["credentialSubject"]!["intent"]!;
                foreach (var (key, want) in (JsonObject)expect["sign"]!)
                    if (key != "validSeconds") Assert.True(JsonNode.DeepEquals(want, intent[key]), $"{name}: {key} is {intent[key]?.ToJsonString()}, want {want?.ToJsonString()}");
                if (expect["arguments"] is JsonNode wanted)
                    Assert.True(Same(wanted, JsonNode.Parse(sent[^1].Arguments)), $"{name}: {sent[^1].Arguments}");
            }
        }
        Assert.True(ran > 100, $"only {ran} calls ran");
    }

    private const string Pages = "[[{\"name\":\"read\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}}},\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers/{id}\"}}}]]";

    [Fact]
    public async Task CallSignsEachRoundAndStopsOutsideTheGrant()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        var boss = AgentIdentity.Create();
        var agent = AgentIdentity.Create();
        string grant = boss.Delegate(agent.Did, "read", "crm", "customers");
        var sent = new List<ToolRequest>();
        var pages = (JsonArray)JsonNode.Parse(Pages)!;
        McpSession session = Session(() => pages, sent, n => n < 3 ? $"{{\"resultType\":\"input_required\",\"inputRequests\":{{\"q\":{{}}}},\"requestState\":\"s{n}\"}}" : "{}", rounds: true);
        await agent.CallAsync(session, "read", "{\"id\":\"7\"}", new CallOptions { ParentCredential = grant });
        Assert.Equal(3, sent.Count);
        Assert.NotEqual(sent[0].Meta, sent[1].Meta);
        Assert.Equal("s2", sent[2].RequestState);
        sent.Clear();
        await Assert.ThrowsAsync<CallNotSentException>(() => agent.CallAsync(session, "read", "{\"id\":\"../7\"}", new CallOptions { ParentCredential = grant }));
        await Assert.ThrowsAsync<CallNotSentException>(() => agent.CallAsync(session, "read", "[1]", new CallOptions { Target = "crm" }));
        await Assert.ThrowsAsync<CallNotSentException>(() => agent.CallAsync(session, "read", "{\"id\":\"1\",\"id\":\"2\"}", new CallOptions { Target = "crm" }));
        Assert.Empty(sent);
        McpSession asking = Session(() => pages, sent, _ => "{\"resultType\":\"input_required\",\"requestState\":\"s\"}", rounds: true);
        await Assert.ThrowsAsync<CallNotSentException>(() => agent.CallAsync(asking, "read", "{\"id\":\"7\"}", new CallOptions { Target = "crm" }));
        Assert.Equal(2, sent.Count);
    }

    [Fact]
    public async Task SignToolsRunsOnlyWhatIsSigned()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        var agent = AgentIdentity.Create();
        int ran = 0;
        string? credential = null;
        var tools = VouchTools.SignTools(agent, new Dictionary<string, Func<string, string, Task<string>>>
        {
            ["pay"] = (arguments, signed) => { ran++; credential = signed; return Task.FromResult(arguments); },
        }, new SignToolsOptions { Target = "billing", Resource = "invoices/{invoice}", Amount = "cost" });
        await tools["pay"]("{\"invoice\":\"42\",\"cost\":10}");
        JsonNode intent = JsonNode.Parse(credential!)!["credentialSubject"]!["intent"]!;
        Assert.Equal("invoices/42", intent["resource"]!.GetValue<string>());
        Assert.Equal(10, intent["amount"]!.GetValue<int>());
        foreach (string bad in new[] { "{\"invoice\":\"42\"}", "{\"invoice\":\"42\",\"cost\":-1}", "{\"cost\":1}", "{\"invoice\":\"*\",\"cost\":1}", "nonsense" })
            await Assert.ThrowsAsync<SigningRefusedException>(() => tools["pay"](bad));
        Assert.Equal(1, ran);
    }

    // What Python's sign_tools signs (test-vectors/sign-tools).
    [Fact]
    public async Task SignToolsMatchesThePythonVector()
    {
        Environment.SetEnvironmentVariable("VOUCH_GRANT", null);
        var agent = AgentIdentity.Create();
        foreach (JsonNode? one in (JsonArray)JsonNode.Parse(Vector("sign-tools"))!["cases"]!)
        {
            string name = one!["name"]!.GetValue<string>(), tool = one["tool"]!.GetValue<string>();
            string? credential = null;
            var tools = VouchTools.SignTools(agent, new Dictionary<string, Func<string, string, Task<string>>>
            {
                [tool] = (arguments, signed) => { credential = signed; return Task.FromResult(arguments); },
            }, new SignToolsOptions
            {
                Target = one["target"]?.GetValue<string>(), Resource = one["resource"]?.GetValue<string>(),
                Amount = one["amount"]?.GetValue<string>(),
            });
            var expect = (JsonObject)one["expect"]!;
            if (expect.ContainsKey("refused"))
            {
                await Assert.ThrowsAsync<SigningRefusedException>(() => tools[tool](one["arguments"]!.ToJsonString()));
                continue;
            }
            await tools[tool](one["arguments"]!.ToJsonString());
            var intent = (JsonObject)JsonNode.Parse(credential!)!["credentialSubject"]!["intent"]!;
            foreach (string key in new[] { "action", "target", "resource", "amount" })
                Assert.True(Same(expect[key], intent[key]), $"{name}: {key} is {intent[key]}, Python signs {expect[key]}");
        }
    }

    // A small server that records each request and answers with what it is told.
    private sealed class Server : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        public readonly List<string> Requests = new();
        public readonly int Port;

        public Server(Func<string, string> answer, X509Certificate2? certificate = null)
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    using TcpClient client = await _listener.AcceptTcpClientAsync();
                    try
                    {
                        Stream stream = client.GetStream();
                        if (certificate is not null)
                        {
                            var tls = new SslStream(stream);
                            await tls.AuthenticateAsServerAsync(certificate);
                            stream = tls;
                        }
                        var got = new StringBuilder();
                        var buffer = new byte[65536];
                        while (true)
                        {
                            int read = await stream.ReadAsync(buffer);
                            if (read == 0) break;
                            got.Append(Encoding.UTF8.GetString(buffer, 0, read));
                            string text = got.ToString();
                            int head = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                            if (head < 0) continue;
                            var length = System.Text.RegularExpressions.Regex.Match(text, "(?i)content-length: (\\d+)");
                            if (!length.Success || text.Length - head - 4 >= int.Parse(length.Groups[1].Value)) break;
                        }
                        Requests.Add(got.ToString());
                        await stream.WriteAsync(Encoding.UTF8.GetBytes(answer(got.ToString())));
                        await stream.FlushAsync();
                    }
                    catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException) { }
                }
            });
        }

        public void Dispose() => _listener.Stop();
    }

    private static string Http(string status, string body, string more = "")
        => $"HTTP/1.1 {status}\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n{more}Connection: close\r\n\r\n{body}";

    private static VouchNetwork At(int port, List<string> dialed, params string[] found) => new()
    {
        Resolve = (_, _) => Task.FromResult(found.Select(IPAddress.Parse).ToArray()),
        Connect = async (ip, _, stop) =>
        {
            dialed.Add(ip.ToString());
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port, stop);
            return client.GetStream();
        },
        Certificate = (_, certificate, _, _) => certificate is not null && certificate.Subject == "CN=status.example",
    };

    [Fact]
    public async Task SidecarClientKeepsTheTokenNearby()
    {
        string home = Directory.CreateTempSubdirectory().FullName;
        string? before = Environment.GetEnvironmentVariable("HOME");
        Environment.SetEnvironmentVariable("HOME", home);
        Environment.SetEnvironmentVariable("VOUCH_SIDECAR_TOKEN", null);
        Environment.SetEnvironmentVariable("VOUCH_SIDECAR_URL", null);
        try
        {
            using var server = new Server(request =>
                request.StartsWith("GET /did") ? Http("403 Forbidden", "no grant")
                : request.StartsWith("GET /pubkey") ? Http("302 Found", "", "Location: /health\r\n")
                : request.StartsWith("POST /sign/content") ? Http("200 OK", "not json")
                : Http("200 OK", "{\"ok\":true}"));
            var client = new SidecarClient($"http://127.0.0.1:{server.Port}", "t0k3n");
            await client.SignAsync("{\"action\":\"a\"}", new SidecarSignOptions { ValidSeconds = 5, PostQuantum = true });
            Assert.StartsWith("POST /sign/hybrid", server.Requests[^1]);
            Assert.Contains("Authorization: Bearer t0k3n", server.Requests[^1]);
            var refused = await Assert.ThrowsAsync<SidecarException>(() => client.DidAsync());
            Assert.Equal(403, refused.Status);
            Assert.Equal(0, (await Assert.ThrowsAsync<SidecarException>(() => client.PublicKeysAsync())).Status);
            Assert.Equal(0, (await Assert.ThrowsAsync<SidecarException>(() => client.SignContentAsync("x"))).Status);
            foreach (string url in new[] { "http://sidecar.example:8877", "http://8.8.8.8", "http://user:pw@127.0.0.1:1", "http://127.1:8877" })
                await Assert.ThrowsAsync<SidecarException>(() => new SidecarClient(url, "t0k3n").HealthAsync());

            // A one-word name gets the token only at its private addresses.
            var dialed = new List<string>();
            int count = server.Requests.Count;
            var publicOnly = new SidecarClient("http://vouch-sidecar", "t0k3n", network: At(server.Port, dialed, "8.8.8.8", "::ffff:8.8.8.8"));
            Assert.Contains("private network", (await Assert.ThrowsAsync<SidecarException>(() => publicOnly.HealthAsync())).Message);
            Assert.Empty(dialed);
            Assert.Equal(count, server.Requests.Count);
            await new SidecarClient("http://vouch-sidecar", "t0k3n", network: At(server.Port, dialed, "8.8.8.8", "10.0.0.5")).HealthAsync();
            Assert.Equal(new[] { "10.0.0.5" }, dialed);

            // The saved token goes to this machine only, and not from an exposed file.
            Directory.CreateDirectory(Path.Combine(home, ".vouch"));
            File.SetUnixFileMode(Path.Combine(home, ".vouch"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string file = Path.Combine(home, ".vouch", "sidecar-token");
            File.WriteAllText(file, "saved-one\n");
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            await new SidecarClient($"http://127.0.0.1:{server.Port}").HealthAsync();
            Assert.Contains("Bearer saved-one", server.Requests[^1]);
            await new SidecarClient("http://vouch-sidecar", network: At(server.Port, dialed, "10.0.0.5")).HealthAsync();
            Assert.DoesNotContain("saved-one", server.Requests[^1]);
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            count = server.Requests.Count;
            await Assert.ThrowsAsync<SidecarException>(() => new SidecarClient($"http://127.0.0.1:{server.Port}").HealthAsync());
            Assert.Equal(count, server.Requests.Count);
        }
        finally
        {
            Environment.SetEnvironmentVariable("HOME", before);
            Directory.Delete(home, true);
        }
    }

    [Fact]
    public async Task SafeFetchRefusesWhatItShould()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ask = new CertificateRequest("CN=status.example", key, HashAlgorithmName.SHA256);
        using X509Certificate2 made = ask.CreateSelfSigned(DateTimeOffset.Now.AddHours(-1), DateTimeOffset.Now.AddHours(1));
        using var certificate = new X509Certificate2(made.Export(X509ContentType.Pfx));
        using var server = new Server(request =>
            request.StartsWith("GET /moved") ? Http("302 Found", "", "Location: https://status.example/list\r\n")
            : request.StartsWith("GET /big") ? Http("200 OK", "{\"a\":\"" + new string('x', 6 << 20) + "\"}")
            : request.StartsWith("GET /twice") ? Http("200 OK", "[1]")
            : Http("200 OK", "{\"id\":\"list\"}"), certificate);
        var dialed = new List<string>();
        VouchNetwork good = At(server.Port, dialed, "93.184.216.34");
        Assert.Contains("list", await VouchFetch.SafeFetchJsonAsync("https://status.example/list", good));
        foreach (string path in new[] { "/moved", "/big", "/twice" })
            await Assert.ThrowsAsync<SafeFetchException>(() => VouchFetch.SafeFetchJsonAsync("https://status.example" + path, good));
        dialed.Clear();
        foreach (string[] ips in new[] { new[] { "127.0.0.1" }, new[] { "93.184.216.34", "10.0.0.1" }, new[] { "::ffff:169.254.169.254" }, Array.Empty<string>() })
            await Assert.ThrowsAsync<SafeFetchException>(() => VouchFetch.SafeFetchJsonAsync("https://status.example/list", At(server.Port, dialed, ips)));
        foreach (string url in new[] { "http://status.example/list", "https://127.0.0.1/list", "https://localhost/x", "https://a@status.example/" })
            await Assert.ThrowsAsync<SafeFetchException>(() => VouchFetch.SafeFetchJsonAsync(url, good));
        await Assert.ThrowsAsync<SafeFetchException>(() => VouchFetch.SafeFetchDidDocumentAsync("did:web:status.example", new[] { "else.example" }, good));
        Assert.Empty(dialed);
    }
}
