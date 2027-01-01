using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

public class MediaTransportTests
{
    private static byte[] TestSound(int samples)
    {
        var sound = new byte[samples * 2];
        for (int i = 0; i < samples; i++)
        {
            short value = (short)((i * 7919L) % 20001 - 10000);
            sound[2 * i] = (byte)value;
            sound[2 * i + 1] = (byte)(value >> 8);
        }
        return sound;
    }

    private static IEnumerable<JsonObject> Cases()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!Directory.Exists(Path.Combine(root.FullName, "test-vectors"))) root = root.Parent!;
        foreach (var name in new[] { "media/mt-vec1", "transport/mt-vec2" })
        {
            var text = File.ReadAllText(Path.Combine(root.FullName, "test-vectors", name + ".json"));
            foreach (var one in JsonNode.Parse(text)!["cases"]!.AsArray()) yield return one!.AsObject();
        }
    }

    // The vectors hold records with one signature.
    private static void OneSignature(JsonObject request)
    {
        string fn = (string?)request["fn"] ?? "";
        if (fn is "attributionBlame" or "attributionVerify" or "provenanceVerify" or "recordStep" or "replayCheck"
            or "toolCheck" or "integrationBlock" or "integrationVerify")
            request.TryAdd("requirePostQuantum", false);
        if (fn is "attributionFinalize" or "attributionRecord" or "integrationAnswer" or "provenanceSign" or "recordFinish"
            or "recordSign" or "toolSign")
            request.TryAdd("postQuantum", false);
    }

    [Fact]
    public void EveryVectorAnswersAsTheReferenceDid()
    {
        int count = 0;
        foreach (var c in Cases())
        {
            count++;
            string rules = (string)c["rules"]!, name = (string)c["name"]!;
            var request = c["request"]!.AsObject();
            OneSignature(request);
            byte[] data = Array.Empty<byte>();
            Func<JsonObject> run = () =>
            {
                if (rules == "media") return VouchRules.Media(request);
                if (rules == "transport") return VouchRules.Transport(request);
                if (rules == "tool") return VouchRules.Tool(request);
                data = c["dataB64"] is JsonNode b ? Convert.FromBase64String((string)b!) : TestSound((int)c["sound"]!);
                return VouchRules.Bytes(request, data);
            };
            if (c["error"] != null)
            {
                Assert.ThrowsAny<VouchException>(() => run());
                continue;
            }
            var answer = run();
            // The vectors are older than the member that names who was checked on one signature.
            answer.Remove("oneSignature");
            Assert.True(JsonNode.DeepEquals(answer, c["expect"]), $"{name}: {answer.ToJsonString()}");
            if (c["markFound"] != null)
            {
                var found = VouchMedia.DetectWatermark(data, new JsonObject { ["sampleRate"] = request["sampleRate"]!.DeepClone() });
                Assert.Equal((string)answer["payloadHash"]!, (string)found["payloadHash"]!);
                // The very same samples on every platform.
                Assert.Equal((string)c["markedDigest"]!, VouchMedia.ComputeFileDigest(data));
            }
        }
        Assert.Equal(100, count);
    }

    private static (byte[] Seed, string SeedB64, string Did) Agent()
    {
        var pair = JsonNode.Parse(Vouch.GenerateEd25519())!;
        string seed = (string)pair["seed_b64"]!;
        return (Convert.FromBase64String(seed), seed, (string)pair["did_key"]!);
    }

    [Fact]
    public void RecordRefusesTamperAndAnotherKey()
    {
        var me = Agent();
        var other = Agent();
        var file = new byte[] { 1, 2, 3 };
        var record = (string)VouchMedia.SignImageNative(file, me.Seed, new JsonObject { ["did"] = me.Did, ["displayName"] = "Ana", ["postQuantum"] = false })["record"]!;
        static bool Valid(JsonObject answer) => (bool)answer["valid"]!;
        static JsonObject One() => new() { ["requirePostQuantum"] = false };
        Assert.True(Valid(VouchMedia.VerifyImageNative(file, record, One())));
        Assert.False(Valid(VouchMedia.VerifyImageNative(new byte[] { 1 }, record, One())));
        Assert.False(Valid(VouchMedia.VerifyImageNative(file, record, new JsonObject { ["publicKey"] = other.Did, ["requirePostQuantum"] = false })));
        Assert.False(Valid(VouchMedia.VerifyImageNative(file, record.Replace("Ana", "Eve"), One())));
        Assert.False(Valid(VouchMedia.VerifyImageNative(file, "not a record", One())));
        Assert.ThrowsAny<VouchException>(() =>
            VouchMedia.SignImageNative(file, me.Seed, new JsonObject { ["did"] = other.Did, ["displayName"] = "Ana", ["postQuantum"] = false }));

        var sound = TestSound(220_500);
        var marked = VouchMedia.EmbedWatermark(sound, new JsonObject { ["sampleRate"] = 44100, ["did"] = me.Did }).Sound;
        Assert.True(Valid(VouchMedia.DetectWatermark(marked, new JsonObject { ["sampleRate"] = 44100 })));
        Assert.Equal(TestSound(220_500), sound);
    }

    private sealed class Fixed : ITransport
    {
        private readonly string? _to;
        public Fixed(string name, string? to) { Name = name; _to = to; }
        public string Name { get; }
        public bool CanRoute(string did) => true;
        public Task<string?> ResolveAsync(string did, CancellationToken cancel) => Task.FromResult(_to);
        public Task<string> SendAsync(string wire, string to, CancellationToken cancel) =>
            to == "down" ? throw new TransportUnavailable("it is down") : Task.FromResult("ok");
    }

    [Fact]
    public async Task TransportAndToolsRefuseWhatWasChanged()
    {
        var wire = (string)VouchTransport.BuildEnvelope(new JsonObject
        {
            ["from"] = "did:web:a.example",
            ["to"] = "did:web:b.example",
            ["payload"] = "{\"issuer\":\"did:web:a.example\"}",
        })["wire"]!;
        var manager = new TransportManager(new Fixed("udna", null), new Fixed("relay", "down"), new Fixed("http", "here"));
        var delivered = await manager.DispatchAsync(wire);
        Assert.Equal("http", delivered.Transport);
        Assert.Equal(new[] { "udna", "relay", "http" }, delivered.Attempts);
        var altered = wire.Replace("did:web:a.example\"}", "did:web:evil.example\"}");
        await Assert.ThrowsAsync<PayloadIntegrityError>(() => manager.DispatchAsync(altered));
        var why = await Assert.ThrowsAsync<TransportError>(() => new TransportManager(new Fixed("relay", "down")).DispatchAsync(wire));
        Assert.Equal("no transport could deliver to did:web:b.example (tried: relay): it is down", why.Message);
        Assert.Throws<ArgumentException>(() => new TransportManager());

        var me = Agent();
        var route = VouchTransport.BuildRouteRecord(new JsonObject { ["seedB64"] = me.SeedB64, ["did"] = me.Did, ["endpoint"] = "https://a.example/inbox" });
        var record = (string)route["record"]!;
        Assert.True((bool)VouchTransport.VerifyRouteRecord(new JsonObject { ["record"] = record })["valid"]!);
        Assert.False((bool)VouchTransport.VerifyRouteRecord(new JsonObject { ["record"] = record.Replace("a.example", "evil.example") })["valid"]!);
        var replay = VouchTransport.AcceptRouteRecord(new JsonObject { ["record"] = record, ["did"] = me.Did, ["highestSeq"] = (long)route["seq"]! + 1 });
        Assert.NotNull(replay["refused"]);

        var tool = "{\"name\":\"read\",\"description\":\"Reads.\"}";
        var signed = (string)VouchTools.SignTool(new JsonObject { ["seedB64"] = me.SeedB64, ["did"] = me.Did, ["tool"] = tool, ["postQuantum"] = false })["tool"]!;
        bool Allowed(string text) => (bool)VouchTools.CheckTool(new JsonObject { ["tool"] = text, ["publishers"] = new JsonObject { [me.Did] = me.Did }, ["requirePostQuantum"] = false })["allowed"]!;
        Assert.True(Allowed(signed));
        Assert.False(Allowed(signed.Replace("Reads.", "Sends.")));
        Assert.False(Allowed(tool));
        Assert.Empty(VouchTools.ScanText("nothing")["findings"]!.AsArray());
    }
}
