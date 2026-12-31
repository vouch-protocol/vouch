using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// What the pacing rule files share: sending one rule to the core, and reading its answer.
// A member that is missing or of another kind throws, so nothing is read as a yes or as
// "no reasons".
public static partial class Pacing
{
    private static JsonObject Rule(string name, params (string Name, JsonNode? Value)[] members)
    {
        JsonObject request = LimitRules.Request(members);
        request["fn"] = name;
        return LimitRules.Ask(request);
    }

    // A rule that reads signed records, with how to read their proofs.
    private static JsonObject Check(string name, string? postQuantumJson, params (string Name, JsonNode? Value)[] members)
    {
        JsonObject request = LimitRules.Request(members);
        request["fn"] = name;
        return LimitRules.Ask(WithProofs(request, postQuantumJson));
    }

    // The request with the members of {"mldsaKeys", "requirePostQuantum"}.
    internal static JsonObject WithProofs(JsonObject request, string? postQuantumJson)
    {
        if (postQuantumJson is null) return request;
        foreach (var (name, value) in LimitRules.Object(postQuantumJson, "postQuantumJson"))
        {
            if (name is not ("mldsaKeys" or "requirePostQuantum"))
                throw new VouchException("postQuantumJson takes mldsaKeys and requirePostQuantum");
            request[name] = value?.DeepClone();
        }
        return request;
    }

    // A time as a rule takes it, and as Python writes it: six digits of fraction, or none.
    internal static string RuleTime(DateTimeOffset at)
    {
        DateTime utc = at.UtcDateTime;
        string format = utc.Ticks % TimeSpan.TicksPerSecond / 10 == 0
            ? "yyyy-MM-dd'T'HH:mm:ss'Z'"
            : "yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'";
        return utc.ToString(format, CultureInfo.InvariantCulture);
    }

    private static JsonNode? Maybe(string? text, string name) => text is null ? null : LimitRules.Value(text, name);

    private static JsonArray Records(IEnumerable<string> texts, string name)
        => new(texts.Select(t => (JsonNode?)LimitRules.Value(t, name)).ToArray());

    private static JsonArray Wholes(IEnumerable<long> numbers)
        => new(numbers.Select(n => (JsonNode?)JsonValue.Create(n)).ToArray());

    private static JsonNode? Member(JsonObject answer, string name)
        => answer.ContainsKey(name) ? answer[name] : throw LimitRules.NoStep();

    private static string AnyMember(JsonObject answer, string name) => LimitRules.Json(Member(answer, name)) ?? "null";

    private static string JsonMember(JsonObject answer, string name)
        => LimitRules.Json(Member(answer, name)) ?? throw LimitRules.NoStep();

    private static string? MaybeJsonMember(JsonObject answer, string name) => LimitRules.Json(Member(answer, name));

    private static string TextMember(JsonObject answer, string name) => LimitRules.Text(Member(answer, name));

    private static string? MaybeTextMember(JsonObject answer, string name) => LimitRules.MaybeText(Member(answer, name));

    private static bool BoolMember(JsonObject answer, string name) => LimitRules.Bool(Member(answer, name));

    private static long WholeMember(JsonObject answer, string name) => LimitRules.Whole(Member(answer, name));

    private static long? MaybeWholeMember(JsonObject answer, string name)
        => Member(answer, name) is JsonNode number ? LimitRules.Whole(number) : null;

    private static double NumberMember(JsonObject answer, string name) => LimitRules.Number(Member(answer, name));

    private static IReadOnlyList<string> TextsMember(JsonObject answer, string name)
        => LimitRules.Strings(Member(answer, name));

    // The whole answer as JSON text, when it holds every member it should.
    private static string Complete(JsonObject answer, params string[] members)
    {
        foreach (string name in members)
        {
            JsonNode? found = Member(answer, name);
            if (name == "reasons") LimitRules.Strings(found);
        }
        return LimitRules.Json(answer)!;
    }

    // The whole answer, with its unsigned record signed. A null record stays null.
    private static string SignedWithin(AgentIdentity signer, JsonObject answer, DateTimeOffset now, bool postQuantum,
        string record, params string[] members)
    {
        Complete(answer, members);
        if (answer[record] is JsonNode unsigned)
            answer[record] = LimitRules.WithProofs(signer, LimitRules.Obj(unsigned), now, postQuantum);
        return LimitRules.Json(answer)!;
    }
}
