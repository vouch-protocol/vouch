using System;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Text goes to the core whole, or not at all.</summary>
public class NativeTextTests
{
    // A zero character and more text after it.
    private const string Tail = "\0,\"more\":true}";

    private static void Refused(string what, Action call)
    {
        var e = Assert.Throws<VouchException>(call);
        Assert.Contains(what, e.Message);
    }

    [Fact]
    public void VerifyWithRefusesAZeroCharacter()
    {
        var agent = AgentIdentity.Create("agent.example");
        string signed = agent.Sign("read", "t", "https://x/y");
        string pub = agent.PublicKeyB64;
        Refused("zero character", () => AgentIdentity.VerifyWith(signed + Tail, pub));
        Refused("zero character", () => AgentIdentity.VerifyWith(signed, pub + Tail));
        Refused("zero character", () => AgentIdentity.VerifyWith(signed, pub, agent.MldsaPublicKeyB64 + Tail));
        Assert.False(agent.Verify(signed + Tail));
        Assert.True(AgentIdentity.VerifyWith(signed, pub, agent.MldsaPublicKeyB64));
    }

    [Fact]
    public void EveryCallRefusesAZeroCharacter()
    {
        Refused("zero character", () => Vouch.Canonicalize("{\"a\":1}" + Tail));
        Refused("zero character", () => Vouch.VerifyDecision("{}" + Tail));
        Refused("zero character", () => VouchRobotics.ConfigHash("{\"a\":1}" + Tail));
        Refused("zero character", () => Vouch.Canonicalize("\0"));
    }

    [Fact]
    public void HalfOfACharacterIsRefused()
    {
        Refused("not valid Unicode", () => Vouch.Canonicalize("{\"a\":\"\uD800\"}"));
        Refused("not valid Unicode", () => Vouch.Canonicalize("{\"a\":\"\uDC00x\"}"));
        Refused("not valid Unicode", () => VouchRobotics.ConfigHash("{\"a\":\"x\uD83D\"}"));
        Assert.Equal("{\"a\":\"caf\u00e9 \uD83D\uDE00\"}", Vouch.Canonicalize("{\"a\":\"caf\u00e9 \uD83D\uDE00\"}"));
    }

    [Fact]
    public void EveryTextGoesThroughOneCheck()
    {
        var missing = typeof(Vouch).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public))
            .Where(m => m.Attributes.HasFlag(MethodAttributes.PinvokeImpl))
            .SelectMany(m => m.GetParameters().Select(p => (m, p)))
            .Where(x => x.p.ParameterType == typeof(string))
            .Where(x => x.p.GetCustomAttribute<MarshalAsAttribute>() is not { Value: UnmanagedType.CustomMarshaler } a
                        || a.MarshalTypeRef?.Name != "NativeText")
            .Select(x => x.m.Name + "(" + x.p.Name + ")")
            .ToList();
        Assert.Empty(missing);
        Assert.Contains(typeof(Vouch).Assembly.GetTypes(), t => t.Name == "NativeText");
    }

    [Fact]
    public void GuardTextIsCheckedToo()
    {
        // Half a character is refused, and a zero character is written escaped,
        // so the only zero byte is the last one.
        Assert.ThrowsAny<ArgumentException>(() => GuardNative.Utf8.GetBytes("\ud800"));
        byte[] request = GuardNative.Request("x", w => w.WriteString("a", "x\0y"));
        Assert.Equal(new[] { request.Length - 1 }, Enumerable.Range(0, request.Length).Where(i => request[i] == 0));
    }

    [Fact]
    public void NoNativeCallTakesTextAnyOtherWay()
    {
        var methods = typeof(Vouch).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Instance | BindingFlags.NonPublic
                                          | BindingFlags.Public | BindingFlags.DeclaredOnly))
            .ToList();
        // A [LibraryImport] call is built by a source generator and its text
        // parameters are not marshalled with NativeText, so none is allowed.
        Assert.Empty(methods
            .Where(m => m.GetCustomAttributes().Any(a => a.GetType().Name == "LibraryImportAttribute"))
            .Select(m => m.DeclaringType + "." + m.Name));
        // A native call takes text as a string (checked above), numbers, and
        // out pointers for what the core gives back. Only vouch_string_free
        // takes a pointer in.
        static bool NumberOrString(Type t) =>
            t == typeof(string) || (t.IsPrimitive && t != typeof(IntPtr) && t != typeof(UIntPtr) && t != typeof(char));
        // GuardNative sends the guard's JSON (and the robot tools requests that
        // hold a seed) as UTF-8 bytes it checks itself (no zero byte, no half
        // character; see GuardTextIsCheckedToo), and
        // UnixFile calls the C library, which is not the core.
        var other = methods
            .Where(m => m.Attributes.HasFlag(MethodAttributes.PinvokeImpl))
            .Where(m => m.DeclaringType?.Name is not ("GuardNative" or "UnixFile"))
            .SelectMany(m => m.GetParameters().Select(p => (m, p)))
            .Where(x => !NumberOrString(x.p.ParameterType))
            .Where(x => !(x.p.IsOut && x.p.ParameterType == typeof(IntPtr).MakeByRefType()))
            .Where(x => !(x.m.Name == "vouch_string_free" && x.p.ParameterType == typeof(IntPtr)))
            // The media call takes a picture or a sound as bytes and their
            // length: data, never text.
            .Where(x => !(x.m.Name == "vouch_media_bytes" && (x.p.ParameterType == typeof(byte[]) || x.p.ParameterType == typeof(UIntPtr))))
            .Select(x => x.m.Name + "(" + x.p.ParameterType.Name + " " + x.p.Name + ")")
            .ToList();
        Assert.Empty(other);
    }
}
