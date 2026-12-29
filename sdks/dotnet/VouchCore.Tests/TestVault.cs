using System;
using System.Runtime.CompilerServices;

namespace VouchProtocol.Core.Tests;

/// <summary>No test reaches this computer's real OS vault (the Keychain or the
/// Secret Service) unless it asks for the stand-in one: a save that forgets
/// gets "no vault" instead. On Windows the vault is DPAPI, which keeps nothing
/// outside the identity file.</summary>
internal static class TestVault
{
#pragma warning disable CA2255 // a test assembly sets its environment once, before any test
    [ModuleInitializer]
    internal static void NoRealVault()
    {
        if (Environment.GetEnvironmentVariable("VOUCH_TEST_REAL_VAULT") == "1") return;
        Environment.SetEnvironmentVariable("VOUCH_VAULT", OperatingSystem.IsWindows() ? "dpapi" : "none");
    }
#pragma warning restore CA2255
}
