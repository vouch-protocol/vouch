using System;
using System.Collections.Generic;
using System.Globalization;
using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>
/// The dates in a credential are the same on every computer, whatever its
/// region: Thailand and Saudi Arabia count the years another way, and Finland
/// writes the time with dots.
/// </summary>
public class VouchCultureTests
{
    private const string Format = "yyyy-MM-ddTHH:mm:ssZ";

    [Theory]
    [InlineData("th-TH")]
    [InlineData("ar-SA")]
    [InlineData("fi-FI")]
    [InlineData("fa-IR")]
    public void DatesAreTheSameInEveryRegion(string region)
    {
        CultureInfo before = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = InItsOwnCalendar(region);
            var moment = new DateTimeOffset(2026, 12, 4, 13, 5, 9, TimeSpan.Zero);
            // This computer does know how that region writes a date.
            Assert.NotEqual("2026-12-04T13:05:09Z", moment.UtcDateTime.ToString(Format));

            AgentIdentity root = AgentIdentity.Create("root.example");
            AgentIdentity device = AgentIdentity.Create();
            string signed = root.Sign("read", "files", "https://files/x", 60);
            IsNow(new VouchCredentials.Credential(signed).ValidFrom, 0);
            IsNow(new VouchCredentials.Credential(signed).ValidUntil, 60);
            Assert.True(AgentIdentity.VerifyWith(signed, root.PublicKeyB64, root.MldsaPublicKeyB64));
            device.Trust(root.Did, root.PublicKeyB64, root.MldsaPublicKeyB64);
            Assert.True(device.Verify(signed));
            Assert.Throws<VouchException>(() => root.Sign("read", "files", "https://files/x", -120));

            string grant = VouchFleet.EnrollDevice(root, device.Did, "read", "files", "https://files", 60, postQuantum: false);
            IsNow(new VouchCredentials.Credential(grant).ValidFrom, 0);
            IsNow(new VouchCredentials.Credential(grant).ValidUntil, 60);
            var result = VouchFleet.VerifyDelegatedChain(new[] { grant, device.Sign("read", "files", "https://files/x", new SignOptions { ValidSeconds = 30, PostQuantum = false }) }, new VerifyDelegatedChainOptions { RequirePostQuantum = false, TrustedRoot = new Dictionary<string, string> { [root.Did] = root.PublicKeyB64 } });
            Assert.True(result.Ok, result.Reason);
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    /// <summary>
    /// The region with its own calendar in use. Newer ICU data (the runners
    /// on GitHub have it) gives Saudi Arabia the Gregorian calendar first,
    /// so the region's own calendar is chosen here, wherever it is offered.
    /// </summary>
    private static CultureInfo InItsOwnCalendar(string region)
    {
        var culture = new CultureInfo(region);
        foreach (Calendar calendar in culture.OptionalCalendars)
        {
            if (calendar is not GregorianCalendar)
            {
                culture.DateTimeFormat.Calendar = calendar;
                break;
            }
        }
        return culture;
    }

    private static void IsNow(string? written, int secondsLater)
    {
        var read = DateTimeOffset.ParseExact(written!, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal);
        Assert.InRange((read - DateTimeOffset.UtcNow).TotalSeconds, secondsLater - 60, secondsLater + 1);
    }
}
