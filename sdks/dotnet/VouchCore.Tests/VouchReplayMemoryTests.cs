using VouchProtocol.Core;
using Xunit;

namespace VouchCore.Tests;

/// <summary>
/// The clock jumps ahead, entries are dropped, and it is set back. The replay
/// memory cannot say what was used before, so it refuses, the same as in every
/// language.
/// </summary>
public class VouchReplayMemoryTests
{
    private const double T = 1_796_389_509;

    [Fact]
    public void AfterTheClockIsSetBackItRefuses()
    {
        var memory = new ReplayMemory();
        Assert.True(memory.Remember("used", T + 300, T));
        Assert.True(memory.Remember("ahead", T + 3900, T + 3600));
        foreach (double moment in new[] { T, T + 10, T + 300 })
        {
            Assert.False(memory.Remember("used", T + 300, moment));
            Assert.False(memory.Remember("new", T + 600, moment));
        }
        // Once every entry it dropped has ended, it can say again.
        Assert.True(memory.Remember("new", T + 600, T + 301));
        Assert.False(memory.Remember("new", T + 600, T + 302));
    }

    [Fact]
    public void AClockThatIsSetBackALittleChangesNothing()
    {
        var memory = new ReplayMemory();
        Assert.True(memory.Remember("used", T + 30, T));
        Assert.True(memory.Remember("other", T + 400, T + 60));
        Assert.False(memory.Remember("used", T + 30, T + 29));
        Assert.True(memory.Remember("third", T + 400, T + 29));
    }

    [Fact]
    public void AReplayIsRefusedUntilItsEnd()
    {
        var memory = new ReplayMemory();
        Assert.True(memory.Remember("k", T + 30, T));
        Assert.False(memory.Remember("k", T + 30, T + 30));
        Assert.True(memory.Remember("k", T + 90, T + 31));
        Assert.False(memory.Remember("k", T + 90, T + 10));
    }
}
