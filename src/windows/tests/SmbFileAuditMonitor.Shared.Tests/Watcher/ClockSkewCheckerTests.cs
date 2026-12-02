using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Uhrabweichung gegen SELECT SYSUTCDATETIME() (Spec 3b.11).</summary>
public class ClockSkewCheckerTests
{
    private static readonly DateTimeOffset Now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private sealed class FixedServerClock(DateTime utc) : IServerClock
    {
        public Task<DateTime> GetUtcNowAsync(CancellationToken ct) => Task.FromResult(utc);
    }

    private static ClockSkewChecker Checker(int sqlOffsetMs, int max = 2000) =>
        new(new FixedServerClock(Now.UtcDateTime.AddMilliseconds(sqlOffsetMs)), new FakeTimeProvider(Now), new ClockSkewOptions(max));

    [Theory]
    [InlineData(0)]
    [InlineData(1500)]
    [InlineData(-2000)]
    public async Task InnerhalbDerGrenze_KeineWarnung_FensterUnveraendert(int sqlOffsetMs)
    {
        var result = await Checker(sqlOffsetMs).CheckAsync(CancellationToken.None);

        Assert.False(result.ExceedsLimit);
        Assert.Null(result.Warning);
        Assert.Equal(new CorrelatorOptions(), result.Widen(new CorrelatorOptions()));
    }

    [Theory]
    [InlineData(-3000, 3000)] // lokale Uhr geht vor
    [InlineData(4500, 4500)]  // lokale Uhr geht nach
    public async Task UeberGrenze_WarnungUndFensterErweitertUmAbweichung(int sqlOffsetMs, int expectedExtraMs)
    {
        var result = await Checker(sqlOffsetMs).CheckAsync(CancellationToken.None);

        Assert.True(result.ExceedsLimit);
        Assert.NotNull(result.Warning);
        Assert.Equal(TimeSpan.FromMilliseconds(-sqlOffsetMs), result.Skew);
        var widened = result.Widen(new CorrelatorOptions(2000, 8000));
        Assert.Equal(2000 + expectedExtraMs, widened.CorrelationWindowMs);
        Assert.Equal(8000, widened.CorrelationGraceMs);
    }

    [Fact]
    public async Task ErweitertesFenster_UeberschreitetGraceNicht()
    {
        var result = await Checker(9000).CheckAsync(CancellationToken.None);

        var widened = result.Widen(new CorrelatorOptions(2000, 8000));

        Assert.True(widened.CorrelationGraceMs >= widened.CorrelationWindowMs);
    }

    [Fact]
    public void UngueltigeGrenze_Wirft() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClockSkewOptions(-1));
}
