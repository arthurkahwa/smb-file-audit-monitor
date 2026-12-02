using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Aktivierung der Live-Abonnements als Voraussetzung für die Reconciliation (Spec 3b.6, #42).</summary>
public class LiveSubscriptionMonitorTests
{
    [Fact]
    public async Task Aktiv_ErstWennAlleErwartetenQuellenGestartetSind()
    {
        var sut = new LiveSubscriptionMonitor(["fs:1", "fs:2", "security"]);
        var wait = sut.WhenAllActiveAsync(CancellationToken.None);

        sut.OnStarted(CaptureSourceKind.FileSystem, "fs:1", resumed: false);
        sut.OnStarted(CaptureSourceKind.Security, "security", resumed: false);
        sut.OnStarted(CaptureSourceKind.FileSystem, "fs:1", resumed: false);
        Assert.False(wait.IsCompleted);
        Assert.False(sut.IsActive);

        sut.OnStarted(CaptureSourceKind.FileSystem, "fs:2", resumed: false);
        await wait;
        Assert.True(sut.IsActive);
    }

    [Fact]
    public async Task UnbekannteQuelle_ZaehltNicht()
    {
        var sut = new LiveSubscriptionMonitor(["security"]);
        sut.OnStarted(CaptureSourceKind.FileSystem, "fs:9", resumed: false);
        Assert.False(sut.IsActive);

        sut.OnStarted(CaptureSourceKind.Security, "security", resumed: true);
        await sut.WhenAllActiveAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Warten_IstAbbrechbar()
    {
        var sut = new LiveSubscriptionMonitor(["security"]);
        using var cts = new CancellationTokenSource();
        var wait = sut.WhenAllActiveAsync(cts.Token);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wait);
    }

    [Fact]
    public void FanOut_ReichtJedesErgebnisAnAlleBeobachter()
    {
        var a = new Recording();
        var b = new Recording();
        var result = new ParseFailed(4663, 1, "x");

        new SecurityEventObserverFanOut(a, b).OnParsed(result);

        Assert.Equal([result], a.Seen);
        Assert.Equal([result], b.Seen);
    }

    private sealed class Recording : ISecurityEventObserver
    {
        public List<SecurityEventParseResult> Seen { get; } = [];

        public void OnParsed(SecurityEventParseResult result) => Seen.Add(result);
    }
}
