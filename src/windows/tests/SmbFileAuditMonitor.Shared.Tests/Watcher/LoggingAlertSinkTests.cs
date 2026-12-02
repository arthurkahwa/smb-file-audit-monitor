using Serilog.Events;
using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.Tests.Ledger;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Alarme des Watchers landen im strukturierten Log (ohne Identitäten, ohne Archivpfade).</summary>
public class LoggingAlertSinkTests
{
    private readonly CapturingSink _sink = new();

    [Fact]
    public async Task AuditAlarm_WirdAlsFehlerMitFreigabeIdProtokolliert()
    {
        var sut = new LoggingAlertSink(_sink.Logger());

        await sut.RaiseAsync(new AuditAlert(AuditAlertKind.AuditingNotConfigured, AuditAlertSeverity.High, 10, "Finance", "SACL fehlt"),
            CancellationToken.None);

        var e = Assert.Single(_sink.Events);
        Assert.Equal(LogEventLevel.Error, e.Level);
        Assert.Equal("10", e.Properties["ShareId"].ToString());
    }

    [Fact]
    public async Task DataAtRisk_IstKritisch_UndNenntNurDenRecordIdBereich()
    {
        var sut = new LoggingAlertSink(_sink.Logger());

        await sut.DataAtRiskAsync(100, 120, @"C:\ProgramData\SmbFileAuditMonitor\archive\rest.evtx", CancellationToken.None);
        await sut.ExportNotDeletedAsync(@"C:\ProgramData\SmbFileAuditMonitor\archive\export.evtx", CancellationToken.None);

        Assert.Equal([LogEventLevel.Fatal, LogEventLevel.Error], _sink.Events.Select(e => e.Level));
        Assert.Equal("100", _sink.Events[0].Properties["FromRecordId"].ToString());
        Assert.All(_sink.Events, e => Assert.DoesNotContain("ProgramData", e.RenderMessage(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal));
    }
}
