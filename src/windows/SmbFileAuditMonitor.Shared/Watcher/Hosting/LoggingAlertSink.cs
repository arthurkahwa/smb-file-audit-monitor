using Serilog;
using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>
/// Alarmsenke des Watchers: SACL-/Policy-Mängel und Scrubber-Vorfälle gehen in das strukturierte Log (Windows-Ereignisprotokoll
/// bzw. Logdatei, Grundlage der Alarmierung). Enthält nur Ids und RecordId-Bereiche, keine Identitäten und keine Archivpfade.
/// </summary>
public sealed class LoggingAlertSink(ILogger logger) : IAuditAlertSink, IScrubAlertSink
{
    private readonly ILogger _log = logger ?? throw new ArgumentNullException(nameof(logger));

    /// <inheritdoc />
    public Task RaiseAsync(AuditAlert alert, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alert);
        _log.Error("Audit-Alarm {Kind} ({Severity}) für Freigabe {ShareId}: Überwachung nicht vollständig konfiguriert.",
            alert.Kind, alert.Severity, alert.ShareId);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ExportNotDeletedAsync(string exportFilePath, CancellationToken ct)
    {
        _log.Error("Scrubber: Exportdatei mit Klaridentitäten konnte nicht gelöscht werden; Archivverzeichnis manuell prüfen.");
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task DataAtRiskAsync(long fromRecordId, long? toRecordId, string archiveFilePath, CancellationToken ct)
    {
        _log.Fatal("Scrubber: Einträge {FromRecordId} bis {ToRecordId} sind nur noch in der Restdatei im Archivverzeichnis vorhanden (DataAtRisk).",
            fromRecordId, toRecordId);
        return Task.CompletedTask;
    }
}
