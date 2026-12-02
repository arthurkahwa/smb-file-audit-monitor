using Microsoft.Extensions.Hosting;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>
/// Windows-Dienst-Hülle um den <see cref="WatcherSupervisor"/>: startet den Ablauf und überlässt das geordnete
/// Herunterfahren (Channel und Spool leeren, Journal und Coverage schreiben) dem Host innerhalb von
/// <c>HostOptions.ShutdownTimeout</c>. Geänderte gespeicherte Einstellungen baut der Supervisor ohne Dienstneustart ein
/// (#43); die lokalen Speicher gibt er erst nach beendetem Ablauf frei, sonst bleiben sie bis zum Prozessende offen.
/// </summary>
public sealed class WatcherWorker(WatcherSupervisor supervisor) : BackgroundService
{
    /// <inheritdoc />
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => supervisor.RunAsync(stoppingToken);
}
