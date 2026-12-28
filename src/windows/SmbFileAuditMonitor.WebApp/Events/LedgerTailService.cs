using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Options;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>
/// Hosted Service: tailt <c>dbo.FileAuditEvents</c> über das Id-Wasserzeichen und sendet neue Zeilen an die Hub-Gruppen.
/// Senden ist best-effort und blockiert nie die Aufnahme; die Datenbank bleibt die Quelle der Wahrheit (Gap-Replay holt Verpasstes).
/// </summary>
public sealed partial class LedgerTailService(
    IServiceScopeFactory scopes,
    IHubContext<AuditHub> hub,
    IOptionsMonitor<EventFeedOptions> options,
    IConfiguration configuration,
    TimeProvider time,
    ILogger<LedgerTailService> log) : BackgroundService
{
    private const int MaxBackoffMs = 30_000;

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var enabled = options.CurrentValue.Enabled ?? !string.IsNullOrWhiteSpace(configuration.GetConnectionString("FileAudit"));
        if (!enabled)
        {
            LogDisabled(log);
            return;
        }

        // Abfrageintervall und Stapelgröße je Lauf aus dem aktuellen Stand (Einstellungsseite, #43)
        var tailer = new LedgerTailer(() => options.CurrentValue, time);
        var failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            var settings = options.CurrentValue.Normalized();
            var delayMs = settings.PollIntervalMs;
            try
            {
                using var scope = scopes.CreateScope();
                var tail = scope.ServiceProvider.GetRequiredService<ILedgerTail>();
                var names = scope.ServiceProvider.GetRequiredService<Privacy.ISubjectNameLookup>();
                var sent = await tailer.PollAsync(
                    tail, (rows, ct) => PublishAsync(rows, names, ct), stoppingToken).ConfigureAwait(false);
                failures = 0;
                if (sent >= settings.BatchSize)
                {
                    continue; // Rückstand: ohne Pause weiterlesen
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                // Nur der Typ ins Log: Ausnahmetexte könnten Verbindungsdetails oder Pfade enthalten
                failures++;
                LogTailFailed(log, ex.GetType().Name, failures);
                delayMs = Math.Min(MaxBackoffMs, settings.PollIntervalMs * (1 << Math.Min(failures, 5)));
            }

            try
            {
                await Task.Delay(delayMs, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task PublishAsync(IReadOnlyList<EventDto> batch, Privacy.ISubjectNameLookup names, CancellationToken cancellationToken)
    {
        // Eine Namensabfrage je Batch; alle Hub-Clients sind Admin/Auditor und beim Verbindungsaufbau auditiert
        var rows = await batch.WithNamesAsync(names, cancellationToken).ConfigureAwait(false);
        foreach (var row in rows)
        {
            await hub.Clients.Groups(AuditGroups.All, AuditGroups.Server(row.ServerId), AuditGroups.Share(row.ShareId))
                .SendAsync("ReceiveAuditEvent", row, cancellationToken).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Ledger-Tail ist deaktiviert (keine Datenbank konfiguriert oder EventFeed:Enabled=false).")]
    private static partial void LogDisabled(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Ledger-Tail fehlgeschlagen ({ErrorType}), Versuch {Failures}; erneuter Versuch mit Wartezeit.")]
    private static partial void LogTailFailed(ILogger logger, string errorType, int failures);
}
