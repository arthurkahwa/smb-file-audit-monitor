using SmbFileAuditMonitor.Shared.Telemetry;

namespace SmbFileAuditMonitor.WebApp.Operations;

/// <summary>
/// Liefert den Bestand offener Dead-Letter als Füllstand <c>smbaudit.deadletter.pending</c> (Spec 8.2 „dead-letter count“,
/// Issue #30). Der Zähler <c>smbaudit.deadletter.events</c> zählt nur Vorgänge im jeweiligen Prozess; der Bestand stammt
/// aus der Datenbank und gilt damit für alle Watcher. Abfrage einmal je Minute; der Wert wird zwischengespeichert, damit
/// das Abrufen von <c>/metrics</c> keine SQL-Last erzeugt. Solange keine Abfrage gelang, wird kein Wert gemeldet.
/// </summary>
public sealed partial class DeadLetterBacklogMonitor(
    IServiceScopeFactory scopes, AuditMetrics metrics, ILogger<DeadLetterBacklogMonitor> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    private long _pending = -1;

    /// <summary>Fragt den Bestand einmal ab.</summary>
    public async Task RefreshAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        var query = scope.ServiceProvider.GetRequiredService<IOperationsQuery>();
        var page = await query.GetDeadLettersAsync("Pending", 1, 1, cancellationToken).ConfigureAwait(false);
        Interlocked.Exchange(ref _pending, page.Pending);
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        metrics.ObserveDeadLetterBacklog(() => Interlocked.Read(ref _pending));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RefreshAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // Fehler der Abfrage dürfen den Dienst nicht beenden
            catch (Exception ex)
#pragma warning restore CA1031
            {
                // Nur der Typ: Ausnahmetexte könnten Verbindungsdetails enthalten
                LogRefreshFailed(logger, ex.GetType().Name);
            }

            try
            {
                await Task.Delay(Interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    [LoggerMessage(EventId = 3001, Level = LogLevel.Warning, Message = "Dead-Letter-Bestand nicht abfragbar ({ErrorType}); neuer Versuch in einer Minute.")]
    private static partial void LogRefreshFailed(ILogger logger, string errorType);
}
