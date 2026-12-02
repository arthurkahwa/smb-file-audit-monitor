using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.WebApp.Hosting;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>
/// Erzeugt in festem Abstand (Standard 30 Minuten) einen Ledger-Digest und legt ihn auf dem WORM-Share ab (Spec 0.6.3).
/// Das Abstand ist das ungeschützte Zeitfenster. Fehler beenden den Dienst nicht; der nächste Takt versucht es erneut.
/// </summary>
public sealed partial class LedgerDigestService(
    LedgerDigestPublisher publisher,
    IOptionsMonitor<LedgerOptions> options,
    TimeProvider time,
    ILogger<LedgerDigestService> log) : BackgroundService
{
    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.CurrentValue.Enabled != true)
        {
            LogDisabled(log);
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            var started = time.GetUtcNow();
            try
            {
                await publisher.PublishAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                // Nur der Typ ins Log: Ausnahmetexte können Verbindungsdetails oder Freigabepfade enthalten
                LogPublishFailed(log, ex.GetType().Name);
            }

            try
            {
                // Intervall aus dem aktuellen Stand; eine Änderung über die Einstellungsseite wirkt sofort (#43)
                await OptionsAwareDelay.WaitAsync(options, o => o.DigestInterval, started, time, null, null, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Ledger-Digest-Erzeugung ist deaktiviert (Datenbank oder LedgerSettings:DigestStorageTarget nicht konfiguriert).")]
    private static partial void LogDisabled(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "Ledger-Digest konnte nicht erzeugt oder auf dem WORM-Share abgelegt werden ({ErrorType}); nächster Versuch zum nächsten Takt.")]
    private static partial void LogPublishFailed(ILogger logger, string errorType);
}
