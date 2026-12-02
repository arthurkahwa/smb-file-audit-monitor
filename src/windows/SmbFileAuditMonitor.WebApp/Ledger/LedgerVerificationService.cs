using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.WebApp.Hosting;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>
/// Geplante und manuell angeforderte Ledger-Verifikation (Spec 1b): erste Prüfung kurz nach dem Start, danach im konfigurierten
/// Abstand (Standard 6 Stunden); <c>POST /api/ledger/verify</c> löst sofort einen Lauf aus. Das Ergebnis wird vom
/// <see cref="LedgerVerificationRunner"/> aufgezeichnet und gemeldet. Betriebsfehler beenden den Dienst nicht.
/// </summary>
public sealed partial class LedgerVerificationService(
    LedgerVerificationRunner runner,
    ILedgerVerifyTrigger trigger,
    LedgerState state,
    IOptionsMonitor<LedgerOptions> options,
    TimeProvider time,
    ILogger<LedgerVerificationService> log) : BackgroundService
{
    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!state.Enabled)
        {
            LogDisabled(log);
            return;
        }

        // Erste Prüfung nach der Startverzögerung, danach im Intervall aus dem aktuellen Stand (Änderung wirkt sofort, #43)
        var startup = options.CurrentValue.StartupVerificationDelay;
        Func<LedgerOptions, TimeSpan> interval = _ => startup;
        var since = time.GetUtcNow();
        while (!stoppingToken.IsCancellationRequested)
        {
            bool requested;
            try
            {
                requested = await OptionsAwareDelay.WaitAsync(options, interval, since, time, trigger.WaitAsync,
                    due => state.NextVerificationOn = due.UtcDateTime, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            try
            {
                await runner.RunAsync(requested ? LedgerTriggers.OnDemand : LedgerTriggers.Scheduled, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                // Betriebsfehler (z. B. SQL nicht erreichbar) ist keine Manipulation; nur der Typ ins Log
                LogRunFailed(log, ex.GetType().Name);
            }

            interval = o => o.VerificationInterval;
            since = time.GetUtcNow();
        }

        state.NextVerificationOn = null;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Ledger-Verifikation ist deaktiviert (Datenbank oder LedgerSettings:DigestStorageTarget nicht konfiguriert).")]
    private static partial void LogDisabled(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "Ledger-Verifikation konnte nicht ausgeführt werden ({ErrorType}); nächster Versuch zum nächsten Takt.")]
    private static partial void LogRunFailed(ILogger logger, string errorType);
}
