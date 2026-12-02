using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.WebApp.Privacy;

/// <summary>Führt den Retention-Job zyklisch aus; Fehler werden ohne Personenbezug protokolliert und beenden den Dienst nicht.</summary>
public sealed partial class RetentionHostedService(
    IDataSubjectAdminStore store,
    IAppAuditLog audit,
    IOptions<RetentionOptions> options,
    ILogger<RetentionHostedService> log) : BackgroundService
{
    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = options.Value;
        if (!o.Enabled)
        {
            return;
        }

        try
        {
            await Task.Delay(o.StartDelay, stoppingToken).ConfigureAwait(false);
            using var timer = new PeriodicTimer(o.Interval);
            do
            {
                await RunOnceAsync(o.RetentionDays, stoppingToken).ConfigureAwait(false);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // Herunterfahren
        }
    }

    private async Task RunOnceAsync(int retentionDays, CancellationToken ct)
    {
        try
        {
            var result = await new RetentionJob(store, audit, retentionDays).RunAsync(ct).ConfigureAwait(false);
            LogRun(log, result.Eligible, result.Shredded, result.Blocked);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Nur der Typ, nie die Meldung: sie könnte SQL-Parameterwerte enthalten
            LogFailed(log, ex.GetType().Name);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Retention-Lauf: {Eligible} berechtigt, {Shredded} geschreddert, {Blocked} blockiert.")]
    private static partial void LogRun(ILogger logger, int eligible, int shredded, int blocked);

    [LoggerMessage(Level = LogLevel.Error, Message = "Retention-Lauf fehlgeschlagen ({ErrorType}).")]
    private static partial void LogFailed(ILogger logger, string errorType);
}
