namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>
/// Lädt die gespeicherte Sperrliste beim Start (Issue #71). Ist die Datenbank noch nicht erreichbar, startet die Web-App
/// trotzdem; die Sperrliste lehnt Token dann ab und holt das Laden bei der nächsten Prüfung nach.
/// </summary>
public sealed partial class JwtRevocationWarmup(IJwtRevocationList list, ILogger<JwtRevocationWarmup> logger) : IHostedService
{
    /// <inheritdoc />
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await list.EnsureLoadedAsync(cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Start darf nicht an der Datenbank scheitern
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogWarmupFailed(logger, ex);
        }
    }

    [LoggerMessage(EventId = 7102, Level = LogLevel.Warning,
        Message = "JWT-Sperrliste beim Start nicht ladbar; neuer Versuch bei der ersten Token-Prüfung.")]
    private static partial void LogWarmupFailed(ILogger logger, Exception exception);

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
