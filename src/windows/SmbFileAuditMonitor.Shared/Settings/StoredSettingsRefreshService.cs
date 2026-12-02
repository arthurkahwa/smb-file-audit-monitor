using Microsoft.Extensions.Hosting;

namespace SmbFileAuditMonitor.Shared.Settings;

/// <summary>
/// Hintergrunddienst (Issue #43): liest die gespeicherten Einstellungen beim Start (begrenzt auf
/// <see cref="InitialLoadTimeout"/>, damit ein Datenbankausfall den Start nicht blockiert) und danach im festen Intervall.
/// Änderungen wirken damit spätestens nach einem Intervall, ohne Neustart.
/// </summary>
public sealed class StoredSettingsRefreshService : BackgroundService
{
    /// <summary>Höchste Wartezeit auf den ersten Stand beim Start.</summary>
    public static readonly TimeSpan InitialLoadTimeout = TimeSpan.FromSeconds(10);

    private readonly StoredSettingsRefresher _refresher;
    private readonly TimeProvider _time;
    private readonly TimeSpan _interval;

    /// <summary>Erzeugt den Dienst.</summary>
    public StoredSettingsRefreshService(StoredSettingsRefresher refresher, TimeProvider time, TimeSpan interval)
    {
        ArgumentNullException.ThrowIfNull(refresher);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(interval, TimeSpan.Zero);
        _refresher = refresher;
        _time = time;
        _interval = interval;
    }

    /// <inheritdoc />
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        using var timeout = new CancellationTokenSource(InitialLoadTimeout, _time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            await _refresher.RefreshAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Zeitüberschreitung: statische Konfiguration gilt, der nächste Takt versucht es erneut
        }

        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_interval, _time, stoppingToken).ConfigureAwait(false);
                await _refresher.RefreshAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }
}
