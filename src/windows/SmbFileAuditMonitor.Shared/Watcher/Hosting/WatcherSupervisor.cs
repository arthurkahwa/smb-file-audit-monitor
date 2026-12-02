using Microsoft.Extensions.Configuration;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Settings;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>Verdrahtete, laufende Watcher-Instanz (<see cref="WatcherRuntime"/>; in Tests ein Fake).</summary>
public interface IWatcherInstance : IAsyncDisposable
{
    /// <summary>Läuft bis zum Abbruch und fährt dann geordnet herunter (Channel und Spool leeren).</summary>
    Task RunAsync(CancellationToken stoppingToken);
}

/// <summary>
/// Übernimmt gespeicherte Einstellungen im Watcher ohne Dienstneustart (Issue #43). Ändert sich ein Watcher-Schlüssel
/// (<c>CollectionEngine:*</c>, <c>EventLogScrubSettings:*</c>), fährt die laufende Instanz geordnet herunter (der durable
/// Spool bleibt erhalten, at-least-once + EventKey-Dedup), wird freigegeben und mit den neuen Werten neu aufgebaut. Die
/// Lücke der Dateisystemüberwachung schließt der Ausfallzeit-Abgleich beim Start der neuen Sitzung. Scheitert der
/// Neuaufbau mit den gespeicherten Werten, gilt die statische Konfiguration.
/// </summary>
public sealed class WatcherSupervisor
{
    private static readonly string[] WatcherPrefixes = ["CollectionEngine:", "EventLogScrubSettings:"];

    private readonly IWatcherInstance _initial;
    private readonly IConfiguration _configuration;
    private readonly StoredSettingsSnapshot _stored;
    private readonly Func<WatcherServiceSettings, IWatcherInstance> _build;
    private readonly Serilog.ILogger _log;

    /// <summary>Erzeugt den Supervisor.</summary>
    /// <param name="initial">Beim Start gebaute Instanz (aus Konfiguration und dem dann gelesenen Stand).</param>
    /// <param name="configuration">Statische Konfiguration.</param>
    /// <param name="stored">Gespeicherte Einstellungen.</param>
    /// <param name="build">Baut eine Instanz (unter Windows <see cref="WatcherComposition.Build"/>).</param>
    /// <param name="log">Logger.</param>
    public WatcherSupervisor(IWatcherInstance initial, IConfiguration configuration, StoredSettingsSnapshot stored,
        Func<WatcherServiceSettings, IWatcherInstance> build, Serilog.ILogger log)
    {
        ArgumentNullException.ThrowIfNull(initial);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(build);
        ArgumentNullException.ThrowIfNull(log);
        _initial = initial;
        _configuration = configuration;
        _stored = stored;
        _build = build;
        _log = log;
    }

    /// <summary>Läuft, bis die Instanz von sich aus endet oder <paramref name="stoppingToken"/> abbricht.</summary>
    public async Task RunAsync(CancellationToken stoppingToken)
    {
        var instance = _initial;
        var active = WatcherValues(_stored.Values);
        while (true)
        {
            bool reconfigure;
            using (var restart = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                var run = instance.RunAsync(restart.Token);
                try
                {
                    reconfigure = await WaitForChangeAsync(run, active).ConfigureAwait(false);
                    if (reconfigure)
                    {
                        _log.Information("Gespeicherte Watcher-Einstellungen geändert; der Watcher wird mit den neuen Werten neu aufgebaut.");
                        await restart.CancelAsync().ConfigureAwait(false);
                    }

                    await run.ConfigureAwait(false);
                }
                finally
                {
                    // Erst nach beendetem Ablauf freigeben (Spool, Journal, Identitätspuffer)
                    await instance.DisposeAsync().ConfigureAwait(false);
                }
            }

            if (!reconfigure || stoppingToken.IsCancellationRequested)
                return;

            active = WatcherValues(_stored.Values);
            instance = Rebuild();
        }
    }

    /// <summary>Wartet auf das Ende des Ablaufs oder eine Watcher-relevante Änderung; <c>true</c> bei Änderung.</summary>
    private async Task<bool> WaitForChangeAsync(Task run, string active)
    {
        while (!run.IsCompleted)
        {
            var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using (_stored.GetChangeToken().RegisterChangeCallback(static s => ((TaskCompletionSource)s!).TrySetResult(), changed))
            {
                // Nach dem Registrieren vergleichen: eine Änderung dazwischen geht nicht verloren
                if (WatcherValues(_stored.Values) != active)
                    return true;
                await Task.WhenAny(run, changed.Task).ConfigureAwait(false);
            }
        }

        return false;
    }

    private IWatcherInstance Rebuild()
    {
        try
        {
            return _build(WatcherServiceSettings.Load(_configuration, _stored));
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            // Nur Typ und SQL-Fehlerangaben, nie der Meldungstext (#53): er kann Pfade, Konto- oder Benutzernamen enthalten
            _log.Error("Watcher konnte mit den gespeicherten Einstellungen nicht aufgebaut werden ({Error}); es gilt die statische Konfiguration.",
                SqlErrorDescription.Describe(ex));
            return _build(WatcherServiceSettings.Load(_configuration, null));
        }
    }

    private static string WatcherValues(IReadOnlyDictionary<string, string> values) =>
        string.Join('\n', values
            .Where(v => WatcherPrefixes.Any(p => v.Key.StartsWith(p, StringComparison.Ordinal)))
            .OrderBy(v => v.Key, StringComparer.Ordinal)
            .Select(v => v.Key + "=" + v.Value));
}
