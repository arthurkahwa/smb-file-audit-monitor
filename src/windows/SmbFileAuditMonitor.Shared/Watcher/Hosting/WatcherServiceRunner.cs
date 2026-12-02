using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>
/// Führt den gebauten Host des Watcher-Dienstes aus (#56). Ein angeforderter Stopp ist nie ein Startfehler: überschreitet
/// das Herunterfahren die Host-Frist, wirft der Host eine <see cref="OperationCanceledException"/>; das wird als Warnung
/// protokolliert (Spool bleibt durabel). FTL nur, wenn der Host nicht gestartet ist oder unerwartet abbricht.
/// </summary>
public static class WatcherServiceRunner
{
    /// <summary>Läuft bis zum Ende des Hosts; liefert den Exit-Code des Prozesses (0 auch nach angefordertem Stopp).</summary>
    public static async Task<int> RunAsync(IHost host, Serilog.ILogger log)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(log);
        var lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();
        try
        {
            await host.RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (OperationCanceledException) when (lifetime.ApplicationStopping.IsCancellationRequested)
        {
            log.Warning("Herunterfahren des Watcher-Dienstes hat die Host-Frist überschritten; nicht geschriebene Ereignisse bleiben im Spool.");
            return 0;
        }
        catch (Exception ex) when (lifetime.ApplicationStopping.IsCancellationRequested)
        {
            // Nur Typ und SQL-Fehlerangaben, nie der Meldungstext (#53)
            log.Error("Fehler beim Herunterfahren des Watcher-Dienstes: {Error}", SqlErrorDescription.Describe(ex));
            return 0;
        }
        catch (Exception ex) when (!lifetime.ApplicationStarted.IsCancellationRequested)
        {
            // Nur Typ und SQL-Fehlerangaben, nie der Meldungstext (#53): er kann Pfade, Konto- oder Benutzernamen enthalten
            log.Fatal("Watcher-Dienst konnte nicht starten: {Error}", SqlErrorDescription.Describe(ex));
            return 1;
        }
        catch (Exception ex)
        {
            log.Fatal("Watcher-Dienst unerwartet beendet: {Error}", SqlErrorDescription.Describe(ex));
            return 1;
        }
    }
}
