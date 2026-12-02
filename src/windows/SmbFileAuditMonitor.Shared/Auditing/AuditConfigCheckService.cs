using SmbFileAuditMonitor.Shared.Data;
using System.Collections.Concurrent;
using Serilog;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Auditing;

/// <summary>Art des Alarms; Policy-Drift („File Share“) gehört zur selben Klasse wie ein fehlender SACL (Spec 3b.5).</summary>
public enum AuditAlertKind
{
    /// <summary>Überwachung der Freigabe ist nicht (vollständig) konfiguriert.</summary>
    AuditingNotConfigured,
}

/// <summary>Schweregrad eines Alarms.</summary>
public enum AuditAlertSeverity
{
    /// <summary>Hoch: Es entsteht eine unbemerkte Lücke im Audit-Trail.</summary>
    High,
}

/// <summary>Alarm zu einer Freigabe. Enthält nie Identitäten (Benutzernamen, SIDs).</summary>
/// <param name="Kind">Art.</param>
/// <param name="Severity">Schweregrad.</param>
/// <param name="ShareId">Betroffene Freigabe.</param>
/// <param name="DisplayName">Anzeigename der Freigabe.</param>
/// <param name="Message">Beschreibung (deutsch).</param>
public sealed record AuditAlert(AuditAlertKind Kind, AuditAlertSeverity Severity, int ShareId, string DisplayName, string Message);

/// <summary>Senke für Alarme (SignalR, Log, optional E-Mail – je nach Hosting).</summary>
public interface IAuditAlertSink
{
    /// <summary>Meldet den Alarm.</summary>
    Task RaiseAsync(AuditAlert alert, CancellationToken ct);
}

/// <summary>Zeichnet ein Prüfergebnis in <c>AuditConfigCheckRecords</c> auf.</summary>
public interface IAuditConfigCheckStore
{
    /// <summary>Schreibt das Ergebnis; der Zeitpunkt wird vom Speicher (Server) gesetzt.</summary>
    Task RecordAsync(SaclCheckResult result, CancellationToken ct);
}

/// <summary>
/// Optionale automatische Reparatur des SACL (<c>AutoRepairSacl</c>, Standard aus). Die Windows-Umsetzung braucht
/// <c>SeSecurityPrivilege</c> und schreibt am Dateisystem; sie ist bewusst nicht Teil des Standardumfangs.
/// </summary>
public interface ISaclRepairer
{
    /// <summary>Versucht, den verlangten SACL zu setzen; <c>true</c>, wenn ein Versuch erfolgreich durchgeführt wurde.</summary>
    Task<bool> TryRepairAsync(MonitoredShareConfig share, CancellationToken ct);
}

/// <summary>Optionen der periodischen Prüfung.</summary>
public sealed record AuditConfigCheckOptions
{
    /// <summary>Längstes zulässiges Intervall in Minuten (ein Tag).</summary>
    public const int MaxIntervalMinutes = 24 * 60;

    /// <summary>Erzeugt die Optionen.</summary>
    /// <param name="SaclCheckIntervalMinutes">Intervall, 1 bis <see cref="MaxIntervalMinutes"/> (Spec: Standard 60).</param>
    /// <param name="JitterFraction">Zufälliger Aufschlag auf das Intervall, 0 bis 0,5 (verteilt Prüfungen mehrerer Server).</param>
    /// <param name="AutoRepairSacl">Fehlenden SACL selbst setzen (Standard aus).</param>
    public AuditConfigCheckOptions(int SaclCheckIntervalMinutes = 60, double JitterFraction = 0.1, bool AutoRepairSacl = false)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(SaclCheckIntervalMinutes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(SaclCheckIntervalMinutes, MaxIntervalMinutes);
        if (!(JitterFraction >= 0 && JitterFraction <= 0.5))
            throw new ArgumentOutOfRangeException(nameof(JitterFraction), JitterFraction, "Der Jitter muss zwischen 0 und 0,5 liegen.");

        this.SaclCheckIntervalMinutes = SaclCheckIntervalMinutes;
        this.JitterFraction = JitterFraction;
        this.AutoRepairSacl = AutoRepairSacl;
    }

    /// <summary>Intervall in Minuten.</summary>
    public int SaclCheckIntervalMinutes { get; }

    /// <summary>Jitter-Anteil.</summary>
    public double JitterFraction { get; }

    /// <summary>Selbstreparatur aktiv.</summary>
    public bool AutoRepairSacl { get; }
}

/// <summary>Periodische Prüfung der Audit-Konfiguration aus Sicht des Dienst-Hosts (#42).</summary>
public interface IAuditConfigMonitor
{
    /// <summary>Prüft sofort und dann periodisch bis zum Abbruch.</summary>
    Task RunAsync(Func<IReadOnlyList<MonitoredShareConfig>> shares, CancellationToken ct);
}

/// <summary>
/// Prüft beim Start und danach alle <see cref="AuditConfigCheckOptions.SaclCheckIntervalMinutes"/> jede aktivierte
/// Freigabe, zeichnet das Ergebnis auf und alarmiert bei Mängeln (Spec 3b.5). Fehler einzelner Freigaben,
/// des Speichers oder der Alarmsenke halten die übrigen Prüfungen nie auf, werden aber geloggt.
/// </summary>
public sealed class AuditConfigCheckService : IAuditConfigMonitor
{
    private readonly ISaclVerifier _verifier;
    private readonly IAuditConfigCheckStore _store;
    private readonly IAuditAlertSink _alerts;
    private readonly TimeProvider _clock;
    private readonly AuditConfigCheckOptions _options;
    private readonly ISaclRepairer? _repairer;
    private readonly Func<double> _random;
    private readonly ILogger _log;
    private readonly ConcurrentDictionary<int, bool> _notConfigured = new();

    /// <summary>Erzeugt den Dienst.</summary>
    /// <param name="repairer">Pflicht, wenn <see cref="AuditConfigCheckOptions.AutoRepairSacl"/> gesetzt ist, sonst ungenutzt.</param>
    /// <param name="random">Zufallsquelle in [0, 1) für den Jitter; Standard <see cref="Random.Shared"/>.</param>
    /// <param name="logger">Logger; Meldungen enthalten nur Freigabe-Ids, nie Identitäten.</param>
    /// <exception cref="ArgumentException"><c>AutoRepairSacl</c> ohne <paramref name="repairer"/>.</exception>
    public AuditConfigCheckService(
        ISaclVerifier verifier,
        IAuditConfigCheckStore store,
        IAuditAlertSink alerts,
        TimeProvider clock,
        AuditConfigCheckOptions options,
        ISaclRepairer? repairer = null,
        Func<double>? random = null,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(alerts);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(options);
        if (options.AutoRepairSacl && repairer is null)
            throw new ArgumentException("AutoRepairSacl erfordert einen ISaclRepairer.", nameof(repairer));

        _verifier = verifier;
        _store = store;
        _alerts = alerts;
        _clock = clock;
        _options = options;
        _repairer = repairer;
        _random = random ?? Random.Shared.NextDouble;
        _log = logger ?? Serilog.Core.Logger.None;
    }

    /// <summary>Die letzte Prüfung der Freigabe ergab „nicht konfiguriert“ (Flag <c>AuditingNotConfigured</c>).</summary>
    public bool IsAuditingNotConfigured(int shareId) => _notConfigured.TryGetValue(shareId, out var flagged) && flagged;

    /// <summary>
    /// Prüft sofort und dann periodisch bis zum Abbruch. Die Freigaben werden je Durchlauf neu erfragt, damit
    /// Konfigurationsänderungen greifen. Endet nur durch Abbruch (<see cref="OperationCanceledException"/>).
    /// </summary>
    public async Task RunAsync(Func<IReadOnlyList<MonitoredShareConfig>> shares, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shares);
        var interval = TimeSpan.FromMinutes(_options.SaclCheckIntervalMinutes);

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                await RunOnceAsync(shares(), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _log.Error("SACL-Prüfdurchlauf fehlgeschlagen ({Error}); nächster Versuch nach dem Intervall.", SqlErrorDescription.Describe(ex));
            }

            var jitter = Math.Clamp(_random(), 0, 1) * _options.JitterFraction;
            await Task.Delay(interval + interval * jitter, _clock, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Prüft jede aktivierte Freigabe einmal und liefert die endgültigen Ergebnisse.</summary>
    public async Task<IReadOnlyList<SaclCheckResult>> RunOnceAsync(IReadOnlyList<MonitoredShareConfig> shares, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shares);
        var results = new List<SaclCheckResult>();

        foreach (var share in shares.Where(s => s.IsEnabled))
        {
            ct.ThrowIfCancellationRequested();
            var result = await VerifyAsync(share, ct).ConfigureAwait(false);
            await RecordAsync(result, ct).ConfigureAwait(false);

            if (_options.AutoRepairSacl && !result.SaclPresent && result.Reachable && await RepairAsync(share, ct).ConfigureAwait(false))
            {
                result = await VerifyAsync(share, ct).ConfigureAwait(false);
                await RecordAsync(result, ct).ConfigureAwait(false);
            }

            _notConfigured[share.ShareId] = !result.IsHealthy;
            if (!result.IsHealthy)
                await AlertAsync(share, result, ct).ConfigureAwait(false);
            results.Add(result);
        }

        return results;
    }

    private async Task<SaclCheckResult> VerifyAsync(MonitoredShareConfig share, CancellationToken ct)
    {
        try
        {
            return await _verifier.VerifyAsync(share, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.Error("SACL-Prüfung der Freigabe {ShareId} fehlgeschlagen ({Error}).", share.ShareId, SqlErrorDescription.Describe(ex));
            return new SaclCheckResult(share.ShareId, false, false, false, null, $"Prüfung fehlgeschlagen ({SqlErrorDescription.Describe(ex)}).");
        }
    }

    private async Task RecordAsync(SaclCheckResult result, CancellationToken ct)
    {
        try
        {
            await _store.RecordAsync(result, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.Error("Prüfergebnis der Freigabe {ShareId} konnte nicht gespeichert werden ({Error}).", result.ShareId, SqlErrorDescription.Describe(ex));
        }
    }

    private async Task<bool> RepairAsync(MonitoredShareConfig share, CancellationToken ct)
    {
        try
        {
            var repaired = await _repairer!.TryRepairAsync(share, ct).ConfigureAwait(false);
            _log.Warning("Automatische SACL-Reparatur der Freigabe {ShareId} durchgeführt: {Repaired}.", share.ShareId, repaired);
            return repaired;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.Error("Automatische SACL-Reparatur der Freigabe {ShareId} fehlgeschlagen ({Error}).", share.ShareId, SqlErrorDescription.Describe(ex));
            return false;
        }
    }

    private async Task AlertAsync(MonitoredShareConfig share, SaclCheckResult result, CancellationToken ct)
    {
        _log.Error("Überwachung der Freigabe {ShareId} nicht konfiguriert: Policy {PolicyOk}, SACL {SaclPresent}, erreichbar {Reachable}, File-Share-Policy {FileShareOk}.",
            result.ShareId, result.AuditPolicyOk, result.SaclPresent, result.Reachable, result.FileShareAuditPolicyOk);
        try
        {
            await _alerts.RaiseAsync(
                new AuditAlert(AuditAlertKind.AuditingNotConfigured, AuditAlertSeverity.High, share.ShareId, share.DisplayName, result.Detail),
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.Error("Alarm für die Freigabe {ShareId} konnte nicht zugestellt werden ({Error}).", share.ShareId, SqlErrorDescription.Describe(ex));
        }
    }
}
