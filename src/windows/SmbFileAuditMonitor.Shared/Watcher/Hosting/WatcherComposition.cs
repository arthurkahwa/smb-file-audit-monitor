using Serilog;
using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.Shared.Shares;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Telemetry;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>Windows-Adapter des Watchers (in Tests Fakes); alles Übrige ist plattformneutral.</summary>
/// <param name="Capture">Erfassungsquellen, Log-Wartung, Dateisystemzugriffe.</param>
/// <param name="Shares">Auflösung Freigabename → lokaler Pfad (<c>NetShareGetInfo</c>).</param>
/// <param name="Sacl">Lesen der SACL einer Freigabewurzel.</param>
/// <param name="Auditpol">Abfrage der Überwachungsrichtlinie.</param>
/// <param name="DataDirectoryGuard">Legt das Datenverzeichnis mit restriktiver ACL an bzw. lehnt ein zu offenes ab.</param>
/// <param name="Repairer">Optionale SACL-Reparatur (nur mit <c>AutoRepairSacl</c>).</param>
public sealed record WatcherPlatform(
    ICapturePlatform Capture,
    IShareResolver Shares,
    ISaclReader Sacl,
    IAuditpolRunner Auditpol,
    ISecretDirectoryGuard DataDirectoryGuard,
    ISaclRepairer? Repairer = null);

/// <summary>Verdrahteter Watcher mit den langlebigen lokalen Speichern, die beim Beenden freigegeben werden.</summary>
public sealed class WatcherRuntime : IWatcherInstance
{
    private readonly IReadOnlyList<IDisposable> _owned;

    internal WatcherRuntime(WatcherHost host, CaptureServices services, IReadOnlyList<IDisposable> owned)
    {
        Host = host;
        Services = services;
        _owned = owned;
    }

    /// <summary>Langlebige Erfassungsbausteine (für Verdrahtungstests).</summary>
    internal CaptureServices Services { get; }

    /// <summary>Plattformneutraler Ablauf des Dienstes.</summary>
    public WatcherHost Host { get; }

    /// <inheritdoc />
    public Task RunAsync(CancellationToken stoppingToken) => Host.RunAsync(stoppingToken);

    /// <summary>Gibt Spool, Journal, Identitätspuffer und Abgleichsspeicher frei (in umgekehrter Reihenfolge).</summary>
    public ValueTask DisposeAsync()
    {
        List<Exception>? errors = null;
        for (var i = _owned.Count - 1; i >= 0; i--)
        {
            try
            {
                _owned[i].Dispose();
            }
            catch (Exception ex)
            {
                (errors ??= []).Add(ex);
            }
        }
        if (errors is not null)
            throw new AggregateException("Freigabe der lokalen Speicher fehlgeschlagen.", errors);
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// DI-Verdrahtung des Watcher-Dienstes (#42): baut aus nicht geheimer Konfiguration, Secret-Store und Plattformadaptern
/// Spool, SubjectKey-/Pending-Identity-Store, Writer/Drainer, Recovery, Reconciliation, SACL-/Policy-Prüfung,
/// Scrub-Journal und Scrubber sowie Registrierung/Heartbeat (<see cref="WatcherHost"/>).
/// </summary>
public static class WatcherComposition
{
    /// <summary>HMAC-Schlüssel des <c>SubjectKey</c> (auf allen Watchern gleich, ≥ 32 Byte).</summary>
    public static readonly string SubjectKeySecretName = "Privacy.SubjectKeyHmac";

    /// <summary>HMAC-Schlüssel des <c>EventKey</c> (auf allen Watchern gleich, ≥ 32 Byte).</summary>
    public static readonly string EventKeySecretName = "Privacy.EventKeyHmac";

    /// <summary>AES-256-Schlüssel des lokalen Identitätspuffers (genau 32 Byte).</summary>
    public static readonly string PendingIdentitySecretName = "Privacy.PendingIdentityKey";

    /// <summary>Höchstabstand, in dem die Identität eines bekannten Subjekts erneut gepuffert wird.</summary>
    private static readonly TimeSpan IdentityRefreshInterval = TimeSpan.FromHours(1);

    /// <summary>Verdrahtet den Watcher.</summary>
    /// <param name="configuredConnectionString">Verbindungszeichenfolge aus der Konfiguration, ohne Passwort.</param>
    /// <param name="metrics">
    /// Metriken (Spec Component 8.2, #54): umhüllt Ledger-Writer, Dead-Letter-Senke, Scrub- und Abgleichsprotokoll sowie je
    /// Sitzung Coalescer und Korrelator mit den Metered-Dekoratoren. <c>null</c>: keine Metriken.
    /// </param>
    /// <exception cref="InvalidOperationException">Ungültige Konfiguration, Passwort in der Konfiguration oder fehlendes Geheimnis.</exception>
    public static WatcherRuntime Build(
        WatcherServiceSettings settings,
        string? configuredConnectionString,
        ISecretStore secrets,
        WatcherPlatform platform,
        WatcherIdentity identity,
        TimeProvider clock,
        ILogger? logger = null,
        AuditMetrics? metrics = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(platform);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(clock);
        var log = logger ?? Serilog.Core.Logger.None;

        settings.Validate();
        var connection = WatcherConnectionString.Build(configuredConnectionString, secrets);
        var subjectKey = RequireSecret(secrets, SubjectKeySecretName);
        var eventKey = RequireSecret(secrets, EventKeySecretName);
        var identityKey = RequireSecret(secrets, PendingIdentitySecretName);

        // Spool, Journal und Identitätspuffer nur in einem Verzeichnis mit restriktiver ACL (SYSTEM, Administratoren,
        // Dienstkonto; ohne Vererbung); ein bestehendes, zu offenes Verzeichnis verhindert den Start
        platform.DataDirectoryGuard.EnsureSecure(settings.Paths.DataDirectory!);
        var owned = new List<IDisposable>();
        try
        {
            var protector = Own(owned, new AesGcmIdentityProtector(identityKey));
            var pending = Own(owned, new SqlitePendingIdentityStore(new PendingIdentityStoreOptions { Path = settings.PendingIdentityPath }, protector));
            var spool = Own(owned, new SqliteDurableSpool(new SpoolOptions
            {
                Path = settings.SpoolPath,
                MaxSizeBytes = settings.WatcherSettings.SpoolMaxSizeMb * 1024L * 1024L,
            }));
            var journal = Own(owned, new SqliteScrubJournal(new ScrubJournalOptions { Path = settings.ScrubJournalPath }));
            var reconciliation = Own(owned, new SqliteReconciliationStore(new ReconciliationStoreOptions { Path = settings.ReconciliationPath }));

            var subjects = new SubjectPseudonymizer(new SubjectKeyHasher(subjectKey), pending, clock, IdentityRefreshInterval);
            var coalescer = settings.ToCoalescerOptions();
            // Metriken (#54): die SQL-Adapter messen über die Metered-Dekoratoren, ohne selbst Metriken zu kennen
            IAuditEventWriter writer = new SqlAuditEventWriter(connection);
            IDeadLetterSink deadLetters = new SqlDeadLetterSink(connection);
            IScrubRecorder scrubRecorder = new SqlScrubRecorder(connection);
            IReconciliationRunRecorder runRecorder = new SqlReconciliationRunRecorder(connection, identity.InstanceId);
            if (metrics is not null)
            {
                writer = new MeteredAuditEventWriter(writer, metrics);
                deadLetters = new MeteredDeadLetterSink(deadLetters, metrics);
                scrubRecorder = new MeteredScrubRecorder(scrubRecorder, metrics);
                runRecorder = new MeteredReconciliationRunRecorder(runRecorder, metrics);
            }
            var drainer = new SpoolDrainer(spool, new SubjectKeyResolver(pending, new SqlDataSubjectStore(connection)),
                writer, deadLetters, SqlTransientErrors.IsTransient, log: log);
            var alerts = new LoggingAlertSink(log);

            var services = new CaptureServices
            {
                Platform = platform.Capture,
                Spool = spool,
                Drainer = drainer,
                Pseudonymizer = new AuditEventPseudonymizer(subjects, new EventDeduplicator(eventKey, coalescer.CoalesceWindowMs)),
                Baselines = reconciliation,
                Coverage = reconciliation,
                RunRecorder = runRecorder,
                Hasher = new Sha256FileHasher(),
                Journal = journal,
                JournalWriter = journal,
                LedgerConfirmer = new SqlLedgerConfirmer(connection),
                ScrubRecorder = scrubRecorder,
                ScrubAlerts = alerts,
                Clock = clock,
                Pipeline = settings.ToPipelineOptions(),
                Coalescer = coalescer,
                Reconciliation = settings.ToReconciliationOptions(),
                Scrub = settings.ToScrubOptions(),
                Metrics = metrics,
            };

            var auditOptions = settings.ToAuditConfigCheckOptions();
            var verifier = new SaclVerifier(new AuditpolPolicyReader(platform.Auditpol), platform.Sacl,
                new SaclVerifierOptions(CheckFileShareAuditPolicy: settings.CollectionEngine.EnableFileShareAuditing));
            var audit = new AuditConfigCheckService(verifier, new SqlAuditConfigCheckStore(connection, identity.InstanceId), alerts,
                clock, auditOptions, platform.Repairer, logger: log);

            var registry = new SqlWatcherRegistry(connection);
            var host = new WatcherHost(registry, platform.Shares, registry, new CaptureSessionFactory(services), audit, identity,
                settings.ToHostOptions(), settings.ToCorrelatorOptions(), clock, log, settings.ToClockSkewOptions());
            return new WatcherRuntime(host, services, owned);
        }
        catch
        {
            for (var i = owned.Count - 1; i >= 0; i--)
                owned[i].Dispose();
            throw;
        }
    }

    private static byte[] RequireSecret(ISecretStore secrets, string name) =>
        secrets.Get(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"Geheimnis '{name}' fehlt im Secret-Store.");

    private static T Own<T>(List<IDisposable> owned, T item) where T : IDisposable
    {
        owned.Add(item);
        return item;
    }
}
