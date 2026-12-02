using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.Shared.Shares;
using SmbFileAuditMonitor.Shared.Sources;
using SmbFileAuditMonitor.Shared.Telemetry;
using SmbFileAuditMonitor.Shared.Watcher;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>
/// DI-Verdrahtung des Watcher-Dienstes (#42): alle Bausteine aus Konfiguration, Secret-Store und Plattformadaptern;
/// Geheimnisse nur aus dem Secret-Store, lokale Speicher im Datenverzeichnis, Freigabe beim Beenden.
/// </summary>
public sealed class WatcherCompositionTests : IDisposable
{
    private const string Connection = "Server=sql;Database=FileAuditDb;Integrated Security=true;TrustServerCertificate=true";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fw-composition-" + Guid.NewGuid().ToString("N"));
    private readonly MemorySecrets _secrets = new();
    private readonly RecordingGuard _guard = new();

    public WatcherCompositionTests()
    {
        _secrets.Set(WatcherComposition.SubjectKeySecretName, Key(1));
        _secrets.Set(WatcherComposition.EventKeySecretName, Key(2));
        _secrets.Set(WatcherComposition.PendingIdentitySecretName, Key(3));
    }

    public void Dispose()
    {
        if (Directory.Exists(_dir))
            Directory.Delete(_dir, recursive: true);
    }

    private static byte[] Key(byte fill) => Enumerable.Repeat(fill, 32).ToArray();

    private WatcherServiceSettings Settings() => new() { Paths = { DataDirectory = _dir } };

    private static WatcherIdentity Identity() => new(Guid.NewGuid(), "FS01", null, "1.0.0", null);

    private WatcherRuntime Build(WatcherServiceSettings? settings = null, string? connection = Connection, AuditMetrics? metrics = null) =>
        WatcherComposition.Build(settings ?? Settings(), connection, _secrets, Platform(), Identity(), TimeProvider.System,
            metrics: metrics);

    private WatcherPlatform Platform() =>
        new(new NullCapturePlatform(), new NullShareResolver(), new NullSaclReader(), new NullAuditpolRunner(), _guard);

    [Fact]
    public async Task Build_VerdrahtetHost_UndLegtLokaleSpeicherImDatenverzeichnisAn()
    {
        var settings = Settings();
        var runtime = Build(settings);

        Assert.NotNull(runtime.Host);
        Assert.Equal(WatcherHostState.Starting, runtime.Host.GetHealth().State);
        Assert.True(File.Exists(settings.SpoolPath));
        Assert.True(File.Exists(settings.ScrubJournalPath));
        Assert.True(File.Exists(settings.PendingIdentityPath));
        Assert.True(File.Exists(settings.ReconciliationPath));

        await runtime.DisposeAsync();

        // Nach der Freigabe sind die SQLite-Dateien nicht mehr gesperrt
        Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public async Task Build_SichertDasDatenverzeichnisVorDemAnlegenDerSpeicher()
    {
        var runtime = Build();

        Assert.Equal([_dir], _guard.Secured);
        Assert.False(_guard.StoresExistedWhenSecured);
        await runtime.DisposeAsync();
    }

    [Fact]
    public void Build_DatenverzeichnisZuOffen_StartetNicht_UndLegtKeineSpeicherAn()
    {
        _guard.Reject = true;
        var settings = Settings();

        Assert.Throws<InvalidOperationException>(() => Build(settings));
        Assert.False(File.Exists(settings.SpoolPath));
        Assert.False(File.Exists(settings.ScrubJournalPath));
    }

    [Fact]
    public async Task Build_MitMetriken_UmhuelltBausteineMitDenMeteredDekoratoren()
    {
        // #54: In Produktion messen die Dekoratoren aus Telemetry/MeteredDecorators.cs (Spec Component 8.2)
        using var metrics = new AuditMetrics();
        var runtime = Build(metrics: metrics);

        var services = runtime.Services;
        Assert.Same(metrics, services.Metrics);
        Assert.IsType<MeteredAuditEventWriter>(services.Drainer.Writer);
        Assert.IsType<MeteredDeadLetterSink>(services.Drainer.DeadLetters);
        Assert.IsType<MeteredScrubRecorder>(services.ScrubRecorder);
        Assert.IsType<MeteredReconciliationRunRecorder>(services.RunRecorder);
        await runtime.DisposeAsync();
    }

    [Fact]
    public async Task Build_OhneMetriken_KeineDekoratoren()
    {
        var runtime = Build();

        var services = runtime.Services;
        Assert.Null(services.Metrics);
        Assert.IsNotType<MeteredAuditEventWriter>(services.Drainer.Writer);
        Assert.IsNotType<MeteredScrubRecorder>(services.ScrubRecorder);
        await runtime.DisposeAsync();
    }

    [Theory]
    [InlineData("Privacy.SubjectKeyHmac")]
    [InlineData("Privacy.EventKeyHmac")]
    [InlineData("Privacy.PendingIdentityKey")]
    public void Build_FehlenderSchluessel_WirftMitNamenDesGeheimnisses(string name)
    {
        _secrets.Remove(name);

        var ex = Assert.Throws<InvalidOperationException>(() => Build());
        Assert.Contains(name, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Build_PasswortInDerKonfiguration_Wirft() =>
        Assert.Throws<InvalidOperationException>(() => Build(connection: Connection + ";Password=geheim"));

    [Fact]
    public void Build_UngueltigeEinstellungen_Wirft() =>
        Assert.Throws<InvalidOperationException>(() => Build(new WatcherServiceSettings()));

    // ------------------------------------------------------------------ Fakes

    private sealed class MemorySecrets : ISecretStore
    {
        private readonly Dictionary<string, byte[]> _values = new(StringComparer.OrdinalIgnoreCase);

        public byte[]? Get(string name) => _values.GetValueOrDefault(name);

        public void Set(string name, byte[] value) => _values[name] = value;

        public bool Remove(string name) => _values.Remove(name);
    }

    /// <summary>Fake der ACL-Prüfung: legt das Verzeichnis an (ohne ACL) oder lehnt es ab.</summary>
    private sealed class RecordingGuard : ISecretDirectoryGuard
    {
        public List<string> Secured { get; } = [];
        public bool Reject { get; set; }
        public bool StoresExistedWhenSecured { get; private set; }

        public void EnsureSecure(string directory)
        {
            if (Reject)
                throw new InvalidOperationException("Verzeichnis zu offen.");
            Secured.Add(directory);
            StoresExistedWhenSecured = Directory.Exists(directory) && Directory.EnumerateFiles(directory).Any();
            Directory.CreateDirectory(directory);
        }
    }

    private sealed class NullCapturePlatform : ICapturePlatform
    {
        public IRawFsEventSource CreateFileSystemSource(string rootPath, IFsOverflowObserver overflow, ISourceStartObserver started, string key) =>
            throw new NotSupportedException();

        public ISecurityEventSource CreateSecuritySource(ISecurityEventObserver observer, ISourceStartObserver started, string key) =>
            throw new NotSupportedException();

        public ISecurityLogBackfillSource CreateBackfillSource() => throw new NotSupportedException();

        public IRecordRangeProbe? CreateRecordRangeProbe() => null;

        public IFileSystemRecordCounter? FileSystemRecordCounter => null;

        public ILongPathResolver? LongPathResolver => null;

        public IPathExistence PathExistence => throw new NotSupportedException();

        public IDirectoryScanner DirectoryScanner => throw new NotSupportedException();

        public IEventLogMaintenance EventLogMaintenance => throw new NotSupportedException();
    }

    private sealed class NullShareResolver : IShareResolver
    {
        public ShareResolution Resolve(string shareName) => throw new NotSupportedException();
    }

    private sealed class NullSaclReader : ISaclReader
    {
        public Task<SaclReadResult> ReadAsync(string localPath, CancellationToken ct) => throw new NotSupportedException();
    }

    private sealed class NullAuditpolRunner : IAuditpolRunner
    {
        public Task<AuditpolRunResult> RunAsync(AuditSubcategory subcategory, CancellationToken ct) => throw new NotSupportedException();
    }
}
