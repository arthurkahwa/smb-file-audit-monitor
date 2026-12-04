using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Models;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Tests.Recovery;

namespace SmbFileAuditMonitor.Shared.Tests.Reconciliation;

/// <summary>Downtime-Reconciliation, Baseline-Scan und Coverage-Watermark (Spec 3b.6).</summary>
public class ReconciliationScannerTests
{
    private const string Root = @"D:\Shares\Finance";
    private const int ShareId = 7;
    private const string UncertainKey = @"d:\shares\finance\gesperrt";
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly PathNormalizer _normalizer = new(new Dictionary<string, string>());
    private readonly FakeDirectoryScanner _tree = new();
    private readonly FakeHasher _hasher = new();
    private readonly InMemoryBaselineStore _baselines = new();
    private readonly InMemoryCoverageStore _coverage = new();
    private readonly FakeBackfillSource _log = new();
    private readonly RecordingSink _sink = new();
    private readonly RecordingRunRecorder _runs = new();
    private readonly MonitoredShare _share = new()
    {
        Id = ShareId, MonitoredServerId = 1, LocalPath = Root, UncPath = @"\\FS01\Finance", IsEnabled = true,
        DisplayName = "Finance",
    };

    private ReconciliationScanner Create(ReconciliationOptions? options = null, LiveBoundary? boundary = null) =>
        new(_normalizer, new ActionDecoder(), _tree, _hasher, _baselines, _coverage, _log, _sink, _runs, _clock, options,
            liveBoundary: boundary is null ? null : new FakeLiveBoundary(boundary));

    private static ScannedEntry File(string name, DateTime lastWrite, long length = 10) =>
        new($@"{Root}\{name}", lastWrite, length);

    private static ScannedEntry Dir(string name, DateTime lastWrite) =>
        new($@"{Root}\{name}", lastWrite, 0, IsDirectory: true);

    private static BaselineEntry Known(string name, DateTime lastWrite, long length = 10, string? hash = null) =>
        new($@"{Root}\{name}".ToLowerInvariant(), $@"{Root}\{name}", false, length, lastWrite, hash);

    private void SeedBaseline(params BaselineEntry[] entries) =>
        _baselines.Put(ShareId, new BaselineManifest(entries, [], T0.AddHours(-3)));

    private void SeedWatermark(long recordId = 100) =>
        _coverage.Put(new ShareCoverage(ShareId, recordId, T0.AddHours(-1), null, null, 0));

    private static FileAccessParsed Access(long recordId, string name, SubjectIdentity who, DateTime ts, uint mask = 0x2,
        int eventId = 4663, string handle = "0x10", string? objectName = null) =>
        new(new SecurityAuditEvent(eventId, objectName ?? $@"\\?\D:\Shares\Finance\{name}", mask, who, ts),
            recordId, handle, "File", @"C:\Windows\explorer.exe", ProcessId: 0x400);

    // ------------------------------------------------------------------ Baseline

    [Fact]
    public async Task ErsterLauf_mitBaselineScan_speichertManifest_ohneEreignisse()
    {
        _tree.SetEntries(Root, File("klein.txt", T0.AddDays(-9), 10), File("gross.bin", T0.AddDays(-9), 50_000_000), Dir("Sub", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);

        var outcome = await Create().RunAsync(_share, T0.AddDays(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Completed, outcome.Status);
        Assert.True(outcome.BaselineCreated);
        Assert.Empty(_sink.Events);
        var manifest = _baselines.Get(ShareId)!;
        Assert.Equal(3, manifest.Entries.Count);
        Assert.Equal($"hash:{Root}\\klein.txt".ToLowerInvariant() + ":10", manifest.Entries.Single(e => e.DisplayPath.EndsWith("klein.txt", StringComparison.Ordinal)).Sha256);
        Assert.Null(manifest.Entries.Single(e => e.DisplayPath.EndsWith("gross.bin", StringComparison.Ordinal)).Sha256);
        Assert.Equal(50_000_000, manifest.Entries.Single(e => e.DisplayPath.EndsWith("gross.bin", StringComparison.Ordinal)).Length);
        Assert.Null(manifest.Entries.Single(e => e.IsDirectory).Sha256);
        Assert.Equal([$@"{Root}\klein.txt"], _hasher.Hashed);
        var run = Assert.Single(_runs.Runs);
        Assert.Equal(ReconciliationScanType.Startup, run.ScanType);
        Assert.Equal(3, run.FilesScanned);
        Assert.Equal(0, run.DiscrepanciesFound);
        Assert.Equal(ReconciliationRunStatus.Completed, run.Status);
    }

    [Fact]
    public async Task ErsterLauf_initialisiertWatermark_ohneNachspielen()
    {
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(110, "a.txt", Alice, T0.AddMinutes(-5)));

        await Create().RunAsync(_share, DateTime.MinValue, ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(120, _coverage.Get(ShareId)!.LastSeenRecordId);
        Assert.Equal(T0, _coverage.Get(ShareId)!.LastMonitoredOn);
        Assert.Equal(0, _log.ReadCount);
        Assert.Empty(_sink.Events);
    }

    [Fact]
    public async Task ErsterLauf_ohneBaselineOption_speichertKeinManifest()
    {
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create(new ReconciliationOptions { EnableBaselineScan = false }).RunAsync(_share, DateTime.MinValue, ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Null(_baselines.Get(ShareId));
        Assert.Empty(_hasher.Hashed);
    }

    [Fact]
    public async Task Baseline_mitUnlesbaremVerzeichnis_merktUnsichereVerzeichnisse()
    {
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _tree.FailDirectory(Root, $@"{Root}\Gesperrt");
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create().RunAsync(_share, DateTime.MinValue, ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal([UncertainKey], _baselines.Get(ShareId)!.UncertainDirectories);
    }

    // ------------------------------------------------------------------ Baseline-Diff

    [Fact]
    public async Task NeueDatei_ohneLogEintrag_wirdAlsReconciledCreate_ohneSubjekt_gemeldet()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", T0.AddMinutes(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);

        var outcome = await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        var e = Assert.Single(_sink.Events);
        Assert.Equal(FileAction.Create, e.Action);
        Assert.Equal(AttributionState.Reconciled, e.AttributionState);
        Assert.True(e.Recovered);
        Assert.Null(e.Subject);
        Assert.Equal($@"{Root}\neu.txt", e.DisplayPath);
        Assert.Equal(1, outcome.EventsEmitted);
        Assert.Equal(1, _runs.Runs.Single().DiscrepanciesFound);
    }

    [Fact]
    public async Task NeueDatei_mitLogEintrag_erhaeltSubjektAusDemLog_unterReconciled()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        var writeTime = T0.AddMinutes(-30);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", writeTime.AddSeconds(1)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(105, "neu.txt", Alice, writeTime, mask: 0x2));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.GapFill, CancellationToken.None);

        var e = Assert.Single(_sink.Events);
        Assert.Equal(AttributionState.Reconciled, e.AttributionState);
        Assert.Equal(Alice.Sid, e.Subject!.Sid);
        Assert.True(e.CorrelationConfidence > 0);
    }

    [Fact]
    public async Task GeloeschteDatei_wirdAlsDeleteGemeldet_undMitLogEintragZugeordnet()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)), Known("weg.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(104, "weg.txt", Alice, T0.AddMinutes(-40), mask: 0x10000, handle: "0x44"));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        var e = Assert.Single(_sink.Events);
        Assert.Equal(FileAction.Delete, e.Action);
        Assert.Equal(Alice.Sid, e.Subject!.Sid);
        Assert.Equal(AttributionState.Reconciled, e.AttributionState);
    }

    [Fact]
    public async Task NachspielenOhneBaselineAenderung_meldetNoFsEvent_alsReconciled()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(110, "a.txt", Alice, T0.AddMinutes(-20)));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        var e = Assert.Single(_sink.Events);
        Assert.Equal(AttributionState.Reconciled, e.AttributionState);
        Assert.Equal(Alice.Sid, e.Subject!.Sid);
        Assert.Equal(FileAction.Update, e.Action);
        Assert.Equal(T0.AddMinutes(-20), e.Timestamp);
    }

    [Fact]
    public async Task Loeschung_ueberHandle_imNachgespieltenLog_wirdAufgeloest_unaufloesbareWerdenGezaehlt()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(
            Access(106, "x.txt", Alice, T0.AddMinutes(-30), mask: 0x10000, handle: "0x77"),
            Access(107, "ignored", Alice, T0.AddMinutes(-29), eventId: 4660, handle: "0x77", objectName: ""),
            Access(108, "ignored", Alice, T0.AddMinutes(-28), eventId: 4660, handle: "0x99", objectName: ""));

        var outcome = await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(1, outcome.UnresolvedDeletes);
        Assert.Contains(_sink.Events, e => e.Action == FileAction.Delete && e.DisplayPath.EndsWith("x.txt", StringComparison.Ordinal));
    }

    [Fact]
    public async Task NachspielenBeginntHinterWatermark_undEndetAmErmitteltenLogEnde()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(100, "a.txt", Alice, T0.AddMinutes(-50)), Access(101, "a.txt", Alice, T0.AddMinutes(-45)));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(100, _log.RequestedAfter);
        Assert.Equal(120, _log.RequestedUpTo);
        Assert.Single(_sink.Events);
        Assert.Equal(120, _coverage.Get(ShareId)!.LastSeenRecordId);
        Assert.Equal(T0, _coverage.Get(ShareId)!.LastReconciledOn);
    }

    // #64: Das Live-Abonnement liefert jeden Eintrag, der nach seinem Beginn geschrieben wird (auch verzögert, mit
    // älterem Zeitstempel). Das Nachspielen endet daher am Logende zum Beginn des Abonnements.

    [Fact]
    public async Task NachspielenEndetAmLiveBeginn_nichtAmSpaeterenLogEnde()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(105, "a.txt", Alice, T0.AddMinutes(-50)), Access(115, "a.txt", Alice, T0.AddSeconds(-2)));

        await Create(boundary: new LiveBoundary(110, T0.AddSeconds(-3)))
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(110, _log.RequestedUpTo);
        Assert.Equal(110, _coverage.Get(ShareId)!.LastSeenRecordId);
    }

    [Fact]
    public async Task BaumaenderungKurzVorLiveBeginn_ohneLogEintrag_geht_andieLiveKorrelation_nichtAlsReconciled()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("jung.txt", T0.AddSeconds(-4)), File("alt.txt", T0.AddMinutes(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);

        var outcome = await Create(boundary: new LiveBoundary(120, T0.AddSeconds(-2)))
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        var deferred = Assert.Single(_sink.Deferred);
        Assert.EndsWith("jung.txt", deferred.DisplayPath, StringComparison.Ordinal);
        Assert.Equal(FileAction.Create, deferred.Action);
        var reported = Assert.Single(_sink.Events);
        Assert.EndsWith("alt.txt", reported.DisplayPath, StringComparison.Ordinal);
        Assert.Equal(1, outcome.EventsEmitted);
    }

    [Fact]
    public async Task BaumaenderungMitZeitstempelNachLiveBeginn_wirdNichtAnDieLiveKorrelationUebergeben()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        // Zeitstempel in der Zukunft (Uhr/Dateizeit manipulierbar): kein Anspruch auf verzögerten Beleg
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("zukunft.txt", T0.AddMinutes(5)));
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create(boundary: new LiveBoundary(120, T0.AddSeconds(-2)))
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Empty(_sink.Deferred);
        Assert.Single(_sink.Events);
    }

    [Fact]
    public async Task BaumaenderungKurzVorLiveBeginn_mitLogEintrag_wirdWieBisherReconciledGemeldet()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("jung.txt", T0.AddSeconds(-4)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(105, "jung.txt", Alice, T0.AddSeconds(-4), mask: 0x2));

        await Create(boundary: new LiveBoundary(120, T0.AddSeconds(-2)))
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Empty(_sink.Deferred);
        Assert.Equal(Alice.Sid, Assert.Single(_sink.Events).Subject!.Sid);
    }

    [Fact]
    public async Task Ereignisse_ausserhalbDerFreigabe_undLesezugriffe_werdenNichtGemeldet()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(
            Access(110, "x", Alice, T0.AddMinutes(-20), objectName: @"\\?\D:\Shares\FinanceOld\a.txt"),
            Access(111, "x", Alice, T0.AddMinutes(-19), objectName: @"\\?\D:\Other\a.txt"),
            Access(112, "a.txt", Alice, T0.AddMinutes(-18), mask: 0x1));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Empty(_sink.Events);
    }

    [Fact]
    public async Task Lesezugriffe_werdenBeiAktiviertemReadAuditing_gemeldet()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _share.EnableReadAuditing = true;
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(112, "a.txt", Alice, T0.AddMinutes(-18), mask: 0x1));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(FileAction.Read, Assert.Single(_sink.Events).Action);
    }

    [Fact]
    public async Task NeuerOrdner_LesezugriffIstImAbgleichKeinBeleg()
    {
        // #57/Sicherheitsprüfung: Der Abgleich kennt nur die Änderungszeit des Ordners; ein Lesen in deren Nähe belegt
        // die Anlage nicht. Der Ordner bleibt ohne Subjekt, das Lesen (ohne Lese-Überwachung) entfällt
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        var created = T0.AddMinutes(-30);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), Dir("Neu", created));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(105, "Neu", Alice, created, mask: 0x100081, eventId: 4656));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        var e = Assert.Single(_sink.Events);
        Assert.Equal((FileAction.Create, AttributionState.Reconciled), (e.Action, e.AttributionState));
        Assert.Null(e.Subject);
    }

    [Fact]
    public async Task LesenAmNeuenOrdner_mitReadAuditing_bleibtErhalten()
    {
        // Pfad war vorher kein Ordner: Ordner-Eigenschaft unsicher, Lesen nicht verwerfen
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _share.EnableReadAuditing = true;
        var created = T0.AddMinutes(-30);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), Dir("Neu", created));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(105, "Neu", Alice, created.AddMinutes(5), mask: 0x100081, eventId: 4656));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Contains(_sink.Events, e => e.Action == FileAction.Read);
    }

    [Fact]
    public async Task AuflistenVonOrdnern_wirdAuchMitReadAuditingNichtGemeldet()
    {
        // #57: Jedes Durchsuchen erzeugt ein Lese-Ereignis am Ordner; nur Lesen von Dateien bleibt erhalten
        SeedBaseline(Known("a.txt", T0.AddDays(-9)), new BaselineEntry(@"d:\shares\finance\alt", $@"{Root}\Alt", true, 0, T0.AddDays(-9), null));
        SeedWatermark();
        _share.EnableReadAuditing = true;
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), Dir("Alt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(110, "Alt", Alice, T0.AddMinutes(-20), mask: 0x100081, eventId: 4656),
            Access(111, "a.txt", Alice, T0.AddMinutes(-18), mask: 0x1));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        var e = Assert.Single(_sink.Events);
        Assert.Equal((FileAction.Read, $@"{Root}\a.txt"), (e.Action, e.DisplayPath.Replace(@"\\?\", "", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task GeaenderteOrdnerZeit_ohneNachweis_wirdNichtGemeldet()
    {
        // #50 auch im Abgleich: Eine Kindoperation ändert nur die Ordnerzeit; ohne Attribut-/ACL-Nachweis keine Zeile
        SeedBaseline(Known("a.txt", T0.AddDays(-9)), new BaselineEntry(@"d:\shares\finance\alt", $@"{Root}\Alt", true, 0, T0.AddDays(-9), null));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), Dir("Alt", T0.AddMinutes(-10)));
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Empty(_sink.Events);
    }

    [Fact]
    public async Task UnveraenderterBaum_undLeeresLog_ergibtNichts_undIstWiederholbar()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", T0.AddMinutes(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);
        var sut = Create();

        await sut.RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);
        var first = _sink.Events.Count;
        await sut.RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(1, first);
        Assert.Single(_sink.Events);
        Assert.Equal(2, _runs.Runs.Count);
    }

    [Fact]
    public async Task Manifest_wirdNachDemLauf_fortgeschrieben_unveraenderteHashesBleiben()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9), 10, "alt-hash"), Known("b.txt", T0.AddDays(-9), 10, "b-hash"));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("b.txt", T0.AddMinutes(-5)), File("c.txt", T0.AddMinutes(-4)));
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        var manifest = _baselines.Get(ShareId)!;
        Assert.Equal(3, manifest.Entries.Count);
        Assert.Equal("alt-hash", manifest.Entries.Single(e => e.DisplayPath.EndsWith("a.txt", StringComparison.Ordinal)).Sha256);
        Assert.Equal([$@"{Root}\b.txt", $@"{Root}\c.txt"], _hasher.Hashed.Order(StringComparer.Ordinal));
    }

    // ------------------------------------------------------------------ Fehlerfälle

    [Fact]
    public async Task FehlendeWurzel_istEinFehler_keineLoeschungen_ManifestUnveraendert()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.Missing.Add(Root);
        _log.Extent = new SecurityLogExtent(1, 120);

        var outcome = await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Failed, outcome.Status);
        Assert.Empty(_sink.Events);
        Assert.Equal(0, _baselines.ReplaceCount);
        Assert.Equal(ReconciliationRunStatus.Failed, _runs.Runs.Single().Status);
    }

    [Fact]
    public async Task NichtLesbaresVerzeichnis_fuehrtNieZuDelete_undBehaeltAlteManifesteintraege()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)), Known(@"Gesperrt\geheim.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _tree.FailDirectory(Root, $@"{Root}\Gesperrt");
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.DoesNotContain(_sink.Events, e => e.Action == FileAction.Delete);
        var manifest = _baselines.Get(ShareId)!;
        Assert.Contains(manifest.Entries, e => e.DisplayPath.EndsWith("geheim.txt", StringComparison.Ordinal));
        Assert.Equal([UncertainKey], manifest.UncertainDirectories);
    }

    [Fact]
    public async Task UnsichereVerzeichnisse_ausDemManifest_erzeugenKeinFalschesCreate()
    {
        _baselines.Put(ShareId, new BaselineManifest([Known("a.txt", T0.AddDays(-9))], [UncertainKey], T0.AddHours(-3)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File(@"Gesperrt\alt.txt", T0.AddDays(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Empty(_sink.Events);
        Assert.Empty(_baselines.Get(ShareId)!.UncertainDirectories);
    }

    [Fact]
    public async Task ManifestLimitUeberschritten_brichtAb_ohneEreignisse_ManifestUnveraendert()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("b.txt", T0.AddDays(-9)), File("c.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);

        var outcome = await Create(new ReconciliationOptions { MaxManifestEntries = 2 })
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Failed, outcome.Status);
        Assert.Empty(_sink.Events);
        Assert.Equal(0, _baselines.ReplaceCount);
    }

    [Fact]
    public async Task DiffLimitUeberschritten_brichtAb_ohneDiffEreignisse_ManifestUnveraendert()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("n1.txt", T0.AddMinutes(-3)), File("n2.txt", T0.AddMinutes(-2)));
        _log.Extent = new SecurityLogExtent(1, 120);

        var outcome = await Create(new ReconciliationOptions { MaxDiffEvents = 1 })
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Failed, outcome.Status);
        Assert.Empty(_sink.Events);
        Assert.Equal(0, _baselines.ReplaceCount);
    }

    [Fact]
    public async Task LogNichtLesbar_Lauf_Failed_Watermark_bleibt_BaumDiffLaeuftTrotzdem()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", T0.AddMinutes(-30)));
        _log.Fail = new InvalidOperationException(@"geheimer Pfad D:\Shares\Finance\vertraulich.docx von LAB\alice");

        var outcome = await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Failed, outcome.Status);
        Assert.Equal(100, _coverage.Get(ShareId)!.LastSeenRecordId);
        Assert.Null(_coverage.Get(ShareId)!.LastReconciledOn);
        Assert.Single(_sink.Events);
        var run = Assert.Single(_runs.Runs);
        Assert.Equal(ReconciliationRunStatus.Failed, run.Status);
        Assert.DoesNotContain("vertraulich", run.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", run.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(nameof(InvalidOperationException), run.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ReplayLimitUeberschritten_Failed_Watermark_bleibt()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        for (var i = 101; i <= 110; i++)
            _log.Add(Access(i, $"f{i}.txt", Alice, T0.AddMinutes(-150 + i)));

        var outcome = await Create(new ReconciliationOptions { MaxReplayEvents = 5 })
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Failed, outcome.Status);
        Assert.Equal(100, _coverage.Get(ShareId)!.LastSeenRecordId);
        Assert.Equal(5, _sink.Events.Count);
    }

    [Fact]
    public async Task UeberschriebenesLog_wirdAlsBekannterVerlustAusgewiesen()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(150, 220);
        _log.Add(Access(160, "a.txt", Alice, T0.AddMinutes(-10)));

        var outcome = await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Completed, outcome.Status);
        Assert.Equal(49, outcome.KnownLostRecords);
        Assert.Equal(49, _coverage.Get(ShareId)!.KnownLostRecords);
        Assert.Equal(100, _log.RequestedAfter);
        Assert.Contains("49", _runs.Runs.Single().Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ZurueckgesetztesLog_spieltAbSatz0_nach()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(5000);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 20);
        _log.Add(Access(3, "a.txt", Alice, T0.AddMinutes(-10)));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(0, _log.RequestedAfter);
        Assert.Single(_sink.Events);
        Assert.Equal(20, _coverage.Get(ShareId)!.LastSeenRecordId);
    }

    [Fact]
    public async Task EreignisseVorFromUtc_werdenNichtGemeldet()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _log.Add(Access(101, "a.txt", Alice, T0.AddHours(-3)), Access(102, "a.txt", Alice, T0.AddMinutes(-10)));

        await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(T0.AddMinutes(-10), Assert.Single(_sink.Events).Timestamp);
    }

    [Fact]
    public async Task SinkFehler_laesstManifestUndWatermarkUnveraendert()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", T0.AddMinutes(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _sink.FailAtCount = 0;
        _sink.FailWith = new IOException("Spool voll");

        var outcome = await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Failed, outcome.Status);
        Assert.Equal(0, _baselines.ReplaceCount);
        Assert.Equal(100, _coverage.Get(ShareId)!.LastSeenRecordId);
    }

    [Fact]
    public async Task Abbruch_wirdWeitergereicht_ohneFortschreibung()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark(100);
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)));
        _log.Extent = new SecurityLogExtent(1, 120);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, cts.Token));

        Assert.Equal(0, _baselines.ReplaceCount);
        Assert.Empty(_runs.Runs);
    }

    [Fact]
    public async Task FehlerBeimProtokollieren_beendetDenLaufNichtMitAusnahme()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", T0.AddMinutes(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);
        _runs.Fail = new IOException("DB weg");

        var outcome = await Create().RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Startup, CancellationToken.None);

        Assert.Equal(ReconciliationRunStatus.Completed, outcome.Status);
        Assert.False(outcome.RunRecorded);
        Assert.Single(_sink.Events);
    }

    [Fact]
    public async Task OhneDowntimeReconciliation_wirdnichtsNachgespielt_nurBaselineGepflegt()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", T0.AddMinutes(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);

        await Create(new ReconciliationOptions { EnableDowntimeReconciliation = false })
            .RunAsync(_share, T0.AddHours(-1), ReconciliationScanType.Scheduled, CancellationToken.None);

        Assert.Empty(_sink.Events);
        Assert.Equal(0, _log.ReadCount);
    }

    [Theory]
    [InlineData(false, true, "D:\\Shares\\Finance")]
    [InlineData(true, true, null)]
    [InlineData(true, true, "")]
    [InlineData(true, false, "D:\\Shares\\Finance")]
    public async Task UnbrauchbareFreigabe_wirdAbgelehnt(bool enabled, bool resolved, string? localPath)
    {
        _share.IsEnabled = enabled;
        _share.Unresolved = !resolved;
        _share.LocalPath = localPath;

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Create().RunAsync(_share, DateTime.MinValue, ReconciliationScanType.Startup, CancellationToken.None));

        Assert.Empty(_runs.Runs);
    }

    [Fact]
    public async Task ReconcileAsync_liefertAnzahlGemeldeterEreignisse_undCoverageIstAbfragbar()
    {
        SeedBaseline(Known("a.txt", T0.AddDays(-9)));
        SeedWatermark();
        _tree.SetEntries(Root, File("a.txt", T0.AddDays(-9)), File("neu.txt", T0.AddMinutes(-30)));
        _log.Extent = new SecurityLogExtent(1, 120);
        var sut = Create();

        var count = await sut.ReconcileAsync(_share, T0.AddHours(-1), CancellationToken.None);
        var coverage = await sut.GetCoverageAsync(ShareId, CancellationToken.None);

        Assert.Equal(1, count);
        Assert.Equal(ReconciliationScanType.GapFill, _runs.Runs.Single().ScanType);
        Assert.Equal(120, coverage!.LastSeenRecordId);
        Assert.Equal(T0, coverage.ReconstructedThroughOn);
    }
}
