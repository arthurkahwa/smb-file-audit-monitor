using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Reconciliation;

namespace SmbFileAuditMonitor.Shared.Tests.Reconciliation;

/// <summary>
/// #63: Live erfasste Änderungen müssen ins Baseline-Manifest einfließen, sonst meldet der nächste Abgleich sie erneut.
/// Temporäres Verzeichnis und echter SQLite-Speicher; der Vergleich läuft wie im Abgleich über den SubtreeRescanner.
/// </summary>
public sealed class BaselineUpdaterTests : IDisposable
{
    private const int Share = 7;
    private readonly string _dir = Directory.CreateTempSubdirectory("fw-base-").FullName;
    private readonly string _db = Path.Combine(Path.GetTempPath(), "fw-base-" + Guid.NewGuid().ToString("N") + ".db");
    private readonly PathNormalizer _normalizer = new(new Dictionary<string, string>());
    private readonly FileSystemDirectoryScanner _scanner = new();
    private readonly SqliteReconciliationStore _store;
    private readonly BaselineUpdater _sut;
    private readonly string _root;

    public BaselineUpdaterTests()
    {
        _root = Path.Combine(_dir, "share");
        Directory.CreateDirectory(_root);
        _store = new SqliteReconciliationStore(new ReconciliationStoreOptions { Path = _db });
        _sut = new BaselineUpdater(_store, _normalizer, _scanner, id => id == Share ? _root : null);
    }

    public void Dispose()
    {
        _store.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
        foreach (var file in Directory.GetFiles(Path.GetDirectoryName(_db)!, Path.GetFileName(_db) + "*"))
            File.Delete(file);
    }

    private string P(params string[] parts) => Path.Combine([_root, .. parts]);

    private Task CaptureBaselineAsync()
    {
        var entries = _scanner.Scan(_root, CancellationToken.None).Entries
            .Select(e => new BaselineEntry(_normalizer.Canonical(e.Path), e.Path, e.IsDirectory, e.Length, e.LastWriteUtc, null))
            .ToList();
        return _store.ReplaceAsync(Share, new BaselineManifest(entries, [], DateTime.UtcNow), CancellationToken.None);
    }

    private void Spooled(FileAction action, string path, string? oldPath = null, DateTime? on = null)
    {
        var e = new CorrelatedEvent(_normalizer.Canonical(path), path, action, on ?? DateTime.UtcNow, oldPath, null,
            default, 1, []);
        _sut.OnSpooled(e, new PendingAuditEvent("key", "FS01", 1, Share, path, false, oldPath, action.ToString(), "k",
            DateTime.UtcNow, "Matched", 1, null, null));
    }

    private async Task<IReadOnlyList<string>> DiffAsync()
    {
        var manifest = await _store.LoadAsync(Share, 1000, CancellationToken.None);
        var rescanner = new SubtreeRescanner(_normalizer, _scanner, TimeProvider.System);
        rescanner.Seed(_root,
            manifest!.Entries.Select(e => new ScannedEntry(e.DisplayPath, e.LastWriteUtc, e.Length, e.IsDirectory)),
            manifest.UncertainDirectories);
        return rescanner.Rescan(_root, DateTime.UtcNow, CancellationToken.None)
            .Select(e => $"{e.Action} {Path.GetFileName(e.DisplayPath)}").ToList();
    }

    [Fact]
    public async Task LiveAngelegteDateiImNeuenOrdner_wirdBeimAbgleichNichtErneutGemeldet()
    {
        await CaptureBaselineAsync();
        Directory.CreateDirectory(P("neu"));
        File.WriteAllText(P("neu", "a.txt"), "x");

        Spooled(FileAction.Create, P("neu"));
        Spooled(FileAction.Create, P("neu", "a.txt"));
        await _sut.FlushAsync(CancellationToken.None);

        Assert.Empty(await DiffAsync());
    }

    [Fact]
    public async Task LiveGeloeschteDatei_wirdBeimAbgleichNichtErneutGemeldet()
    {
        File.WriteAllText(P("a.txt"), "x");
        await CaptureBaselineAsync();
        File.Delete(P("a.txt"));

        Spooled(FileAction.Delete, P("a.txt"));
        await _sut.FlushAsync(CancellationToken.None);

        Assert.Empty(await DiffAsync());
    }

    [Fact]
    public async Task LiveUmbenannterOrdner_nimmtDenInhaltMit()
    {
        Directory.CreateDirectory(P("alt"));
        File.WriteAllText(P("alt", "a.txt"), "x");
        await CaptureBaselineAsync();
        Directory.Move(P("alt"), P("neu"));

        Spooled(FileAction.Rename, P("neu"), P("alt"));
        await _sut.FlushAsync(CancellationToken.None);

        Assert.Empty(await DiffAsync());
    }

    [Fact]
    public async Task NichtGemeldeteAenderung_bleibtImAbgleichSichtbar()
    {
        File.WriteAllText(P("a.txt"), "x");
        await CaptureBaselineAsync();
        File.WriteAllText(P("b.txt"), "x");

        Spooled(FileAction.Update, P("a.txt"));
        await _sut.FlushAsync(CancellationToken.None);

        Assert.Equal(["Create b.txt"], await DiffAsync());
    }

    [Fact]
    public async Task OhneBaseline_entstehtKeinTeilmanifest()
    {
        File.WriteAllText(P("a.txt"), "x");

        Spooled(FileAction.Create, P("a.txt"));
        await _sut.FlushAsync(CancellationToken.None);

        Assert.Null(await _store.LoadAsync(Share, 1000, CancellationToken.None));
    }

    [Fact]
    public async Task NachDemEreignisGeaenderteDatei_bleibtImAbgleichSichtbar()
    {
        await CaptureBaselineAsync();
        File.WriteAllText(P("b.txt"), "x");

        // Die Datei trägt einen Schreibzeitpunkt nach dem Ereignis: Es ist noch nicht alles erfasst
        Spooled(FileAction.Create, P("b.txt"), on: DateTime.UtcNow.AddMinutes(-1));
        await _sut.FlushAsync(CancellationToken.None);

        Assert.Equal(["Create b.txt"], await DiffAsync());
    }

    [Fact]
    public async Task PfadAusserhalbDerFreigabe_wirdNichtImManifestVermerkt()
    {
        await CaptureBaselineAsync();
        var outside = Path.Combine(_dir, "ausserhalb.txt");
        File.WriteAllText(outside, "x");

        Spooled(FileAction.Create, outside);
        await _sut.FlushAsync(CancellationToken.None);

        var manifest = await _store.LoadAsync(Share, 1000, CancellationToken.None);
        Assert.DoesNotContain(manifest!.Entries, e => e.DisplayPath.Contains("ausserhalb", StringComparison.Ordinal));
        Assert.DoesNotContain(manifest.Entries, e => string.Equals(e.DisplayPath, _dir, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task NichtLesbarerPfad_beeintraechtigtDieAnderenNicht()
    {
        await CaptureBaselineAsync();
        File.WriteAllText(P("a.txt"), "x");
        var sut = new BaselineUpdater(_store, _normalizer, new ThrowingScanner(), id => _root);
        var spooledOn = DateTime.UtcNow;
        sut.OnSpooled(new CorrelatedEvent(_normalizer.Canonical(P("a.txt")), P("a.txt"), FileAction.Create, spooledOn, null,
            null, default, 1, []), new PendingAuditEvent("key", "FS01", 1, Share, P("a.txt"), false, null, "Create", "k",
            spooledOn, "Matched", 1, null, null));
        Directory.CreateDirectory(P("d"));
        sut.OnSpooled(new CorrelatedEvent(_normalizer.Canonical(P("d")), P("d"), FileAction.Rename, spooledOn, P("alt"),
            null, default, 1, []), new PendingAuditEvent("key2", "FS01", 1, Share, P("d"), true, P("alt"), "Rename", "k2",
            spooledOn, "Matched", 1, null, null));

        await sut.FlushAsync(CancellationToken.None);

        Assert.Equal([], await DiffAsync());
    }

    private sealed class ThrowingScanner : IDirectoryScanner
    {
        public DirectoryScanResult Scan(string root, CancellationToken ct) => throw new InvalidOperationException("kaputt");
    }
}
