using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Tests.Recovery;

/// <summary>Gezielter Rescan nach FSW-Überlauf: Diff gegen den bekannten Zustand (Spec 3b.7).</summary>
public class SubtreeRescannerTests
{
    private const string Root = @"D:\Shares\Finance";
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly FakeDirectoryScanner _scanner = new();
    private readonly SubtreeRescanner _sut;

    public SubtreeRescannerTests()
    {
        _sut = new SubtreeRescanner(new PathNormalizer(new Dictionary<string, string>()), _scanner, _clock);
    }

    private static LogicalFsEvent Logical(FileAction action, string path, DateTime ts) =>
        new(path.ToLowerInvariant(), path, action, ts);

    [Fact]
    public void NeueDatei_wirdAlsCreateWiederhergestellt()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)), ($@"{Root}\Neu.txt", T0.AddSeconds(-3)));

        var events = _sut.Rescan(Root, T0.AddSeconds(-10), CancellationToken.None);

        var e = Assert.Single(events);
        Assert.Equal(FileAction.Create, e.Action);
        Assert.Equal($@"{Root}\Neu.txt", e.DisplayPath);
        Assert.Equal(@"d:\shares\finance\neu.txt", e.CanonicalPath);
        Assert.True(e.Recovered);
    }

    [Fact]
    public void FehlendeDatei_wirdAlsDeleteWiederhergestellt()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)), ($@"{Root}\b.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _clock.Advance(TimeSpan.FromSeconds(1));

        var e = Assert.Single(_sut.Rescan(Root, T0, CancellationToken.None));

        Assert.Equal(FileAction.Delete, e.Action);
        Assert.Equal($@"{Root}\b.txt", e.DisplayPath);
        Assert.True(e.Recovered);
    }

    [Fact]
    public void NeuererSchreibzeitpunkt_wirdAlsUpdateWiederhergestellt()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddSeconds(-2)));

        var e = Assert.Single(_sut.Rescan(Root, T0, CancellationToken.None));

        Assert.Equal(FileAction.Update, e.Action);
        Assert.True(e.Recovered);
    }

    [Fact]
    public void ZweiterRescanOhneAenderung_istIdempotent()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)), ($@"{Root}\n.txt", T0.AddSeconds(-1)));

        Assert.Single(_sut.Rescan(Root, T0, CancellationToken.None));
        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void BeobachteteEreignisse_zaehlenAlsBekannterZustand()
    {
        _sut.Baseline(Root, CancellationToken.None);
        _sut.Observe(Logical(FileAction.Create, $@"{Root}\live.txt", T0.AddSeconds(-4)));
        _scanner.Set(Root, ($@"{Root}\live.txt", T0.AddSeconds(-5)));

        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void BeobachtetesDelete_entferntAusBekanntemZustand()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _sut.Observe(Logical(FileAction.Delete, $@"{Root}\a.txt", T0.AddSeconds(-4)));
        _scanner.Set(Root);

        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void BeobachtetesRename_verschiebtDenBekanntenPfad()
    {
        _scanner.Set(Root, ($@"{Root}\alt.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _sut.Observe(new LogicalFsEvent($@"{Root}\neu.txt".ToLowerInvariant(), $@"{Root}\neu.txt",
            FileAction.Rename, T0.AddSeconds(-4), $@"{Root}\alt.txt"));
        _scanner.Set(Root, ($@"{Root}\neu.txt", T0.AddMinutes(-5)));

        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void WaehrendDesScansBeobachteterPfad_wirdNichtAlsDeleteGemeldet()
    {
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root);
        _clock.Advance(TimeSpan.FromSeconds(1));
        _scanner.OnScan = () =>
        {
            _clock.Advance(TimeSpan.FromMilliseconds(10));
            _sut.Observe(Logical(FileAction.Create, $@"{Root}\racing.txt", _clock.GetUtcNow().UtcDateTime));
        };

        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void NurUnterDemWurzelverzeichnis()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _scanner.Set(@"D:\Shares\Finance2", (@"D:\Shares\Finance2\x.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _sut.Baseline(@"D:\Shares\Finance2", CancellationToken.None);

        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void FehlendesWurzelverzeichnis_istEinFehler_ohneEreignisse_undOhneZustandsaenderung()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)), ($@"{Root}\sub\b.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Missing.Add(Root);
        _clock.Advance(TimeSpan.FromSeconds(1));

        Assert.Throws<DirectoryNotFoundException>(() => _sut.Rescan(Root, T0, CancellationToken.None));

        _scanner.Missing.Clear();
        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void NichtLesbaresUnterverzeichnis_behaeltDenZustand_gesundeGeschwisterLiefernEreignisse()
    {
        var old = T0.AddMinutes(-5);
        _scanner.Set(Root,
            ($@"{Root}\locked\x.txt", old), ($@"{Root}\locked\deep\y.txt", old),
            ($@"{Root}\ok\gone.txt", old), ($@"{Root}\ok\same.txt", old));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root, ($@"{Root}\ok\same.txt", old), ($@"{Root}\ok\new.txt", T0.AddSeconds(-1)));
        _scanner.FailDirectory(Root, $@"{Root}\locked");
        _clock.Advance(TimeSpan.FromSeconds(1));

        var events = _sut.Rescan(Root, T0, CancellationToken.None, out var skipped);

        Assert.Equal(1, skipped);
        Assert.Equal(
            [(FileAction.Create, $@"{Root}\ok\new.txt"), (FileAction.Delete, $@"{Root}\ok\gone.txt")],
            events.Select(e => (e.Action, e.DisplayPath)).OrderBy(e => e.Action));
    }

    [Fact]
    public void NichtLesbaresVerzeichnis_schuetztKeineGeschwisterMitGleichemPraefix()
    {
        var old = T0.AddMinutes(-5);
        _scanner.Set(Root, ($@"{Root}\locked\x.txt", old), ($@"{Root}\locked2\y.txt", old));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root);
        _scanner.FailDirectory(Root, $@"{Root}\locked");
        _clock.Advance(TimeSpan.FromSeconds(1));

        var e = Assert.Single(_sut.Rescan(Root, T0, CancellationToken.None));

        Assert.Equal(FileAction.Delete, e.Action);
        Assert.Equal($@"{Root}\locked2\y.txt", e.DisplayPath);
    }

    [Fact]
    public void WurzelUnlesbar_ObwohlBaseline_wirdAlsFehlerBehandelt()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Fail = new UnauthorizedAccessException();

        Assert.Throws<UnauthorizedAccessException>(() => _sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void BaselineMitUnlesbarerNeuerDatei_meldetSpaeterKeinCreateFuerBestand()
    {
        var old = T0.AddHours(-1);
        _scanner.Set(Root, ($@"{Root}\a.txt", old));
        _scanner.FailDirectory(Root, $@"{Root}\locked");
        _sut.Baseline(Root, CancellationToken.None);

        // Verzeichnis ist wieder lesbar: Bestand darin ist kein verpasstes Create, Frisches schon
        _scanner.Set(Root, ($@"{Root}\a.txt", old), ($@"{Root}\locked\bestand.txt", old),
            ($@"{Root}\locked\frisch.txt", T0.AddSeconds(-1)));
        _scanner.ClearFailures();

        var e = Assert.Single(_sut.Rescan(Root, T0, CancellationToken.None));
        Assert.Equal($@"{Root}\locked\frisch.txt", e.DisplayPath);

        // danach gilt das Verzeichnis als etabliert
        _scanner.Set(Root, ($@"{Root}\a.txt", old), ($@"{Root}\locked\bestand.txt", old),
            ($@"{Root}\locked\frisch.txt", T0.AddSeconds(-1)), ($@"{Root}\locked\alt-neu.txt", old));
        Assert.Single(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    [Fact]
    public void OhneBaseline_werdenNurJuengereDateienAlsCreateGemeldet()
    {
        _scanner.Set(Root, ($@"{Root}\alt.txt", T0.AddDays(-30)), ($@"{Root}\frisch.txt", T0.AddSeconds(-30)));

        var e = Assert.Single(_sut.Rescan(Root, T0, CancellationToken.None));

        Assert.Equal($@"{Root}\frisch.txt", e.DisplayPath);
    }

    [Fact]
    public void Scannerfehler_wirdDurchgereicht_ohneZustandsaenderung()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Fail = new IOException("Zugriff verweigert");

        Assert.Throws<IOException>(() => _sut.Rescan(Root, T0, CancellationToken.None));
        _scanner.Fail = null;
        Assert.Empty(_sut.Rescan(Root, T0, CancellationToken.None));
    }

    // ------------------------------------------------------------------ Seed aus dem persistierten Manifest (Reconciliation, 3b.6)

    [Fact]
    public void Seed_ersetztDieLiveBaseline_undErkenntNeuUpdateUndDelete()
    {
        _sut.Seed(Root,
        [
            new ScannedEntry($@"{Root}\a.txt", T0.AddDays(-9)),
            new ScannedEntry($@"{Root}\b.txt", T0.AddDays(-9)),
            new ScannedEntry($@"{Root}\weg.txt", T0.AddDays(-9)),
        ], []);
        var scan = new DirectoryScanResult(
        [
            new ScannedEntry($@"{Root}\a.txt", T0.AddDays(-9)),
            new ScannedEntry($@"{Root}\b.txt", T0.AddMinutes(-3)),
            new ScannedEntry($@"{Root}\neu.txt", T0.AddDays(-20)),
        ], []);

        var events = _sut.Rescan(Root, T0.AddHours(-1), scan, T0, out var skipped);

        Assert.Equal(0, skipped);
        Assert.Equal(
            [(FileAction.Update, @"b.txt"), (FileAction.Create, @"neu.txt"), (FileAction.Delete, @"weg.txt")],
            events.OrderBy(e => e.DisplayPath, StringComparer.Ordinal)
                .Select(e => (e.Action, e.DisplayPath[(e.DisplayPath.LastIndexOf('\\') + 1)..])));
        Assert.All(events, e => Assert.True(e.Recovered));
    }

    [Fact]
    public void Seed_UnterNichtAuflistbaremVerzeichnis_wirdNieGeloescht()
    {
        _sut.Seed(Root, [new ScannedEntry($@"{Root}\Sperr\x.txt", T0.AddDays(-9))], []);
        var scan = new DirectoryScanResult([], [$@"{Root}\Sperr"]);

        var events = _sut.Rescan(Root, T0.AddHours(-1), scan, T0, out var skipped);

        Assert.Empty(events);
        Assert.Equal(1, skipped);
    }

    [Fact]
    public void Seed_mitUnsicherenVerzeichnissen_meldetAlteDateienDarinNichtAlsCreate()
    {
        _sut.Seed(Root, [], [$@"{Root}\Sperr"]);
        var scan = new DirectoryScanResult([new ScannedEntry($@"{Root}\Sperr\alt.txt", T0.AddDays(-30))], []);

        Assert.Empty(_sut.Rescan(Root, T0.AddHours(-1), scan, T0, out _));
    }

    [Fact]
    public void Seed_ueberDerKapazitaet_wirftStattStillAbzuschneiden()
    {
        var small = new SubtreeRescanner(new PathNormalizer(new Dictionary<string, string>()), _scanner, _clock,
            new SubtreeRescannerOptions { MaxTrackedPaths = 1 });

        Assert.Throws<InvalidOperationException>(() => small.Seed(Root,
            [new ScannedEntry($@"{Root}\a", T0), new ScannedEntry($@"{Root}\b", T0)], []));
    }
}

/// <summary>Verzeichnis-Scanner-Fake mit festen Listings und Fehlern je Wurzel.</summary>
internal sealed class FakeDirectoryScanner : IDirectoryScanner
{
    private readonly Dictionary<string, ScannedEntry[]> _listings = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<string>> _failed = new(StringComparer.OrdinalIgnoreCase);

    public HashSet<string> Missing { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Exception? Fail { get; set; }
    public Action? OnScan { get; set; }

    public void Set(string root, params (string Path, DateTime LastWriteUtc)[] entries) =>
        _listings[root] = entries.Select(e => new ScannedEntry(e.Path, e.LastWriteUtc)).ToArray();

    public void SetEntries(string root, params ScannedEntry[] entries) => _listings[root] = entries;

    /// <summary>Meldet ein Verzeichnis unterhalb der Wurzel als nicht auflistbar.</summary>
    public void FailDirectory(string root, string directory)
    {
        if (!_failed.TryGetValue(root, out var list))
            _failed[root] = list = [];
        list.Add(directory);
    }

    public void ClearFailures() => _failed.Clear();

    public DirectoryScanResult Scan(string rootPath, CancellationToken ct)
    {
        OnScan?.Invoke();
        if (Fail is not null)
            throw Fail;
        if (Missing.Contains(rootPath))
            throw new DirectoryNotFoundException();
        var entries = _listings.TryGetValue(rootPath, out var l) ? l : [];
        var failed = _failed.TryGetValue(rootPath, out var f) ? f.ToArray() : [];
        return new DirectoryScanResult(entries, failed);
    }
}
