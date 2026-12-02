using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.Shared.Tests.Scrubbing;

/// <summary>
/// Journal-Erzeuger (#42): erst gespoolte Ereignisse werden als Ledger journalisiert, Lücken nur dort als Rauschen
/// gefüllt, wo sie nachweislich keine Dateiereignisse überwachter Freigaben enthalten (fail-closed).
/// </summary>
public sealed class ScrubJournalProducerTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly MemoryJournalWriter _writer = new();
    private readonly FakeCounter _counter = new();
    private readonly ScrubJournalProducer _sut;

    public ScrubJournalProducerTests() =>
        _sut = new ScrubJournalProducer(_writer, _counter, new ScrubJournalProducerOptions { MaxGapFill = 100 });

    public void Dispose() => _sut.Dispose();

    private static FileAccessParsed File(long id, DateTime? ts = null) =>
        new(new SecurityAuditEvent(4663, @"D:\Shares\a.txt", 0x2, Alice, ts ?? T0, id), id, "0x1", "File", null);

    private static ShareAccessParsed Share(long id) =>
        new("10.0.0.1", null, @"\\*\x", null, "a.txt", 0x1, Alice, T0.AddSeconds(id), id);

    private static CorrelatedEvent Correlated(params long[] ids) =>
        new(@"d:\shares\a.txt", @"D:\Shares\a.txt", FileAction.Update, T0, null, Alice, AttributionState.Matched, 1, [],
            SourceRecords: ids.Select(i => new SecurityRecordRef(i, T0.AddSeconds(i))).ToList());

    private static PendingAuditEvent Spooled(string key) =>
        new(key, "FS01", 1, 10, @"D:\Shares\a.txt", false, null, "Update", "k", T0, "Matched", 1, null, null);

    private static ScrubJournalEntry Noise(long id, DateTime ts) => new(id, ts, ScrubRecordClass.Noise, null);

    private async Task<List<ScrubJournalEntry>> FlushAsync()
    {
        await _sut.FlushAsync(CancellationToken.None);
        return _writer.Entries.OrderBy(e => e.RecordId).ToList();
    }

    [Fact]
    public async Task GespooltesEreignis_WirdLedgerMitEventKey()
    {
        _sut.OnSpooled(Correlated(4, 5), Spooled("key-1"));

        Assert.Equal(
            [new ScrubJournalEntry(4, T0.AddSeconds(4), ScrubRecordClass.Ledger, "key-1"),
             new ScrubJournalEntry(5, T0.AddSeconds(5), ScrubRecordClass.Ledger, "key-1")],
            await FlushAsync());
    }

    [Fact]
    public async Task AusserhalbDerFreigaben_UndFreigabeZugriff_SindRauschen()
    {
        _sut.OnOutOfScope(Correlated(7));
        _sut.OnParsed(Share(8));

        Assert.Equal([Noise(7, T0.AddSeconds(7)), Noise(8, T0.AddSeconds(8))], await FlushAsync());
    }

    [Fact]
    public async Task DateizugriffUndParserfehler_AlleinErzeugenNichts()
    {
        _sut.OnParsed(File(1));
        _sut.OnParsed(new ParseFailed(4663, 2, "kaputt"));

        Assert.Empty(await FlushAsync());
    }

    [Fact]
    public async Task LueckeInnerhalbDerSitzung_OhneDateiereignisseBestaetigt_WirdMitZeitDesFolgeeintragsAlsRauschenGefuellt()
    {
        _counter.Count = (_, _) => 0;
        _sut.OnSubscribed(resumed: false);
        _sut.OnParsed(File(10));
        _sut.OnParsed(File(13, T0.AddMinutes(1)));

        Assert.Equal([Noise(11, T0.AddMinutes(1)), Noise(12, T0.AddMinutes(1))], await FlushAsync());
        Assert.Equal([(11L, 12L)], _counter.Calls);
    }

    [Theory]
    [InlineData(1L)]
    [InlineData(null)]
    public async Task LueckeInnerhalbDerSitzung_MitDateiereignissenOderNichtPruefbar_BleibtOffen(long? count)
    {
        // Ein übersprungenes 4663 (z. B. verworfen) darf nie als Rauschen gelöscht werden (fail-closed)
        _counter.Count = (_, _) => count;
        _sut.OnParsed(File(10));
        _sut.OnParsed(File(13));

        Assert.Empty(await FlushAsync());
        Assert.Equal(1, _sut.SkippedGaps);
    }

    [Fact]
    public async Task LueckeInnerhalbDerSitzung_ZaehlerWirft_BleibtOffen()
    {
        _counter.Count = (_, _) => throw new InvalidOperationException("Protokoll gesperrt");
        _sut.OnParsed(File(10));
        _sut.OnParsed(File(13));

        Assert.Empty(await FlushAsync());
        Assert.Equal(1, _sut.SkippedGaps);
    }

    [Fact]
    public async Task LueckeInnerhalbDerSitzung_OhneZaehler_BleibtOffen()
    {
        using var sut = new ScrubJournalProducer(_writer, counter: null);
        sut.OnParsed(File(10));
        sut.OnParsed(File(13));

        await sut.FlushAsync(CancellationToken.None);
        Assert.Empty(_writer.Entries);
    }

    [Fact]
    public async Task ErgebnisOhneRecordId_BeendetDieSitzung_KeineUeberbrueckung()
    {
        _counter.Count = (_, _) => 0;
        _sut.OnParsed(File(10));
        _sut.OnParsed(new ParseFailed(null, null, "kein XML"));
        _sut.OnParsed(File(13));

        Assert.Empty(await FlushAsync());
        Assert.Empty(_counter.Calls);
    }

    [Fact]
    public async Task RecordIdRuecklaeufig_ProtokollZurueckgesetzt_VorgemerkteLueckenBleibenOffen()
    {
        _counter.Count = (_, _) => 0;
        _sut.OnParsed(File(10));
        _sut.OnParsed(File(13));
        _sut.OnParsed(File(2)); // Protokoll geleert/zurückgesetzt: die vorgemerkte Lücke 11–12 ist nicht mehr prüfbar
        _sut.OnParsed(File(3));

        Assert.Empty(await FlushAsync());
        Assert.Empty(_counter.Calls);
    }

    [Fact]
    public async Task ErsterEintragDerSitzung_FuelltNichtsDavor()
    {
        _sut.OnSubscribed(resumed: false);
        _sut.OnParsed(File(500));

        Assert.Empty(await FlushAsync());
    }

    [Fact]
    public async Task NeuesAbonnementOhneBookmark_BeendetDieSitzung_FortsetzungNicht()
    {
        _counter.Count = (_, _) => 0;
        _sut.OnParsed(File(10));
        _sut.OnSubscribed(resumed: true);
        _sut.OnParsed(File(12));
        _sut.OnSubscribed(resumed: false);
        _sut.OnParsed(File(20));

        Assert.Equal([11L], (await FlushAsync()).Select(e => e.RecordId));
    }

    [Fact]
    public async Task ZuGrosseLuecke_BleibtOffen()
    {
        _counter.Count = (_, _) => 0;
        _sut.OnParsed(File(1));
        _sut.OnParsed(File(1_000));

        Assert.Empty(await FlushAsync());
        Assert.Equal(1, _sut.SkippedGaps);
    }

    [Fact]
    public async Task NachgespielterBereich_AlleDateiereignisseGelesen_FuelltAllesAusserUeberwachtenFreigaben()
    {
        // Im Bereich liegen genau die zwei gelesenen Dateiereignisse (102 überwacht, 103 fremd)
        _counter.Count = (from, to) => from == 101 && to == 104 ? 2 : 0;
        var now = T0.AddHours(1);
        _sut.MarkReplayed(afterRecordId: 100, upToRecordId: 104, inScopeFileRecords: new HashSet<long> { 102 },
            outOfScopeFileRecords: new HashSet<long> { 103 }, now);

        Assert.Equal([Noise(101, now), Noise(103, now), Noise(104, now)], await FlushAsync());
    }

    [Theory]
    [InlineData(3L)]
    [InlineData(null)]
    public async Task NachgespielterBereich_NichtGelesenesDateiereignis_NurPositivFremdeSindRauschen(long? count)
    {
        // Parserfehler oder unbekannte Ereignisse im Bereich: nur ausdrücklich fremde Dateiereignisse werden Rauschen
        _counter.Count = (_, _) => count;
        var now = T0.AddHours(1);
        _sut.MarkReplayed(100, 104, new HashSet<long> { 102 }, new HashSet<long> { 103 }, now);

        Assert.Equal([Noise(103, now)], await FlushAsync());
    }

    [Fact]
    public async Task NachgespielterBereich_SchliesstLueckeBisZumErstenLiveEintrag()
    {
        _counter.Count = (_, _) => 0;
        var now = T0.AddHours(1);
        _sut.OnSubscribed(resumed: false);
        _sut.OnParsed(File(108, T0.AddMinutes(5)));
        _sut.MarkReplayed(100, 104, new HashSet<long>(), new HashSet<long>(), now);

        Assert.Equal([101L, 102L, 103L, 104L, 105L, 106L, 107L], (await FlushAsync()).Select(e => e.RecordId));
    }

    [Fact]
    public async Task NachgespielterBereich_LueckeBisZumLiveEintragMitDateiereignis_BleibtOffen()
    {
        // (104, 108): ein Dateiereignis, das weder nachgespielt noch live gesehen wurde
        _counter.Count = (from, _) => from == 105 ? 1 : 0;
        var now = T0.AddHours(1);
        _sut.OnSubscribed(resumed: false);
        _sut.OnParsed(File(108, T0.AddMinutes(5)));
        _sut.MarkReplayed(100, 104, new HashSet<long>(), new HashSet<long>(), now);

        Assert.Equal([101L, 102L, 103L, 104L], (await FlushAsync()).Select(e => e.RecordId));
    }

    [Fact]
    public async Task NachgespielterBereich_VorErstemLiveEintrag_FuelltBeimErstenEintrag()
    {
        _counter.Count = (_, _) => 0;
        var now = T0.AddHours(1);
        _sut.OnSubscribed(resumed: false);
        _sut.MarkReplayed(100, 101, new HashSet<long>(), new HashSet<long>(), now);
        _sut.OnParsed(File(103, T0.AddMinutes(5)));

        Assert.Equal([Noise(101, now), Noise(102, T0.AddMinutes(5))], await FlushAsync());
    }

    [Fact]
    public async Task SchreibfehlerBeimFlush_BehaeltEintraege()
    {
        _sut.OnOutOfScope(Correlated(1));
        _writer.Fail = true;

        await Assert.ThrowsAsync<IOException>(() => _sut.FlushAsync(CancellationToken.None));
        Assert.Equal(1, _sut.Pending);

        _writer.Fail = false;
        Assert.Equal([1L], (await FlushAsync()).Select(e => e.RecordId));
        Assert.Equal(0, _sut.Pending);
    }

    [Fact]
    public async Task PufferVoll_VerwirftUndZaehlt()
    {
        using var sut = new ScrubJournalProducer(_writer, _counter, new ScrubJournalProducerOptions { MaxBuffered = 2 });
        sut.OnOutOfScope(Correlated(1, 2, 3));

        await sut.FlushAsync(CancellationToken.None);
        Assert.Equal(2, _writer.Entries.Count);
        Assert.Equal(1, sut.Dropped);
    }

    private sealed class FakeCounter : IFileSystemRecordCounter
    {
        public Func<long, long, long?> Count { get; set; } = (_, _) => null;
        public List<(long From, long To)> Calls { get; } = [];

        public long? CountFileSystemRecords(long fromRecordId, long toRecordId, CancellationToken ct)
        {
            Calls.Add((fromRecordId, toRecordId));
            return Count(fromRecordId, toRecordId);
        }
    }

    private sealed class MemoryJournalWriter : IScrubJournalWriter
    {
        public List<ScrubJournalEntry> Entries { get; } = [];
        public bool Fail { get; set; }

        public Task AppendAsync(IReadOnlyCollection<ScrubJournalEntry> entries, CancellationToken ct)
        {
            if (Fail)
                throw new IOException("Platte voll");
            Entries.AddRange(entries);
            return Task.CompletedTask;
        }
    }
}
