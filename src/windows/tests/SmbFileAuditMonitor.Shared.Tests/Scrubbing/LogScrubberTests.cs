using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.Shared.Tests.Scrubbing;

/// <summary>
/// Event-Log-Scrubber (#25): bereinigt nur nach bestätigtem Ledger-Treffer, nur den eigenen Server, nie Einträge
/// jünger als der Sicherheitsabstand oder noch nicht verarbeitete; die zerstörende Aktion ist abschaltbar und
/// archiviert vor dem Leeren. Jede Regel hat einen Test, der ohne sie rot wäre.
/// </summary>
public class LogScrubberTests
{
    private static readonly DateTime Now = new(2026, 6, 10, 12, 0, 0, DateTimeKind.Utc);

    private readonly FakeJournal _journal = new();
    private readonly FakeConfirmer _confirmer = new();
    private readonly FakeMaintenance _maintenance = new();
    private readonly FakeRecorder _recorder = new();
    private readonly FakeAlerts _alerts = new();
    private readonly StubSpool _spool = new(0);
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(Now));

    private static ScrubOptions Options(bool clear = false, Action<ScrubOptions>? tweak = null)
    {
        var o = new ScrubOptions { ClearEnabled = clear, ArchiveDirectory = clear ? @"D:\Archiv" : null };
        tweak?.Invoke(o);
        return o;
    }

    private LogScrubber Create(ScrubOptions options) =>
        new(_journal, _confirmer, _maintenance, _recorder, _alerts, _spool, options, _time);

    private static ScrubJournalEntry Ledger(long id, TimeSpan age, string? key = "") =>
        new(id, Now - age, ScrubRecordClass.Ledger, key == "" ? $"key-{id}" : key);

    private static ScrubJournalEntry Noise(long id, TimeSpan age) => new(id, Now - age, ScrubRecordClass.Noise, null);

    private static readonly TimeSpan Old = TimeSpan.FromDays(3);

    private void AddConfirmed(params long[] ids)
    {
        foreach (var id in ids)
        {
            _journal.Entries.Add(Ledger(id, Old));
            _confirmer.Known.Add($"key-{id}");
        }
    }

    // ------------------------------------------------------------------ Grundregeln

    [Fact]
    public async Task Deaktiviert_TutNichts_ProtokolliertNichts()
    {
        AddConfirmed(1, 2);
        _maintenance.Newest = 2;

        var result = await Create(Options(clear: true, o => o.Enabled = false)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.Disabled, result.Outcome);
        Assert.Empty(_confirmer.Asked);
        Assert.Empty(_maintenance.Cleared);
        Assert.Empty(_recorder.Records);
        Assert.Equal(0, _journal.Watermark);
    }

    [Fact]
    public async Task OhneLedgerTreffer_KeinWatermark_KeinLeeren()
    {
        _journal.Entries.Add(Ledger(1, Old));
        _maintenance.Newest = 1;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(0, result.Watermark);
        Assert.Equal(0, _journal.Watermark);
        Assert.Empty(_maintenance.Cleared);
        Assert.Equal(ScrubOutcome.ReportOnly, result.Outcome);
        Assert.Equal(ClearSkipReason.NothingEligible, result.SkipReason);
    }

    [Fact]
    public async Task LedgerBestaetigt_ClearAus_NurBericht_WatermarkRueckt_ProtokollMitNullGeloescht()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;

        var result = await Create(Options(clear: false)).RunAsync(ScrubTrigger.OnDemand, default);

        Assert.Equal(ScrubOutcome.ReportOnly, result.Outcome);
        Assert.Equal(ClearSkipReason.ClearDisabled, result.SkipReason);
        Assert.Equal(3, result.Watermark);
        Assert.Equal(3, _journal.Watermark);
        Assert.Empty(_maintenance.Cleared);
        var record = Assert.Single(_recorder.Records);
        Assert.Equal(new ScrubRunRecord(3, 0, ScrubTrigger.OnDemand, 0), record);
    }

    [Fact]
    public async Task AllesBestaetigt_ClearAn_ArchiviertUndLeert_Protokoll()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;
        _maintenance.OnClear = () => _time.Advance(TimeSpan.FromMilliseconds(250));

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.Cleared, result.Outcome);
        Assert.Equal(3, result.Scrubbed);
        Assert.Equal(@"D:\Archiv\Security-20260610T120000Z-bis-3.evtx", Assert.Single(_maintenance.Exported));
        Assert.Equal(@"D:\Archiv\Security-20260610T120000Z-bis-3-rest.evtx", Assert.Single(_maintenance.Cleared));
        Assert.Empty(_alerts.Alerts);
        Assert.Equal(new ScrubRunRecord(3, 3, ScrubTrigger.Scheduled, 250), Assert.Single(_recorder.Records));
    }

    // ------------------------------------------------------------------ Nie verlieren, was nicht bestätigt ist

    [Fact]
    public async Task NeuererEintragImLogAlsWatermark_KeinLeeren()
    {
        AddConfirmed(1, 2);
        _maintenance.Newest = 9;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ClearSkipReason.NewerRecordsPresent, result.SkipReason);
        Assert.Empty(_maintenance.Cleared);
        Assert.Equal(2, _journal.Watermark);
    }

    [Fact]
    public async Task NeuesterEintragUnbekannt_KeinLeeren()
    {
        AddConfirmed(1);
        _maintenance.Newest = null;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ClearSkipReason.NewestRecordUnknown, result.SkipReason);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task SpoolNichtLeer_KeinLeeren()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _spool.Depth = 4;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ClearSkipReason.SpoolNotEmpty, result.SkipReason);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task LuckeImPraefix_UnbestaetigterEintrag_BegrenztWatermark()
    {
        AddConfirmed(1, 3);
        _journal.Entries.Add(Ledger(2, Old));
        _journal.Entries.Sort((a, b) => a.RecordId.CompareTo(b.RecordId));
        _maintenance.Newest = 3;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(1, result.Watermark);
        Assert.Empty(_maintenance.Cleared);
        Assert.Equal(ClearSkipReason.NewerRecordsPresent, result.SkipReason);
    }

    [Fact]
    public async Task JuengerAlsSicherheitsabstand_WirdNichtBestaetigtAngefragtUndBegrenzt()
    {
        AddConfirmed(1);
        _journal.Entries.Add(Ledger(2, TimeSpan.FromMinutes(5)));
        _confirmer.Known.Add("key-2");
        _maintenance.Newest = 2;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(1, result.Watermark);
        Assert.DoesNotContain("key-2", _confirmer.Asked);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task LedgerEintragOhneEventKey_BlockiertFailClosed()
    {
        _journal.Entries.Add(Ledger(1, Old, key: null));
        _maintenance.Newest = 1;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(0, result.Watermark);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task ZusaetzlicheSchluesselVomLedger_WerdenIgnoriert()
    {
        _journal.Entries.Add(Ledger(1, Old));
        _confirmer.Extra.Add("key-fremd"); // nicht angefragt: darf nie zählen
        _maintenance.Newest = 1;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(0, result.Watermark);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task NichtAufsteigendesJournal_Ausnahme_NichtsPassiert()
    {
        AddConfirmed(2, 1);
        _maintenance.Newest = 2;

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default));

        Assert.Empty(_maintenance.Cleared);
        Assert.Empty(_recorder.Records);
        Assert.Equal(0, _journal.Watermark);
    }

    // ------------------------------------------------------------------ Rauschen (nicht zugeordnet / fremde Freigaben)

    [Fact]
    public async Task Rauschen_AelterAlsGrenze_OhneLedgerAnfrage_Eligible()
    {
        _journal.Entries.Add(Noise(1, TimeSpan.FromDays(40)));
        _maintenance.Newest = 1;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.Cleared, result.Outcome);
        Assert.Empty(_confirmer.Asked);
    }

    [Fact]
    public async Task Rauschen_JuengerAlsGrenze_BlockiertTrotzSicherheitsabstand()
    {
        _journal.Entries.Add(Noise(1, TimeSpan.FromDays(5)));
        _maintenance.Newest = 1;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(0, result.Watermark);
        Assert.Empty(_maintenance.Cleared);
    }

    // ------------------------------------------------------------------ Fehlerpfade

    [Fact]
    public async Task LedgerAbfrageScheitert_AusnahmeSteigtAuf_NichtsGeleert_KeinProtokoll()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _confirmer.Throw = new TimeoutException();

        await Assert.ThrowsAsync<TimeoutException>(() => Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default));

        Assert.Empty(_maintenance.Cleared);
        Assert.Equal(0, _journal.Watermark);
    }

    [Fact]
    public async Task ArchivierenScheitert_Protokoll_MitNullGeloescht_KeinAbbruch()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.Throw = new IOException("voll");

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.Failed, result.Outcome);
        Assert.Equal(ClearSkipReason.MaintenanceFailed, result.SkipReason);
        Assert.Equal(new ScrubRunRecord(1, 0, ScrubTrigger.Scheduled, 0, ScrubRunOutcome.Failed), Assert.Single(_recorder.Records));
    }

    [Fact]
    public async Task Abbruch_WirdNichtVerschluckt()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.Throw = new OperationCanceledException();

        await Assert.ThrowsAsync<OperationCanceledException>(() => Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default));
    }

    // ------------------------------------------------------------------ Fortsetzung, Stapel, Obergrenze

    [Fact]
    public async Task ZweiterLauf_LiestAbWatermark_WatermarkFaelltNie()
    {
        AddConfirmed(1, 2);
        _maintenance.Newest = 9;
        var sut = Create(Options());
        await sut.RunAsync(ScrubTrigger.Scheduled, default);

        await sut.RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(2, _journal.Watermark);
        Assert.Equal(2, _journal.ReadCursors.Last(c => c > 0));
    }

    [Fact]
    public async Task Stapelgroesse_LedgerAnfragenUeberschreitenSieNicht()
    {
        AddConfirmed(Enumerable.Range(1, 25).Select(i => (long)i).ToArray());
        _maintenance.Newest = 25;

        var result = await Create(Options(clear: true, o => o.BatchSize = 10)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.All(_confirmer.BatchSizes, n => Assert.True(n <= 10));
        Assert.Equal(25, result.Watermark);
        Assert.Equal(ScrubOutcome.Cleared, result.Outcome);
    }

    [Fact]
    public async Task Obergrenze_ProLauf_BegrenztVerarbeitung_KeinLeerenSolangeNeuereExistieren()
    {
        AddConfirmed(Enumerable.Range(1, 30).Select(i => (long)i).ToArray());
        _maintenance.Newest = 30;

        var result = await Create(Options(clear: true, o => { o.BatchSize = 10; o.MaxEntriesPerRun = 20; }))
            .RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(20, result.Watermark);
        Assert.Equal(20, result.Processed);
        Assert.Empty(_maintenance.Cleared);
    }

    // ------------------------------------------------------------------ Sichern vor Leeren, Nachprüfung (TOCTOU)

    [Fact]
    public async Task ArchivNeuerAlsWatermark_KeinLeeren_NichtStill()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;
        _maintenance.ExportMax = 9; // zwischen Prüfung und Export sind Einträge hinzugekommen

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ClearSkipReason.ArchiveNewerThanWatermark, result.SkipReason);
        Assert.Equal(ScrubOutcome.ReportOnly, result.Outcome);
        Assert.Empty(_maintenance.Cleared);
        Assert.Equal(0, result.Scrubbed);
    }

    [Fact]
    public async Task ArchivNichtLesbar_KeinLeeren_Fehlgeschlagen()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.ExportUnreadable = true;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.Failed, result.Outcome);
        Assert.Equal(ClearSkipReason.ArchiveUnreadable, result.SkipReason);
        Assert.Empty(_maintenance.Cleared);
        Assert.Equal(ScrubRunOutcome.Failed, Assert.Single(_recorder.Records).Outcome);
    }

    [Fact]
    public async Task NeuerEintragNachExport_ErneuterAbgleich_KeinLeeren()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.ExportMax = 1;
        _maintenance.OnExport = () => _maintenance.Newest = 2;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ClearSkipReason.NewerRecordsPresent, result.SkipReason);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task RestrennenZwischenPruefungUndLeeren_DataAtRisk_AlarmUndProtokollMitBereich()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;
        _maintenance.ExportMax = 3;
        _maintenance.RestMax = 7; // beim Leeren steckten noch Einträge 4..7 im Log

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.DataAtRisk, result.Outcome);
        Assert.Equal(ClearSkipReason.DataAtRisk, result.SkipReason);
        var alert = Assert.Single(_alerts.Alerts);
        Assert.Equal((4L, (long?)7L), (alert.From, alert.To));
        Assert.EndsWith("-rest.evtx", alert.File, StringComparison.Ordinal);
        Assert.Equal(new ScrubRunRecord(3, 0, ScrubTrigger.Scheduled, 0, ScrubRunOutcome.DataAtRisk, 4, 7), Assert.Single(_recorder.Records));
    }

    [Fact]
    public async Task RestdateiNachLeerenNichtLesbar_DataAtRisk_ObergrenzeUnbekannt()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;
        _maintenance.RestUnreadable = true;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.DataAtRisk, result.Outcome);
        var alert = Assert.Single(_alerts.Alerts);
        Assert.Equal((4L, (long?)null), (alert.From, alert.To));
        Assert.Equal(ScrubRunOutcome.DataAtRisk, Assert.Single(_recorder.Records).Outcome);
    }

    [Fact]
    public async Task SauberesLeeren_ProtokollCompleted_KeinAlarm()
    {
        AddConfirmed(1, 2);
        _maintenance.Newest = 2;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ScrubOutcome.Cleared, result.Outcome);
        Assert.Equal(ScrubRunOutcome.Completed, Assert.Single(_recorder.Records).Outcome);
        Assert.Empty(_alerts.Alerts);
    }

    // ------------------------------------------------------------------ Export löschen, Aufbewahrung

    private const string ExportFile = @"D:\Archiv\Security-20260610T120000Z-bis-3.evtx";
    private const string RestFile = @"D:\Archiv\Security-20260610T120000Z-bis-3-rest.evtx";

    [Fact]
    public async Task SauberesLeeren_NurRestdateiBleibt()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;

        await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal([RestFile], _maintenance.Existing.ToArray());
    }

    [Fact]
    public async Task ArchivNeuerAlsWatermark_ExportWirdGeloescht()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;
        _maintenance.ExportMax = 9;

        await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Empty(_maintenance.Existing);
    }

    [Fact]
    public async Task ArchivNichtLesbar_ExportWirdGeloescht()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.ExportUnreadable = true;

        await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Empty(_maintenance.Existing);
    }

    [Fact]
    public async Task ErneuterAbgleichNeuer_ExportWirdGeloescht()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.ExportMax = 1;
        _maintenance.OnExport = () => _maintenance.Newest = 2;

        await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Empty(_maintenance.Existing);
    }

    [Fact]
    public async Task ExportScheitert_HalbeDateiWirdGeloescht()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.Throw = new IOException("voll");

        await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Empty(_maintenance.Existing);
    }

    [Fact]
    public async Task Abbruch_ExportWirdTrotzdemGeloescht()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.Throw = new OperationCanceledException();

        await Assert.ThrowsAsync<OperationCanceledException>(() => Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default));

        Assert.Empty(_maintenance.Existing);
    }

    [Fact]
    public async Task ClearAus_KeinExportEntsteht()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;

        await Create(Options(clear: false)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Empty(_maintenance.Existing);
        Assert.Empty(_maintenance.Exported);
    }

    [Fact]
    public async Task DataAtRisk_NurRestdateiBleibt_AlarmNenntSie()
    {
        AddConfirmed(1, 2, 3);
        _maintenance.Newest = 3;
        _maintenance.RestMax = 7;

        await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal([RestFile], _maintenance.Existing.ToArray());
        Assert.Equal(RestFile, Assert.Single(_alerts.Alerts).File);
    }

    [Fact]
    public async Task LoeschenScheitert_Alarm_LaufErgebnisBleibt()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;
        _maintenance.ExportMax = 9;
        _maintenance.DeleteThrow = new IOException("gesperrt");

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(ClearSkipReason.ArchiveNewerThanWatermark, result.SkipReason);
        Assert.Equal(@"D:\Archiv\Security-20260610T120000Z-bis-1.evtx", Assert.Single(_alerts.Leftovers));
        Assert.Single(_recorder.Records);
    }

    [Fact]
    public async Task Aufbewahrung_RaeumtAlteScrubberDateienAb_MitSchnittpunkt()
    {
        AddConfirmed(1);
        _maintenance.Newest = 1;

        await Create(Options(clear: false, o => { o.ArchiveDirectory = @"D:\Archiv"; o.ExportRetentionDays = 10; }))
            .RunAsync(ScrubTrigger.Scheduled, default);

        var call = Assert.Single(_maintenance.RetentionCalls);
        Assert.Equal(@"D:\Archiv", call.Directory);
        Assert.Equal(Now.AddDays(-10), call.Cutoff);
    }

    [Fact]
    public async Task OhneArchivverzeichnis_KeineAufbewahrungsbereinigung()
    {
        AddConfirmed(1);

        await Create(Options(clear: false)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Empty(_maintenance.RetentionCalls);
    }

    [Fact]
    public void AufbewahrungNichtPositiv_IstUngueltig() =>
        Assert.Throws<ArgumentException>(() => Create(new ScrubOptions { ExportRetentionDays = 0 }));

    [Fact]
    public void AufbewahrungStandard_30Tage() => Assert.Equal(30, new ScrubOptions().ExportRetentionDays);

    // ------------------------------------------------------------------ Lückenlosigkeit der RecordIds

    private void AddBestaetigt(params long[] ids)
    {
        foreach (var id in ids)
        {
            _journal.Entries.Add(Ledger(id, Old));
            _confirmer.Known.Add($"key-{id}");
        }
    }

    [Fact]
    public async Task LueckeInDerMitte_BlockiertWatermarkUndLeeren()
    {
        AddBestaetigt(1, 2, 4, 5); // RecordId 3 wurde nie journalisiert
        _maintenance.Newest = 5;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(2, result.Watermark);
        Assert.Equal(2, _journal.Watermark);
        Assert.Empty(_maintenance.Cleared);
        Assert.Empty(_maintenance.Exported);
        Assert.Equal(ClearSkipReason.NewerRecordsPresent, result.SkipReason);
    }

    [Fact]
    public async Task LueckeBleibt_AuchBeiWiederholungNichtUeberspringbar()
    {
        AddBestaetigt(1, 2, 4, 5);
        _maintenance.Newest = 5;
        var sut = Create(Options(clear: true));

        await sut.RunAsync(ScrubTrigger.Scheduled, default);
        var second = await sut.RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(2, second.Watermark);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task ErsterEintragNichtAnschliessendAnWatermark_Blockiert()
    {
        AddBestaetigt(5, 6);
        _maintenance.Newest = 6;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default); // Watermark 0 erwartet RecordId 1

        Assert.Equal(0, result.Watermark);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task ErsterEintragAnschliessendAnGesetztesWatermark_Rueckt()
    {
        _journal.Watermark = 4; // Ausgangspunkt bewusst vom Betreiber/Journal gesetzt
        AddBestaetigt(5, 6);
        _maintenance.Newest = 6;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(6, result.Watermark);
        Assert.Equal(ScrubOutcome.Cleared, result.Outcome);
    }

    [Fact]
    public async Task LueckeDurchRauschenGedeckt_RuecktNachDemRauschalter()
    {
        _journal.Entries.Add(Ledger(1, Old));
        _confirmer.Known.Add("key-1");
        _journal.Entries.Add(Noise(2, TimeSpan.FromDays(40)));
        _journal.Entries.Add(Noise(3, TimeSpan.FromDays(40)));
        _journal.Entries.Add(Ledger(4, Old));
        _confirmer.Known.Add("key-4");
        _maintenance.Newest = 4;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(4, result.Watermark);
        Assert.Equal(ScrubOutcome.Cleared, result.Outcome);
    }

    [Fact]
    public async Task LueckeDurchJungesRauschenGedeckt_BlockiertBisZumAlter()
    {
        _journal.Entries.Add(Ledger(1, Old));
        _confirmer.Known.Add("key-1");
        _journal.Entries.Add(Noise(2, TimeSpan.FromDays(2)));
        _journal.Entries.Add(Ledger(3, Old));
        _confirmer.Known.Add("key-3");
        _maintenance.Newest = 3;

        var result = await Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(1, result.Watermark);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task LueckeAnSeitengrenze_Blockiert()
    {
        AddBestaetigt(1, 2, 3, 5, 6); // Seite endet vor der Lücke
        _maintenance.Newest = 6;

        var result = await Create(Options(clear: true, o => o.BatchSize = 3)).RunAsync(ScrubTrigger.Scheduled, default);

        Assert.Equal(3, result.Watermark);
        Assert.Empty(_maintenance.Cleared);
    }

    [Fact]
    public async Task Duplikat_WirdAbgelehnt()
    {
        AddBestaetigt(1, 2);
        _journal.Entries.Insert(1, Ledger(1, Old));
        _maintenance.Newest = 2;

        await Assert.ThrowsAsync<InvalidOperationException>(() => Create(Options(clear: true)).RunAsync(ScrubTrigger.Scheduled, default));
        Assert.Empty(_maintenance.Cleared);
    }

    // ------------------------------------------------------------------ Konfiguration

    [Fact]
    public void Standardwerte_SindKonservativ()
    {
        var o = new ScrubOptions();

        Assert.False(o.ClearEnabled);
        Assert.Null(o.ArchiveDirectory);
        Assert.True(o.SafetyMargin >= TimeSpan.FromHours(24));
        Assert.True(o.NoiseMaxAge >= TimeSpan.FromDays(30));
    }

    [Fact]
    public void ClearOhneArchivverzeichnis_IstUngueltig() =>
        Assert.Throws<ArgumentException>(() => Create(new ScrubOptions { ClearEnabled = true, ArchiveDirectory = null }));

    [Fact]
    public void ClearMitUncArchiv_IstUngueltig() =>
        Assert.Throws<ArgumentException>(() => Create(new ScrubOptions { ClearEnabled = true, ArchiveDirectory = @"\\srv\share" }));

    [Fact]
    public void RauschenGrenzeKleinerAlsSicherheitsabstand_IstUngueltig() =>
        Assert.Throws<ArgumentException>(() => Create(new ScrubOptions
        {
            SafetyMargin = TimeSpan.FromDays(2),
            NoiseMaxAge = TimeSpan.FromDays(1),
        }));

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(1001)]
    public void UngueltigeStapelgroesse_IstUngueltig(int size) =>
        Assert.Throws<ArgumentException>(() => Create(new ScrubOptions { BatchSize = size }));

    [Fact]
    public void ZuKurzerSicherheitsabstand_IstUngueltig() =>
        Assert.Throws<ArgumentException>(() => Create(new ScrubOptions { SafetyMargin = TimeSpan.FromMinutes(10) }));
}
