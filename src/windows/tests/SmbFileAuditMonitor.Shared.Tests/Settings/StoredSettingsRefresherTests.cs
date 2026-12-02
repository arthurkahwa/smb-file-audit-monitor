using Serilog.Events;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.Shared.Tests.Data;
using SmbFileAuditMonitor.Shared.Tests.Ledger;

namespace SmbFileAuditMonitor.Shared.Tests.Settings;

/// <summary>Fake-Leser: liefert die gesetzten Zeilen oder wirft, solange <see cref="Failure"/> gesetzt ist.</summary>
internal sealed class FakeStoredSettingsReader : IStoredSettingsReader
{
    public Dictionary<string, string> Rows { get; } = new(StringComparer.Ordinal);

    public Exception? Failure { get; set; }

    public int Calls { get; private set; }

    public Task<IReadOnlyDictionary<string, string>> ReadAsync(CancellationToken cancellationToken)
    {
        Calls++;
        cancellationToken.ThrowIfCancellationRequested();
        return Failure is { } failure
            ? Task.FromException<IReadOnlyDictionary<string, string>>(failure)
            : Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string>(Rows, StringComparer.Ordinal));
    }
}

/// <summary>Leser der gespeicherten Einstellungen (Issue #43): Katalogprüfung beim Lesen, letzter Stand bei DB-Ausfall.</summary>
public sealed class StoredSettingsRefresherTests : IDisposable
{
    private readonly FakeStoredSettingsReader _reader = new();
    private readonly StoredSettingsSnapshot _snapshot = new();
    private readonly CapturingSink _log = new();

    private readonly List<StoredSettingsRefresher> _created = [];

    public void Dispose()
    {
        _created.ForEach(r => r.Dispose());
        _snapshot.Dispose();
    }

    private StoredSettingsRefresher Sut()
    {
        var sut = new StoredSettingsRefresher(_reader, _snapshot, _log.Logger());
        _created.Add(sut);
        return sut;
    }

    [Fact]
    public async Task Gueltige_Werte_werden_normalisiert_uebernommen()
    {
        _reader.Rows["CollectionEngine:CoalesceWindowMs"] = " 900 ";
        _reader.Rows["MlSettings:AnomalyScoreThreshold"] = "0.80";

        var changed = await Sut().RefreshAsync(CancellationToken.None);

        Assert.True(changed);
        Assert.Equal("900", _snapshot.Values["CollectionEngine:CoalesceWindowMs"]);
        Assert.Equal("0.8", _snapshot.Values["MlSettings:AnomalyScoreThreshold"]);
        Assert.Equal("900", _snapshot.Configuration["CollectionEngine:CoalesceWindowMs"]);
        Assert.Empty(_log.Events);
    }

    [Theory]
    [InlineData("CollectionEngine:CoalesceWindowMs", "99")]    // unter Minimum
    [InlineData("MlSettings:AnomalyScoreThreshold", "1.5")]    // über Maximum
    [InlineData("CollectionEngine:EnableBaselineScan", "ja")]  // kein Wahrheitswert
    public async Task Ungueltige_Werte_fallen_auf_den_Standard_zurueck_und_warnen_ohne_Wert(string key, string value)
    {
        _reader.Rows[key] = value;
        _reader.Rows["EventFeed:BatchSize"] = "100";

        await Sut().RefreshAsync(CancellationToken.None);

        Assert.False(_snapshot.Values.ContainsKey(key));
        Assert.Equal("100", _snapshot.Values["EventFeed:BatchSize"]);
        var warning = Assert.Single(_log.Events);
        Assert.Equal(LogEventLevel.Warning, warning.Level);
        var text = warning.RenderMessage(System.Globalization.CultureInfo.InvariantCulture);
        Assert.Contains(key, text, StringComparison.Ordinal);
        Assert.DoesNotContain(value, text.Replace(key, string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ConnectionStrings:FileAudit")]
    [InlineData("Auth:Ldap:Server")]
    [InlineData("WatcherSettings:WebAppNotifyUrl")]
    [InlineData("LedgerSettings:DigestStorageTarget")]
    [InlineData("Paths:LogDirectory")]
    [InlineData("Auth:Jwt:SigningKey")]
    [InlineData("collectionengine:coalescewindowms")]
    public async Task Umgebungsschluessel_und_Geheimnisse_werden_nie_aus_der_Ablage_gelesen(string key)
    {
        _reader.Rows[key] = "1000";

        await Sut().RefreshAsync(CancellationToken.None);

        Assert.Empty(_snapshot.Values);
        Assert.Null(_snapshot.Configuration[key]);
        Assert.Equal(LogEventLevel.Warning, Assert.Single(_log.Events).Level);
    }

    [Fact]
    public async Task Datenbank_nicht_erreichbar_behaelt_den_letzten_Stand()
    {
        var sut = Sut();
        _reader.Rows["EventFeed:BatchSize"] = "100";
        await sut.RefreshAsync(CancellationToken.None);

        _reader.Failure = new InvalidOperationException("Server=geheim;Password=x");
        var changed = await sut.RefreshAsync(CancellationToken.None);
        await sut.RefreshAsync(CancellationToken.None);

        Assert.False(changed);
        Assert.Equal("100", _snapshot.Values["EventFeed:BatchSize"]);
        var warning = Assert.Single(_log.Events); // nur beim Übergang in den Fehlerzustand
        Assert.Equal(LogEventLevel.Warning, warning.Level);
        Assert.DoesNotContain("geheim", warning.RenderMessage(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Datenbankfehler_nennt_SQL_Fehlernummer_und_Hinweis_ohne_Meldungstext()
    {
        _reader.Failure = new FakeSqlException(50011, 1, 16, "usp_Watcher_GetSettings");

        await Sut().RefreshAsync(CancellationToken.None);

        var text = Assert.Single(_log.Events).RenderMessage(System.Globalization.CultureInfo.InvariantCulture);
        Assert.Contains("SQL-Fehler 50011", text, StringComparison.Ordinal);
        Assert.Contains("usp_Watcher_GetSettings", text, StringComparison.Ordinal);
        Assert.Contains(SqlErrorDescription.Hint(50011)!, text, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Gleicher_Befund_warnt_nur_einmal()
    {
        var sut = Sut();
        _reader.Rows["CollectionEngine:CoalesceWindowMs"] = "99";

        await sut.RefreshAsync(CancellationToken.None);
        await sut.RefreshAsync(CancellationToken.None);

        Assert.Single(_log.Events);
    }

    [Fact]
    public async Task Aenderung_loest_das_Aenderungssignal_aus_unveraenderter_Stand_nicht()
    {
        var sut = Sut();
        _reader.Rows["EventFeed:BatchSize"] = "100";
        await sut.RefreshAsync(CancellationToken.None);

        var token = _snapshot.GetChangeToken();
        Assert.False(await sut.RefreshAsync(CancellationToken.None));
        Assert.False(token.HasChanged);

        _reader.Rows.Remove("EventFeed:BatchSize"); // zurück auf Standard
        Assert.True(await sut.RefreshAsync(CancellationToken.None));
        Assert.True(token.HasChanged);
        Assert.Empty(_snapshot.Values);
    }

    [Fact]
    public async Task Abbruch_wird_weitergereicht()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Sut().RefreshAsync(cts.Token));
    }
}
