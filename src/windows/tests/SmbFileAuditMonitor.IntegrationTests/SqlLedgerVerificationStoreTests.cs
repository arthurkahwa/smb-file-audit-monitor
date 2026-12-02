using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary><c>LedgerVerificationRecords</c> unter <c>role_webapp</c> (Issue #28): anhängen, jüngstes Ergebnis, Historie.</summary>
[Collection(SqlCollection.Name)]
public class SqlLedgerVerificationStoreTests(SqlServerFixture db) : IAsyncLifetime
{
    private string _webapp = string.Empty;

    public async Task InitializeAsync()
    {
        _webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");
        await db.ScalarAsync<int>("DELETE FROM dbo.LedgerVerificationRecords; SELECT 0");
    }

    public Task DisposeAsync() => Task.CompletedTask;

    private static LedgerVerificationResult Result(int minute, bool ok = true, string? detail = null) => new(
        ok, new DateTime(2026, 3, 1, 12, minute, 0, DateTimeKind.Utc), LedgerTriggers.Scheduled, @"\\LABWORM\LedgerDigests", detail, 42);

    [Fact]
    public async Task Aufzeichnen_undJuengstesLesen_liefertAlleFelder()
    {
        var sut = new SqlLedgerVerificationStore(_webapp);
        var failed = Result(5, ok: false, detail: "Hash-Abweichung");
        await sut.RecordAsync(Result(1), CancellationToken.None);
        await sut.RecordAsync(failed, CancellationToken.None);

        var latest = await sut.GetLatestAsync(CancellationToken.None);

        Assert.Equal(failed, latest);
    }

    [Fact]
    public async Task OhneEintraege_istJuengstesNull() =>
        Assert.Null(await new SqlLedgerVerificationStore(_webapp).GetLatestAsync(CancellationToken.None));

    [Fact]
    public async Task Historie_istSeitenweise_neuesteZuerst()
    {
        var sut = new SqlLedgerVerificationStore(_webapp);
        for (var minute = 1; minute <= 5; minute++)
            await sut.RecordAsync(Result(minute), CancellationToken.None);

        var page2 = await sut.GetHistoryAsync(2, 2, CancellationToken.None);

        Assert.Equal(5, page2.Total);
        Assert.Equal([3, 2], page2.Items.Select(i => i.VerifiedOn.Minute));
        Assert.Equal((2, 2), (page2.Page, page2.PageSize));
    }

    [Fact]
    public async Task LangerFehlertext_wirdBegrenzt()
    {
        var sut = new SqlLedgerVerificationStore(_webapp);

        await sut.RecordAsync(Result(1, ok: false, detail: new string('x', 20_000)), CancellationToken.None);

        Assert.True((await sut.GetLatestAsync(CancellationToken.None))!.FailureDetail!.Length <= 4000);
    }

    [Fact]
    public async Task Ergebnisse_sindNurAnhaengbar_keinUpdateDurchWebApp()
    {
        await new SqlLedgerVerificationStore(_webapp).RecordAsync(Result(1), CancellationToken.None);
        await using var connection = new Microsoft.Data.SqlClient.SqlConnection(_webapp);
        await connection.OpenAsync();
        await using var cmd = new Microsoft.Data.SqlClient.SqlCommand("UPDATE dbo.LedgerVerificationRecords SET Succeeded = 1", connection);

        var ex = await Assert.ThrowsAsync<Microsoft.Data.SqlClient.SqlException>(() => cmd.ExecuteNonQueryAsync());

        Assert.Equal(229, ex.Number);
    }
}
