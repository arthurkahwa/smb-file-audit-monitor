using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Ledger-Digest und -Verifikation gegen echtes SQL Server 2022 unter <c>role_webapp</c> (Issue #28):
/// ein unveränderter Stand wird bestätigt, eine Abweichung zum vertrauenswürdigen Digest wird als Manipulation erkannt.
/// </summary>
[Collection(SqlCollection.Name)]
public class SqlLedgerVerifierTests(SqlServerFixture db) : IAsyncLifetime
{
    private string _webapp = string.Empty;

    public async Task InitializeAsync() =>
        _webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");

    public Task DisposeAsync() => Task.CompletedTask;

    private async Task InsertEventAsync(string path)
    {
        var unknown = await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = N'UNKNOWN'");
        await new SqlAuditEventWriter(db.ConnectionString).WriteBatchAsync(
        [
            new LedgerAuditEvent(Guid.NewGuid().ToString("N"), "FS01", db.ServerId, db.ShareId, path, false, null, "Create",
                unknown, new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc), "Matched", 1.0, null, null),
        ], CancellationToken.None);
    }

    [Fact]
    public async Task Digest_istJsonObjektMitBlockUndHash()
    {
        await InsertEventAsync(@"\\FS01\Finance\a.xlsx");

        var json = await new SqlLedgerDigestSource(_webapp).GenerateAsync(CancellationToken.None);

        using var doc = System.Text.Json.JsonDocument.Parse(json);
        Assert.True(doc.RootElement.TryGetProperty("hash", out _));
        Assert.True(doc.RootElement.TryGetProperty("block_id", out _));
    }

    [Fact]
    public async Task UnveraenderterStand_wirdBestaetigt()
    {
        await InsertEventAsync(@"\\FS01\Finance\b.xlsx");
        var digest = await new SqlLedgerDigestSource(_webapp).GenerateAsync(CancellationToken.None);

        var outcome = await new SqlLedgerVerifier(_webapp).VerifyAsync([digest], CancellationToken.None);

        Assert.True(outcome.Succeeded, outcome.FailureDetail);
    }

    [Fact]
    public async Task AbweichungZumVertrauensanker_wirdAlsManipulationErkannt()
    {
        await InsertEventAsync(@"\\FS01\Finance\c.xlsx");
        var digest = await new SqlLedgerDigestSource(_webapp).GenerateAsync(CancellationToken.None);
        var forged = System.Text.RegularExpressions.Regex.Replace(digest, "\"hash\"\\s*:\\s*\"0x[0-9A-Fa-f]{2}", "\"hash\":\"0xFF");

        var outcome = await new SqlLedgerVerifier(_webapp).VerifyAsync([forged], CancellationToken.None);

        Assert.False(outcome.Succeeded);
        Assert.False(string.IsNullOrWhiteSpace(outcome.FailureDetail));
    }
}
