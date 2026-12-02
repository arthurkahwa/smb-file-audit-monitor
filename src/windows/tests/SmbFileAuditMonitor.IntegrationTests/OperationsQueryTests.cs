using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Operations;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>Betriebsabfragen (Dead-Letter-Liste, Abgleich-Abdeckung) gegen das echte Schema (Issue #30).</summary>
[Collection(SqlCollection.Name)]
public class OperationsQueryTests(SqlServerFixture db)
{
    private static readonly DateTime T0 = new(2026, 3, 1, 8, 0, 0, DateTimeKind.Utc);

    private FileAuditReadDbContext Ctx() =>
        new(new DbContextOptionsBuilder<FileAuditReadDbContext>().UseSqlServer(db.ConnectionString).Options);

    private async Task<(int Server, int Share)> ServerWithShareAsync()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        var server = await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, RegisteredOn) OUTPUT inserted.Id VALUES (@m, NEWID(), @m, SYSUTCDATETIME())",
            ("@m", "OPS" + tag));
        var share = await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, DisplayName, CreatedOn) OUTPUT inserted.Id VALUES (@s, @u, @d, SYSUTCDATETIME())",
            ("@s", server), ("@u", $@"\\OPS\{tag}"), ("@d", "Freigabe-" + tag));
        return (server, share);
    }

    private Task<long> DeadLetterAsync(int server, string status, string reason = "Timeout") => db.ScalarAsync<long>(
        "INSERT INTO dbo.DeadLetterEvents (CapturedOn, MonitoredServerId, RawPayloadJson, FailureReason, Status) OUTPUT inserted.Id VALUES (@c, @s, N'{\"geheim\":1}', @r, @st)",
        ("@c", T0), ("@s", server), ("@r", reason), ("@st", status));

    private Task<long> ScanAsync(int server, int share, DateTime started, DateTime? completed, string status, int discrepancies) =>
        db.ScalarAsync<long>(
            "INSERT INTO dbo.ReconciliationScanRecords (MonitoredServerId, MonitoredShareId, StartedOn, CompletedOn, ScanType, FilesScanned, DiscrepanciesFound, Status, Error) OUTPUT inserted.Id VALUES (@sv, @sh, @st, @c, N'Scheduled', 100, @d, @s, @e)",
            ("@sv", server), ("@sh", share), ("@st", started), ("@c", completed), ("@d", discrepancies), ("@s", status),
            ("@e", status == "Failed" ? "IOException" : null));

    [Fact]
    public async Task DeadLetters_filtertNachStatus_neuesteZuerst_seitenweise()
    {
        var (server, _) = await ServerWithShareAsync();
        var a = await DeadLetterAsync(server, "Pending");
        var b = await DeadLetterAsync(server, "Pending", new string('x', 1000));
        await DeadLetterAsync(server, "Discarded");
        await using var ctx = Ctx();

        var page = await new EfOperationsQuery(ctx).GetDeadLettersAsync("Pending", 1, 1, CancellationToken.None);

        Assert.True(page.Total >= 2);
        Assert.True(page.Pending >= 2 && page.Discarded >= 1);
        var item = Assert.Single(page.Items);
        Assert.True(item.Id >= b && b > a);
        Assert.All(page.Items, i => Assert.Equal("Pending", i.Status));
        Assert.Equal(DateTimeKind.Utc, item.CapturedOn.Kind);

        var all = await new EfOperationsQuery(ctx).GetDeadLettersAsync(null, 1, 200, CancellationToken.None);
        Assert.Contains(all.Items, i => i.Status == "Discarded");
        Assert.True(all.Items.Single(i => i.Id == b).FailureReason.Length <= 300);
    }

    [Fact]
    public async Task Abgleich_AbdeckungJeFreigabe_undVerlauf()
    {
        var (server, share) = await ServerWithShareAsync();
        var (_, empty) = await ServerWithShareAsync();
        await ScanAsync(server, share, T0, T0.AddMinutes(10), "Completed", 2);
        await ScanAsync(server, share, T0.AddHours(1), T0.AddHours(1).AddMinutes(5), "Completed", 1);
        var failed = await ScanAsync(server, share, T0.AddHours(2), null, "Failed", 0);
        await using var ctx = Ctx();

        var result = await new EfOperationsQuery(ctx).GetReconciliationAsync(share, 1, 2, CancellationToken.None);

        var coverage = Assert.Single(result.Coverage);
        Assert.Equal(share, coverage.ShareId);
        Assert.Equal(T0.AddHours(1).AddMinutes(5), coverage.CoverageOn);
        Assert.Equal(T0.AddHours(2), coverage.LastScanOn);
        Assert.Equal("Failed", coverage.LastStatus);
        Assert.Equal(3, coverage.TotalDiscrepancies);
        Assert.Equal(3, result.Total);
        Assert.Equal(2, result.Items.Count);
        Assert.Equal(failed, result.Items[0].Id);
        Assert.Equal("IOException", result.Items[0].Error);
        Assert.StartsWith("Freigabe-", result.Items[0].ShareName, StringComparison.Ordinal);

        var all = await new EfOperationsQuery(ctx).GetReconciliationAsync(null, 1, 50, CancellationToken.None);
        var none = all.Coverage.Single(c => c.ShareId == empty);
        Assert.Null(none.CoverageOn);
        Assert.Null(none.LastStatus);
        Assert.Equal(0, none.TotalDiscrepancies);
    }
}
