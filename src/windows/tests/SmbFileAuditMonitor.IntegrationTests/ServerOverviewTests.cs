using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Servers;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>Server-/Freigabenansicht und Verwaltung gegen das echte Schema (Issue #27).</summary>
[Collection(SqlCollection.Name)]
public class ServerOverviewTests(SqlServerFixture db)
{
    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static readonly DateTimeOffset Now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private FileAuditReadDbContext Ctx() =>
        new(new DbContextOptionsBuilder<FileAuditReadDbContext>().UseSqlServer(db.ConnectionString).Options);

    private static EfServerOverviewQuery Query(FileAuditReadDbContext ctx) =>
        new(ctx, Options.Create(new ServerOptions { HeartbeatIntervalSeconds = 30 }), new FixedTime(Now));

    private async Task<int> ServerAsync(DateTime? beat, bool enabled = true)
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        return await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, LastHeartbeatOn) OUTPUT inserted.Id VALUES (@m, NEWID(), @m, @e, SYSUTCDATETIME(), @b)",
            ("@m", "SRV" + tag), ("@e", enabled), ("@b", beat));
    }

    private async Task<int> ShareAsync(int serverId, bool unresolved = false, bool enabled = true)
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        return await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, DisplayName, IsEnabled, Unresolved, CreatedOn) OUTPUT inserted.Id VALUES (@s, @u, @d, @e, @un, SYSUTCDATETIME())",
            ("@s", serverId), ("@u", $@"\\SRV\{tag}"), ("@d", "S" + tag), ("@e", enabled), ("@un", unresolved));
    }

    private Task<int> CheckAsync(int shareId, DateTime on, bool policy, bool sacl, bool reachable) =>
        db.ScalarAsync<int>(
            "INSERT INTO dbo.AuditConfigCheckRecords (MonitoredShareId, CheckedOn, AuditPolicyOk, SaclPresent, Reachable, Detail) VALUES (@s, @c, @p, @a, @r, N'geheim'); SELECT 0",
            ("@s", shareId), ("@c", on), ("@p", policy), ("@a", sacl), ("@r", reachable));

    private Task<int> ScanAsync(int serverId, int shareId, DateTime? completed, string status) =>
        db.ScalarAsync<int>(
            "INSERT INTO dbo.ReconciliationScanRecords (MonitoredServerId, MonitoredShareId, StartedOn, CompletedOn, ScanType, Status) VALUES (@sv, @sh, @st, @c, N'Scheduled', @s); SELECT 0",
            ("@sv", serverId), ("@sh", shareId), ("@st", Now.UtcDateTime.AddHours(-3)), ("@c", completed), ("@s", status));

    [Fact]
    public async Task Server_Status_Online_Offline_Disabled_und_Zaehler()
    {
        var online = await ServerAsync(Now.UtcDateTime.AddSeconds(-20));
        var offline = await ServerAsync(Now.UtcDateTime.AddMinutes(-10));
        var never = await ServerAsync(null);
        var disabled = await ServerAsync(Now.UtcDateTime, enabled: false);
        var bad = await ShareAsync(offline, unresolved: true);
        _ = await ShareAsync(offline, unresolved: true, enabled: false); // deaktiviert zählt nicht als Problem
        await using var ctx = Ctx();

        var servers = (await Query(ctx).GetServersAsync(CancellationToken.None)).ToDictionary(s => s.Id);

        Assert.Equal("Online", servers[online].Status);
        Assert.Equal("Offline", servers[offline].Status);
        Assert.Equal("Offline", servers[never].Status);
        Assert.Equal("Disabled", servers[disabled].Status);
        Assert.Equal((2, 1), (servers[offline].ShareCount, servers[offline].AuditProblemCount));
        Assert.Equal(bad, (await Query(ctx).GetSharesAsync(offline, CancellationToken.None)).Single(s => s.Unresolved && s.IsEnabled).Id);
    }

    [Fact]
    public async Task Freigabe_nutzt_juengste_Pruefung_und_letzten_abgeschlossenen_Abgleich()
    {
        var sv = await ServerAsync(Now.UtcDateTime);
        var sh = await ShareAsync(sv);
        var t0 = Now.UtcDateTime.AddHours(-5);
        await CheckAsync(sh, t0, policy: true, sacl: true, reachable: true);
        await CheckAsync(sh, t0.AddHours(1), policy: true, sacl: false, reachable: true); // jüngste: SACL fehlt
        await ScanAsync(sv, sh, Now.UtcDateTime.AddHours(-2), "Completed");
        await ScanAsync(sv, sh, Now.UtcDateTime.AddHours(-1), "Failed"); // zählt nicht
        await ScanAsync(sv, sh, null, "Running");
        await using var ctx = Ctx();

        var share = (await Query(ctx).GetShareAsync(sh, CancellationToken.None))!;

        Assert.Equal(("AuditingNotConfigured", "Critical"), (share.Audit.State, share.Audit.Severity));
        Assert.Equal(new DateTimeOffset(t0.AddHours(1), TimeSpan.Zero), share.Audit.CheckedOn);
        Assert.Equal(new DateTimeOffset(Now.UtcDateTime.AddHours(-2), TimeSpan.Zero), share.CoverageOn);
    }

    [Fact]
    public async Task Freigabe_ohne_Pruefung_und_ohne_Abgleich()
    {
        var sv = await ServerAsync(Now.UtcDateTime);
        var sh = await ShareAsync(sv);
        await using var ctx = Ctx();

        var share = (await Query(ctx).GetShareAsync(sh, CancellationToken.None))!;

        Assert.Equal(("NotChecked", "Warning"), (share.Audit.State, share.Audit.Severity));
        Assert.Null(share.CoverageOn);
        Assert.Null(await Query(ctx).GetShareAsync(int.MaxValue, CancellationToken.None));
        Assert.Null(await Query(ctx).GetServerAsync(int.MaxValue, CancellationToken.None));
    }

    [Fact]
    public async Task Antwort_enthaelt_nie_Pruefdetails()
    {
        var sv = await ServerAsync(Now.UtcDateTime);
        var sh = await ShareAsync(sv);
        await CheckAsync(sh, Now.UtcDateTime, true, true, true);
        await using var ctx = Ctx();

        var json = System.Text.Json.JsonSerializer.Serialize(await Query(ctx).GetSharesAsync(sv, CancellationToken.None));

        Assert.DoesNotContain("geheim", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admin_aendert_nur_gesetzte_Felder_und_schreibt_AppAuditLog()
    {
        var sv = await ServerAsync(Now.UtcDateTime);
        var sh = await ShareAsync(sv);
        await using var ctx = Ctx();
        var admin = new EfServerAdmin(ctx);

        Assert.True(await admin.UpdateShareAsync(sh, new UpdateShareDto(null, false, null), @"LAB\anna", "10.0.0.5", CancellationToken.None));
        Assert.True(await admin.UpdateServerAsync(sv, new UpdateServerDto("Neu", null), @"LAB\anna", "10.0.0.5", CancellationToken.None));

        await using var read = Ctx();
        var share = (await Query(read).GetShareAsync(sh, CancellationToken.None))!;
        Assert.False(share.IsEnabled);
        Assert.StartsWith("S", share.DisplayName, StringComparison.Ordinal); // unverändert
        Assert.Equal("Neu", (await Query(read).GetServerAsync(sv, CancellationToken.None))!.DisplayName);
        Assert.Equal(1, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.AppAuditLog WHERE Action = N'ShareUpdated' AND ResourceId = @i AND ActorName = N'LAB\\anna' AND Result = N'Success'", ("@i", sh.ToString(System.Globalization.CultureInfo.InvariantCulture))));
        Assert.Equal(1, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.AppAuditLog WHERE Action = N'ServerUpdated' AND ResourceId = @i", ("@i", sv.ToString(System.Globalization.CultureInfo.InvariantCulture))));
    }

    [Fact]
    public async Task Admin_unbekannter_Eintrag_false_und_kein_Logeintrag()
    {
        await using var ctx = Ctx();
        var admin = new EfServerAdmin(ctx);
        var before = await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.AppAuditLog");

        Assert.False(await admin.UpdateShareAsync(int.MaxValue, new UpdateShareDto(null, false, null), "x", null, CancellationToken.None));
        Assert.False(await admin.UpdateServerAsync(int.MaxValue, new UpdateServerDto(null, false), "x", null, CancellationToken.None));

        Assert.Equal(before, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.AppAuditLog"));
    }
}
