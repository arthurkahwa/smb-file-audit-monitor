using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Registrierung, Heartbeat und Freigabekonfiguration gegen die echte DB – bewusst mit den Logins von
/// <c>role_watcher</c>, damit die Prozeduren unter den knappen Rechten der Rolle laufen (Issue #17).
/// </summary>
[Collection(SqlCollection.Name)]
public class SqlWatcherRegistryTests(SqlServerFixture db) : IAsyncLifetime
{
    private SqlWatcherRegistry _sut = null!;
    private SqlWatcherRegistry _other = null!;

    public async Task InitializeAsync()
    {
        _sut = new SqlWatcherRegistry(await WatcherLogin.EnsureAsync(db.ConnectionString));
        _other = new SqlWatcherRegistry(await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.OtherName));
    }

    public Task DisposeAsync() => Task.CompletedTask;

    private static WatcherIdentity NewIdentity(Guid? id = null, string? machine = null, string? display = "Anzeige") =>
        new(id ?? Guid.NewGuid(), machine ?? $"M{Guid.NewGuid():N}"[..20], display, "1.0.0", "10.0.0.1");

    // Parametername @m = Maschinenname, sonst @i = InstanceId
    private Task<T> Scalar<T>(string sql, object key) =>
        db.ScalarAsync<T>(sql, (sql.Contains("@m", StringComparison.Ordinal) ? "@m" : "@i", key));

    private Task<int> Admin(string sql, Guid instance) => db.ScalarAsync<int>(sql + "; SELECT 0", ("@i", instance));

    [Fact]
    public async Task Register_Neu_LegtDeaktivierteZeileAn_GebundenAnLogin()
    {
        var identity = NewIdentity();

        var result = await _sut.RegisterAsync(identity, CancellationToken.None);

        Assert.False(result.IsEnabled);
        Assert.Equal(result.MonitoredServerId, await Scalar<int>("SELECT Id FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.Equal(WatcherLogin.DefaultName, await Scalar<string>("SELECT DbPrincipal FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.Equal("Anzeige", await Scalar<string>("SELECT DisplayName FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.Equal("1.0.0", await Scalar<string>("SELECT WatcherVersion FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.NotEqual(DBNull.Value, await Scalar<object>("SELECT LastHeartbeatOn FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
    }

    [Fact]
    public async Task Register_ZweimalGleicheInstanceId_Idempotent_EineZeile_AdminFelderBleiben()
    {
        var identity = NewIdentity();
        var first = await _sut.RegisterAsync(identity, CancellationToken.None);
        await Admin("UPDATE dbo.MonitoredServers SET DisplayName = N'Admin-Name', IsEnabled = 1 WHERE InstanceId = @i", identity.InstanceId);

        var second = await _sut.RegisterAsync(identity with { }, CancellationToken.None);

        Assert.Equal(first.MonitoredServerId, second.MonitoredServerId);
        Assert.True(second.IsEnabled);
        Assert.Equal(1, await Scalar<int>("SELECT COUNT(*) FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.Equal("Admin-Name", await Scalar<string>("SELECT DisplayName FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
    }

    [Fact]
    public async Task Register_UmbenennungDurchWatcher_Fehler50009_ZeileUnveraendert()
    {
        var id = Guid.NewGuid();
        var oldName = $"ALT{Guid.NewGuid():N}"[..20];
        await _sut.RegisterAsync(NewIdentity(id, oldName), CancellationToken.None);
        await Admin("UPDATE dbo.MonitoredServers SET IsEnabled = 1 WHERE InstanceId = @i", id);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            _sut.RegisterAsync(NewIdentity(id, $"NEU{Guid.NewGuid():N}"[..20]), CancellationToken.None));

        Assert.Equal(50009, ex.Number);
        Assert.Equal(oldName, await Scalar<string>("SELECT MachineName FROM dbo.MonitoredServers WHERE InstanceId = @i", id));
        Assert.Equal(1, await Scalar<int>("SELECT CONVERT(INT, IsEnabled) FROM dbo.MonitoredServers WHERE InstanceId = @i", id));
    }

    [Fact]
    public async Task Register_Fehler50009_LogBeschreibungNenntNummerProzedurUndHinweis()
    {
        var id = Guid.NewGuid();
        await _sut.RegisterAsync(NewIdentity(id, $"ALT{Guid.NewGuid():N}"[..20]), CancellationToken.None);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            _sut.RegisterAsync(NewIdentity(id, $"NEU{Guid.NewGuid():N}"[..20]), CancellationToken.None));
        var text = SmbFileAuditMonitor.Shared.Data.SqlErrorDescription.Describe(ex);

        Assert.Contains("SQL-Fehler 50009", text, StringComparison.Ordinal);
        Assert.Contains($"Status {ex.State}", text, StringComparison.Ordinal);
        Assert.Contains($"Klasse {ex.Class}", text, StringComparison.Ordinal);
        Assert.Contains("usp_Watcher_Register", text, StringComparison.Ordinal);
        Assert.Contains(SmbFileAuditMonitor.Shared.Data.SqlErrorDescription.Hint(50009)!, text, StringComparison.Ordinal);
        Assert.DoesNotContain(ex.Message, text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AdminRename_BenenntServerUm_Auditiert_UndLedgerPrueftGegenNeuenNamen()
    {
        var identity = NewIdentity();
        var registration = await _sut.RegisterAsync(identity, CancellationToken.None);
        await Admin("UPDATE dbo.MonitoredServers SET IsEnabled = 1 WHERE InstanceId = @i", identity.InstanceId);
        var newName = $"REN{Guid.NewGuid():N}"[..20];

        await db.ScalarAsync<int>("EXEC dbo.usp_Admin_RenameServer @MonitoredServerId = @id, @MachineName = @m; SELECT 0",
            ("@id", registration.MonitoredServerId), ("@m", newName));

        Assert.Equal(newName, await Scalar<string>("SELECT MachineName FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.Equal(1, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.AppAuditLog WHERE Action = N'ServerRenamed' AND ResourceId = @id",
            ("@id", registration.MonitoredServerId.ToString(System.Globalization.CultureInfo.InvariantCulture))));

        // Watcher mit neuem Namen registriert sich unverändert weiter, der alte Name wird jetzt abgewiesen
        await _sut.RegisterAsync(NewIdentity(identity.InstanceId, newName), CancellationToken.None);
        var ex = await Assert.ThrowsAsync<SqlException>(() => _sut.RegisterAsync(identity, CancellationToken.None));
        Assert.Equal(50009, ex.Number);
    }

    [Fact]
    public async Task Register_UmbenennungAufNamenEinerAnderenInstanz_WirftUndAendertNichts()
    {
        var other = NewIdentity();
        await _sut.RegisterAsync(other, CancellationToken.None);
        var mine = NewIdentity(machine: "MEIN" + Guid.NewGuid().ToString("N")[..10]);
        await _sut.RegisterAsync(mine, CancellationToken.None);

        await Assert.ThrowsAsync<SqlException>(() =>
            _sut.RegisterAsync(NewIdentity(mine.InstanceId, other.MachineName), CancellationToken.None));

        Assert.Equal(mine.MachineName, await Scalar<string>("SELECT MachineName FROM dbo.MonitoredServers WHERE InstanceId = @i", mine.InstanceId));
        Assert.Equal(other.MachineName, await Scalar<string>("SELECT MachineName FROM dbo.MonitoredServers WHERE InstanceId = @i", other.InstanceId));
    }

    [Fact]
    public async Task Register_MachineNameEinesAnderenLogins_WirftUndAendertNichts()
    {
        var owner = NewIdentity();
        await _sut.RegisterAsync(owner, CancellationToken.None);

        var squatter = NewIdentity(machine: owner.MachineName);
        var ex = await Assert.ThrowsAsync<SqlException>(() => _other.RegisterAsync(squatter, CancellationToken.None));

        Assert.Equal(50001, ex.Number);
        Assert.Equal(owner.InstanceId, await Scalar<Guid>("SELECT InstanceId FROM dbo.MonitoredServers WHERE MachineName = @m", owner.MachineName));
        Assert.Equal(WatcherLogin.DefaultName, await Scalar<string>("SELECT DbPrincipal FROM dbo.MonitoredServers WHERE InstanceId = @i", owner.InstanceId));
    }

    private Task<int> Prepare(string machine, Guid instance, string? expected) => db.ScalarAsync<int>("""
        INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, ExpectedDbPrincipal)
        OUTPUT inserted.Id VALUES (@m, @i, N'Vorbereitet', 1, SYSUTCDATETIME(), @e)
        """, ("@m", machine), ("@i", instance), ("@e", expected!));

    [Fact]
    public async Task Register_VorbereiteteZeileMitErwartetemLogin_WirdUebernommen_IsEnabledBleibt()
    {
        var machine = $"VOR{Guid.NewGuid():N}"[..20];
        var prepared = await Prepare(machine, Guid.NewGuid(), WatcherLogin.DefaultName);
        var identity = NewIdentity(machine: machine, display: "Selbstname");

        var result = await _sut.RegisterAsync(identity, CancellationToken.None);

        Assert.Equal(prepared, result.MonitoredServerId);
        Assert.True(result.IsEnabled);
        Assert.Equal(identity.InstanceId, await Scalar<Guid>("SELECT InstanceId FROM dbo.MonitoredServers WHERE MachineName = @m", machine));
        Assert.Equal(WatcherLogin.DefaultName, await Scalar<string>("SELECT DbPrincipal FROM dbo.MonitoredServers WHERE MachineName = @m", machine));
        Assert.Equal("Vorbereitet", await Scalar<string>("SELECT DisplayName FROM dbo.MonitoredServers WHERE MachineName = @m", machine));
    }

    [Theory]
    [InlineData(null)]                          // Altzeile ohne Vorbereitung: nur der Admin bindet
    [InlineData(WatcherLogin.OtherName)]        // für einen anderen Login vorbereitet
    public async Task Register_UngebundeneZeileOhneErwartetenLogin_Fehler50007_ZeileUnveraendert(string? expected)
    {
        var machine = $"UNB{Guid.NewGuid():N}"[..20];
        var placeholder = Guid.NewGuid();
        await Prepare(machine, placeholder, expected);

        var byMachine = await Assert.ThrowsAsync<SqlException>(() => _sut.RegisterAsync(NewIdentity(machine: machine), CancellationToken.None));
        var byInstance = await Assert.ThrowsAsync<SqlException>(() => _sut.RegisterAsync(NewIdentity(placeholder, machine), CancellationToken.None));

        Assert.Equal(50007, byMachine.Number);
        Assert.Equal(50007, byInstance.Number);
        Assert.Equal(placeholder, await Scalar<Guid>("SELECT InstanceId FROM dbo.MonitoredServers WHERE MachineName = @m", machine));
        Assert.Equal(DBNull.Value, await Scalar<object>("SELECT DbPrincipal FROM dbo.MonitoredServers WHERE MachineName = @m", machine));
    }

    [Fact]
    public async Task AdminBind_BindetBestehendeZeile_UndWatcherKannDanachRegistrieren()
    {
        var machine = $"ALT{Guid.NewGuid():N}"[..20];
        var id = await Prepare(machine, Guid.NewGuid(), null);

        await db.ScalarAsync<int>("EXEC dbo.usp_Admin_BindServerPrincipal @MonitoredServerId = @id, @DbPrincipal = @p; SELECT 0",
            ("@id", id), ("@p", WatcherLogin.DefaultName));

        var result = await _sut.RegisterAsync(NewIdentity(machine: machine), CancellationToken.None);
        Assert.Equal(id, result.MonitoredServerId);
        Assert.Equal(1, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.AppAuditLog WHERE Action = N'ServerPrincipalBound' AND ResourceId = @id", ("@id", id.ToString(System.Globalization.CultureInfo.InvariantCulture))));
    }

    [Fact]
    public async Task FremderLogin_KannEineBekannteInstanceIdNichtVerwenden()
    {
        var mine = NewIdentity();
        var registration = await _sut.RegisterAsync(mine, CancellationToken.None);
        var shareId = await db.ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn)
            OUTPUT inserted.Id VALUES ({registration.MonitoredServerId}, N'\\X\Eigen', N'D:\Eigen', N'Eigen', SYSUTCDATETIME())
            """);
        await Admin("UPDATE dbo.MonitoredServers SET LastHeartbeatOn = '2000-01-01', WatcherVersion = N'alt' WHERE InstanceId = @i", mine.InstanceId);

        await Assert.ThrowsAsync<SqlException>(() => _other.HeartbeatAsync(mine.InstanceId, "9.9.9", "6.6.6.6", null, CancellationToken.None));
        await Assert.ThrowsAsync<SqlException>(() => _other.SetShareLocalPathAsync(mine.InstanceId, shareId, @"X:\Hijack", CancellationToken.None));
        await Assert.ThrowsAsync<SqlException>(() => _other.LoadSharesAsync(mine.InstanceId, CancellationToken.None));
        var ex = await Assert.ThrowsAsync<SqlException>(() => _other.RegisterAsync(mine, CancellationToken.None));

        Assert.Equal(50004, ex.Number);
        Assert.Equal(new DateTime(2000, 1, 1), await Scalar<DateTime>("SELECT LastHeartbeatOn FROM dbo.MonitoredServers WHERE InstanceId = @i", mine.InstanceId));
        Assert.Equal("alt", await Scalar<string>("SELECT WatcherVersion FROM dbo.MonitoredServers WHERE InstanceId = @i", mine.InstanceId));
        Assert.Equal(WatcherLogin.DefaultName, await Scalar<string>("SELECT DbPrincipal FROM dbo.MonitoredServers WHERE InstanceId = @i", mine.InstanceId));
        Assert.Equal(@"D:\Eigen", await db.ScalarAsync<string>("SELECT LocalPath FROM dbo.MonitoredShares WHERE Id = @s", ("@s", shareId)));
    }

    [Fact]
    public async Task Heartbeat_AktualisiertHeartbeatVersionIpUndScrub_NurBeiWert()
    {
        var identity = NewIdentity();
        await _sut.RegisterAsync(identity, CancellationToken.None);
        await Admin("UPDATE dbo.MonitoredServers SET LastHeartbeatOn = '2000-01-01', IsEnabled = 1 WHERE InstanceId = @i", identity.InstanceId);
        var scrub = new DateTime(2026, 2, 3, 4, 5, 6, DateTimeKind.Utc);

        var enabled = await _sut.HeartbeatAsync(identity.InstanceId, "2.0.0", "10.9.9.9", scrub, CancellationToken.None);
        await _sut.HeartbeatAsync(identity.InstanceId, "2.0.0", "10.9.9.9", null, CancellationToken.None);

        Assert.True(enabled);
        Assert.True(await Scalar<DateTime>("SELECT LastHeartbeatOn FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId) > new DateTime(2020, 1, 1));
        Assert.Equal("2.0.0", await Scalar<string>("SELECT WatcherVersion FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.Equal("10.9.9.9", await Scalar<string>("SELECT IpAddress FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
        Assert.Equal(scrub, await Scalar<DateTime>("SELECT LastScrubOn FROM dbo.MonitoredServers WHERE InstanceId = @i", identity.InstanceId));
    }

    [Fact]
    public async Task Heartbeat_AendertNurDieEigeneZeile()
    {
        var a = NewIdentity();
        var b = NewIdentity();
        await _sut.RegisterAsync(a, CancellationToken.None);
        await _sut.RegisterAsync(b, CancellationToken.None);
        await Admin("UPDATE dbo.MonitoredServers SET LastHeartbeatOn = '2000-01-01', WatcherVersion = N'alt' WHERE InstanceId = @i", b.InstanceId);

        await _sut.HeartbeatAsync(a.InstanceId, "9.9.9", null, null, CancellationToken.None);

        Assert.Equal(new DateTime(2000, 1, 1), await Scalar<DateTime>("SELECT LastHeartbeatOn FROM dbo.MonitoredServers WHERE InstanceId = @i", b.InstanceId));
        Assert.Equal("alt", await Scalar<string>("SELECT WatcherVersion FROM dbo.MonitoredServers WHERE InstanceId = @i", b.InstanceId));
    }

    [Fact]
    public async Task Heartbeat_NochNichtFreigegebenerServer_MeldetFalse_BisAdminFreigibt()
    {
        var identity = NewIdentity();
        await _sut.RegisterAsync(identity, CancellationToken.None);

        Assert.False(await _sut.HeartbeatAsync(identity.InstanceId, null, null, null, CancellationToken.None));

        await Admin("UPDATE dbo.MonitoredServers SET IsEnabled = 1 WHERE InstanceId = @i", identity.InstanceId);
        Assert.True(await _sut.HeartbeatAsync(identity.InstanceId, null, null, null, CancellationToken.None));
    }

    [Fact]
    public async Task Heartbeat_UnbekannteInstanz_Wirft() =>
        await Assert.ThrowsAsync<SqlException>(() =>
            _sut.HeartbeatAsync(Guid.NewGuid(), null, null, null, CancellationToken.None));

    [Fact]
    public async Task ShareConfig_Unresolved_Setzen_UndWiederAufloesen()
    {
        var identity = NewIdentity();
        var server = await _sut.RegisterAsync(identity, CancellationToken.None);
        var shareId = await db.ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, DisplayName, CreatedOn)
            OUTPUT inserted.Id VALUES ({server.MonitoredServerId}, N'\\X\Y', N'Y', SYSUTCDATETIME())
            """);

        await _sut.SetShareLocalPathAsync(identity.InstanceId, shareId, null, CancellationToken.None);
        var unresolved = Assert.Single(await _sut.LoadSharesAsync(identity.InstanceId, CancellationToken.None));
        Assert.True(unresolved.Unresolved);
        Assert.Null(unresolved.LocalPath);

        await _sut.SetShareLocalPathAsync(identity.InstanceId, shareId, @"D:\Y", CancellationToken.None);
        var resolved = Assert.Single(await _sut.LoadSharesAsync(identity.InstanceId, CancellationToken.None));
        Assert.False(resolved.Unresolved);
        Assert.Equal(@"D:\Y", resolved.LocalPath);
    }

    [Fact]
    public async Task SetShareLocalPath_FreigabeEinesAnderenServers_WirftUndAendertNichts()
    {
        var mine = NewIdentity();
        await _sut.RegisterAsync(mine, CancellationToken.None);

        await Assert.ThrowsAsync<SqlException>(() =>
            _sut.SetShareLocalPathAsync(mine.InstanceId, db.ShareId, @"X:\Hijack", CancellationToken.None));

        Assert.Equal(@"D:\Shares\Finance", await db.ScalarAsync<string>("SELECT LocalPath FROM dbo.MonitoredShares WHERE Id = @s", ("@s", db.ShareId)));
    }

    [Fact]
    public async Task LoadShares_LiefertNurDieDesEigenenServers()
    {
        var a = NewIdentity();
        var b = NewIdentity();
        var serverA = await _sut.RegisterAsync(a, CancellationToken.None);
        var serverB = await _sut.RegisterAsync(b, CancellationToken.None);
        await db.ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, DisplayName, CreatedOn) VALUES
              ({serverA.MonitoredServerId}, N'\\A\Eigen', N'Eigen', SYSUTCDATETIME()),
              ({serverB.MonitoredServerId}, N'\\B\Fremd', N'Fremd', SYSUTCDATETIME()); SELECT 0
            """);

        var shares = await _sut.LoadSharesAsync(a.InstanceId, CancellationToken.None);

        Assert.Equal(@"\\A\Eigen", Assert.Single(shares).UncPath);
    }

    [Fact]
    public async Task ServerClock_LiefertNaheDerLokalenUtcZeit()
    {
        var sqlNow = await _sut.GetUtcNowAsync(CancellationToken.None);

        Assert.True((DateTime.UtcNow - sqlNow).Duration() < TimeSpan.FromMinutes(1));
    }
}
