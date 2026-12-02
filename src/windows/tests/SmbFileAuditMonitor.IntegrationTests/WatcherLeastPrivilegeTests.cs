using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Beleg für die Least-Privilege-Kriterien aus Issue #17: <c>role_watcher</c> darf weder direkt in
/// <c>MonitoredServers</c>/<c>DataSubjects</c> schreiben noch fremde Zeilen ändern; Zugriff nur über benannte Prozeduren.
/// </summary>
[Collection(SqlCollection.Name)]
public class WatcherLeastPrivilegeTests(SqlServerFixture db) : IAsyncLifetime
{
    private const int PermissionDenied = 229;
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);

    private string _watcher = string.Empty;

    public async Task InitializeAsync() => _watcher = await WatcherLogin.EnsureAsync(db.ConnectionString);

    public Task DisposeAsync() => Task.CompletedTask;

    private async Task<int> ExecAsync(string sql, params (string Name, object Value)[] parameters)
    {
        await using var connection = new SqlConnection(_watcher);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);
        foreach (var (name, value) in parameters)
            cmd.Parameters.AddWithValue(name, value);
        return await cmd.ExecuteNonQueryAsync();
    }

    [Theory]
    [InlineData("UPDATE dbo.MonitoredServers SET DisplayName = N'x'")]
    [InlineData("UPDATE dbo.MonitoredServers SET IsEnabled = 0 WHERE Id = 1")]
    [InlineData("DELETE FROM dbo.MonitoredServers")]
    [InlineData("INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, RegisteredOn) VALUES (N'x', NEWID(), N'x', SYSUTCDATETIME())")]
    [InlineData("UPDATE dbo.DataSubjects SET LastSeen = SYSUTCDATETIME()")]
    [InlineData("UPDATE dbo.DataSubjects SET UserName = NULL")]
    [InlineData("INSERT INTO dbo.DataSubjects (SubjectKey, FirstSeen, LastSeen) VALUES (N'direkt', SYSUTCDATETIME(), SYSUTCDATETIME())")]
    [InlineData("DELETE FROM dbo.DataSubjects")]
    [InlineData("SELECT TOP 1 UserName FROM dbo.DataSubjects")]
    [InlineData("EXEC dbo.usp_Admin_BindServerPrincipal @MonitoredServerId = 1, @DbPrincipal = N'x'")]
    [InlineData("EXEC dbo.usp_Admin_RenameServer @MonitoredServerId = 1, @MachineName = N'x'")]
    [InlineData("SELECT TOP 1 Id FROM dbo.FileAuditEvents")]
    [InlineData("INSERT INTO dbo.EventLogScrubRecords (MonitoredServerId, ScrubTimestamp, EventsProcessed, EventsScrubbed, TriggerType, DurationMs) VALUES (1, SYSUTCDATETIME(), 0, 0, N'Scheduled', 0)")]
    [InlineData("SELECT TOP 1 Id FROM dbo.EventLogScrubRecords")]
    [InlineData("INSERT INTO dbo.FileAuditEvents (FilePath, Action, SubjectId, Timestamp, MachineName, MonitoredShareId, MonitoredServerId, AttributionState, CorrelationConfidence, EventKey) VALUES (N'x', N'Create', 1, SYSUTCDATETIME(), N'x', 1, 1, N'x', 0, N'direkt')")]
    [InlineData("SELECT InstanceId FROM dbo.MonitoredServers")]
    [InlineData("SELECT TOP 1 Id FROM dbo.MonitoredServers")]
    [InlineData("SELECT TOP 1 UncPath FROM dbo.MonitoredShares")]
    [InlineData("UPDATE dbo.MonitoredShares SET LocalPath = N'X:\\'")]
    [InlineData("DELETE FROM dbo.MonitoredShares")]
    [InlineData("INSERT INTO dbo.ReconciliationScanRecords (MonitoredServerId, MonitoredShareId, StartedOn, ScanType, Status) VALUES (1, 1, SYSUTCDATETIME(), N'Startup', N'Completed')")]
    [InlineData("SELECT TOP 1 SettingKey FROM dbo.AppSettings")]
    [InlineData("UPDATE dbo.AppSettings SET SettingValue = N'1'")]
    [InlineData("EXEC dbo.usp_PurgeOldScores")]
    [InlineData("EXEC dbo.usp_MarkExpiredSubjectsShredEligible")]
    public async Task DirekteZugriffe_UndFremdeProzeduren_SindVerweigert(string sql)
    {
        var ex = await Assert.ThrowsAsync<SqlException>(() => ExecAsync(sql));

        Assert.Equal(PermissionDenied, ex.Number);
    }

    [Fact]
    public async Task Rechte_SindAufBenannteProzedurenBeschraenkt()
    {
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo', N'SCHEMA', N'EXECUTE')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.MonitoredServers', N'OBJECT', N'UPDATE')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.MonitoredServers', N'OBJECT', N'SELECT')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.MonitoredServers', N'OBJECT', N'SELECT', N'InstanceId', N'COLUMN')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.MonitoredShares', N'OBJECT', N'SELECT')"));
        foreach (var right in new[] { "SELECT", "INSERT", "UPDATE", "DELETE" })
            Assert.Equal(0, await ScalarAsync<int>($"SELECT HAS_PERMS_BY_NAME(N'dbo.FileAuditEvents', N'OBJECT', N'{right}')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.fn_Watcher_MayWriteServer', N'OBJECT', N'EXECUTE')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.DataSubjects', N'OBJECT', N'UPDATE')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.DataSubjects', N'OBJECT', N'INSERT')"));
        Assert.Equal(0, await ScalarAsync<int>("SELECT HAS_PERMS_BY_NAME(N'dbo.DeadLetterEvents', N'OBJECT', N'INSERT')"));

        var executable = await SqlScript.QueryListAsync(_watcher, """
            SELECT o.name FROM sys.objects o
            WHERE o.type = 'P' AND o.is_ms_shipped = 0
              AND HAS_PERMS_BY_NAME(CONCAT(N'dbo.', o.name), N'OBJECT', N'EXECUTE') = 1
            ORDER BY o.name
            """);
        Assert.Equal(
        [
            "usp_Watcher_ConfirmEventKeys", "usp_Watcher_FindDataSubjectId", "usp_Watcher_GetMyConfig", "usp_Watcher_GetSettings",
            "usp_Watcher_Heartbeat",
            "usp_Watcher_InsertAuditEvents", "usp_Watcher_RecordAuditConfigCheck", "usp_Watcher_RecordReconciliationScan",
            "usp_Watcher_RecordScrub", "usp_Watcher_Register",
            "usp_Watcher_SetShareLocalPath", "usp_Watcher_UpsertDataSubject", "usp_Watcher_WriteDeadLetter",
        ], executable);
    }

    [Fact]
    public async Task SubjektUpsert_GeschreddertesUndGesperrtesSubjekt_BleibenUnveraendert()
    {
        var sut = new SqlDataSubjectStore(_watcher);
        var erased = Guid.NewGuid().ToString("N");
        var held = Guid.NewGuid().ToString("N");
        var erasedId = await sut.UpsertAsync(erased, new SubjectIdentity("S-1-1", @"LAB\erased"), T0, CancellationToken.None);
        var heldId = await sut.UpsertAsync(held, new SubjectIdentity("S-1-2", @"LAB\held"), T0, CancellationToken.None);
        await db.ScalarAsync<int>(
            "UPDATE dbo.DataSubjects SET UserName = NULL, Sid = NULL, ErasedOn = SYSUTCDATETIME() WHERE Id = @id; SELECT 0", ("@id", erasedId));
        await db.ScalarAsync<int>("UPDATE dbo.DataSubjects SET LegalHold = 1 WHERE Id = @id; SELECT 0", ("@id", heldId));

        Assert.Equal(erasedId, await sut.UpsertAsync(erased, new SubjectIdentity("S-1-9", @"LAB\neu"), T0.AddDays(5), CancellationToken.None));
        Assert.Equal(heldId, await sut.UpsertAsync(held, new SubjectIdentity("S-1-9", @"LAB\neu"), T0.AddDays(5), CancellationToken.None));

        Assert.Equal(DBNull.Value, await db.ScalarAsync<object>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", erasedId)));
        Assert.Equal(T0, await db.ScalarAsync<DateTime>("SELECT LastSeen FROM dbo.DataSubjects WHERE Id = @id", ("@id", erasedId)));
        Assert.Equal(@"LAB\held", await db.ScalarAsync<string>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", heldId)));
        Assert.Equal(T0, await db.ScalarAsync<DateTime>("SELECT LastSeen FROM dbo.DataSubjects WHERE Id = @id", ("@id", heldId)));
    }

    [Theory]
    [InlineData("UNKNOWN")]
    [InlineData("SYSTEM")]
    public async Task SubjektUpsert_ReservierteSubjekte_WerdenNichtUeberschrieben(string key)
    {
        var sut = new SqlDataSubjectStore(_watcher);

        await sut.UpsertAsync(key, new SubjectIdentity("S-1-9", @"LAB\boese"), T0.AddYears(5), CancellationToken.None);

        Assert.Equal(key, await db.ScalarAsync<string>("SELECT UserName FROM dbo.DataSubjects WHERE SubjectKey = @k", ("@k", key)));
    }

    [Fact]
    public async Task SubjektStore_FindId_FunktioniertOhneSelectRecht()
    {
        var sut = new SqlDataSubjectStore(_watcher);

        Assert.NotNull(await sut.FindIdAsync("UNKNOWN", CancellationToken.None));
        Assert.Null(await sut.FindIdAsync(Guid.NewGuid().ToString("N"), CancellationToken.None));
    }

    [Fact]
    public async Task SubjektUpsert_GefaelschteSidZuBestehendemSchluessel_LaesstZeileUnveraendert_UndProtokolliert()
    {
        var sut = new SqlDataSubjectStore(_watcher);
        var key = Guid.NewGuid().ToString("N");
        var id = await sut.UpsertAsync(key, new SubjectIdentity("S-1-5-21-1", @"LAB\echt"), T0, CancellationToken.None);

        await Assert.ThrowsAsync<SubjectIdentityConflictException>(() =>
            sut.UpsertAsync(key, new SubjectIdentity("S-1-5-21-666", @"LAB\gefaelscht"), T0.AddDays(2), CancellationToken.None));

        Assert.Equal("S-1-5-21-1", await db.ScalarAsync<string>("SELECT Sid FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(@"LAB\echt", await db.ScalarAsync<string>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(T0, await db.ScalarAsync<DateTime>("SELECT LastSeen FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(1, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.AppAuditLog WHERE Action = N'SubjectSidMismatch' AND ResourceId = @k AND Result = N'Denied'", ("@k", key)));
        // Keine Klaridentität im Protokoll (DSGVO)
        Assert.Equal(0, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.AppAuditLog WHERE ResourceId = @k AND (Detail LIKE N'%gefaelscht%' OR Detail LIKE N'%S-1-5-21%' OR ErrorReason LIKE N'%echt%')", ("@k", key)));
    }

    [Fact]
    public async Task SubjektUpsert_GleicheSid_AendertUserName_FehlendeSid_WirdGesetzt_DanachFest()
    {
        var sut = new SqlDataSubjectStore(_watcher);
        var key = Guid.NewGuid().ToString("N");
        var id = await sut.UpsertAsync(key, new SubjectIdentity("S-1-5-21-7", @"LAB\alt"), T0, CancellationToken.None);

        await sut.UpsertAsync(key, new SubjectIdentity("S-1-5-21-7", @"LAB\neu"), T0.AddHours(1), CancellationToken.None);
        Assert.Equal(@"LAB\neu", await db.ScalarAsync<string>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));

        await db.ScalarAsync<int>("UPDATE dbo.DataSubjects SET Sid = NULL WHERE Id = @id; SELECT 0", ("@id", id));
        await sut.UpsertAsync(key, new SubjectIdentity("S-1-5-21-8", @"LAB\neu"), T0.AddHours(2), CancellationToken.None);
        Assert.Equal("S-1-5-21-8", await db.ScalarAsync<string>("SELECT Sid FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));

        await Assert.ThrowsAsync<SubjectIdentityConflictException>(() =>
            sut.UpsertAsync(key, new SubjectIdentity("S-1-5-21-9", @"LAB\neu"), T0.AddHours(3), CancellationToken.None));
        Assert.Equal("S-1-5-21-8", await db.ScalarAsync<string>("SELECT Sid FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
    }

    // --- Ledger-Insert nur für aktivierte, an den Login gebundene Server ---

    // Ereignis für den Server mit passender eigener Freigabe und Maschinenname (wie der Watcher es schreibt)
    private async Task<LedgerAuditEvent> LedgerEventAsync(int serverId, int? shareId = null, string? machine = null)
    {
        var serverMachine = await db.ScalarAsync<string>("SELECT MachineName FROM dbo.MonitoredServers WHERE Id = @s", ("@s", serverId));
        shareId ??= await db.ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn)
            OUTPUT inserted.Id VALUES ({serverId}, N'\\X\L{Guid.NewGuid():N}', N'D:\\Ledger', N'Ledger', SYSUTCDATETIME())
            """);
        return new LedgerAuditEvent(
            EventKey: Guid.NewGuid().ToString("N"),
            MachineName: machine ?? serverMachine,
            MonitoredServerId: serverId,
            MonitoredShareId: shareId.Value,
            FilePath: @"D:\Shares\Finance\a.xlsx",
            PathTruncated: false,
            OldFilePath: null,
            Action: "Create",
            SubjectId: await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = N'UNKNOWN'"),
            Timestamp: T0,
            AttributionState: "Unattributed",
            CorrelationConfidence: 0,
            CorrelationAmbiguity: null,
            ClientIpAddress: null);
    }

    private Task<int> NewServerAsync(bool enabled, string? principal) => db.ScalarAsync<int>(
        """
        INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, DbPrincipal)
        OUTPUT inserted.Id VALUES (CONVERT(NVARCHAR(36), NEWID()), NEWID(), N'x', @e, SYSUTCDATETIME(), @p)
        """, ("@e", enabled), ("@p", principal!));

    [Theory]
    [InlineData(false, "sa")]                 // deaktiviert
    [InlineData(true, "anderer_login")]       // an fremden Login gebunden
    [InlineData(true, null)]                  // noch nicht gebunden
    public async Task Ledger_ServerNichtFreigegebenOderFremd_WirdMitFehler50005AbgewiesenUndNichtGeschrieben(bool enabled, string? principal)
    {
        var serverId = await NewServerAsync(enabled, principal);
        var e = await LedgerEventAsync(serverId);

        var ex = await Assert.ThrowsAsync<SqlException>(() => new SqlAuditEventWriter(db.ConnectionString).WriteBatchAsync([e], CancellationToken.None));

        Assert.Equal(50005, ex.Number);
        Assert.False(SqlTransientErrors.IsTransient(ex));
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
    }

    [Fact]
    public async Task Ledger_FreigabeEinesAnderenServers_Fehler50005()
    {
        var serverId = await NewServerAsync(enabled: true, principal: "sa");
        var e = await LedgerEventAsync(serverId, shareId: db.ShareId); // Freigabe gehört zum Fixture-Server

        var ex = await Assert.ThrowsAsync<SqlException>(() => new SqlAuditEventWriter(db.ConnectionString).WriteBatchAsync([e], CancellationToken.None));

        Assert.Equal(50005, ex.Number);
    }

    [Fact]
    public async Task Ledger_FalscherMaschinenname_Fehler50005()
    {
        var serverId = await NewServerAsync(enabled: true, principal: "sa");
        var e = await LedgerEventAsync(serverId, machine: "ANDERER-RECHNER");

        var ex = await Assert.ThrowsAsync<SqlException>(() => new SqlAuditEventWriter(db.ConnectionString).WriteBatchAsync([e], CancellationToken.None));

        Assert.Equal(50005, ex.Number);
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
    }

    [Fact]
    public async Task Ledger_FreigegebenerEigenerServer_WirdGeschrieben()
    {
        var serverId = await NewServerAsync(enabled: true, principal: "sa");
        var e = await LedgerEventAsync(serverId);

        Assert.Equal(1, await new SqlAuditEventWriter(db.ConnectionString).WriteBatchAsync([e], CancellationToken.None));
    }

    [Fact]
    public async Task Ledger_ErstNachAdminFreigabe_WirdGeschrieben()
    {
        var serverId = await NewServerAsync(enabled: false, principal: "sa");
        var e = await LedgerEventAsync(serverId);
        var writer = new SqlAuditEventWriter(db.ConnectionString);

        var ex = await Assert.ThrowsAsync<SqlException>(() => writer.WriteBatchAsync([e], CancellationToken.None));
        Assert.Equal(50005, ex.Number);

        await db.ScalarAsync<int>("UPDATE dbo.MonitoredServers SET IsEnabled = 1 WHERE Id = @id; SELECT 0", ("@id", serverId));
        Assert.Equal(1, await writer.WriteBatchAsync([e], CancellationToken.None));
    }

    // --- Ledger-Insert unter dem echten role_watcher-Login (nur über usp_Watcher_InsertAuditEvents) ---

    private async Task<int> RegisterEnabledAsync(string watcherConnection, bool enabled)
    {
        var identity = new WatcherIdentity(Guid.NewGuid(), $"W{Guid.NewGuid():N}"[..20], null, null, null);
        var registration = await new SqlWatcherRegistry(watcherConnection).RegisterAsync(identity, CancellationToken.None);
        if (enabled)
            await db.ScalarAsync<int>("UPDATE dbo.MonitoredServers SET IsEnabled = 1 WHERE Id = @id; SELECT 0", ("@id", registration.MonitoredServerId));
        return registration.MonitoredServerId;
    }

    [Fact]
    public async Task Ledger_WatcherLogin_SchreibtFuerGebundenenAktiviertenServer_UndDedupliziert()
    {
        var serverId = await RegisterEnabledAsync(_watcher, enabled: true);
        var writer = new SqlAuditEventWriter(_watcher);
        var a = await LedgerEventAsync(serverId);
        var b = await LedgerEventAsync(serverId);

        Assert.Equal(2, await writer.WriteBatchAsync([a, b, a with { }], CancellationToken.None));
        Assert.Equal(0, await writer.WriteBatchAsync([a, b], CancellationToken.None));
        Assert.Equal(1, await writer.WriteBatchAsync([a, await LedgerEventAsync(serverId)], CancellationToken.None));
    }

    [Fact]
    public async Task Ledger_WatcherLogin_DeaktivierterServer_Fehler50005()
    {
        var serverId = await RegisterEnabledAsync(_watcher, enabled: false);
        var e = await LedgerEventAsync(serverId);

        var ex = await Assert.ThrowsAsync<SqlException>(() => new SqlAuditEventWriter(_watcher).WriteBatchAsync([e], CancellationToken.None));

        Assert.Equal(50005, ex.Number);
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
    }

    [Fact]
    public async Task Ledger_WatcherLogin_ServerEinesAnderenLogins_Fehler50005_AuchImGemischtenBatch()
    {
        var otherConnection = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.OtherName);
        var foreignServer = await RegisterEnabledAsync(otherConnection, enabled: true);
        var ownServer = await RegisterEnabledAsync(_watcher, enabled: true);
        var own = await LedgerEventAsync(ownServer);
        var foreign = await LedgerEventAsync(foreignServer);
        var writer = new SqlAuditEventWriter(_watcher);

        var ex = await Assert.ThrowsAsync<SqlException>(() => writer.WriteBatchAsync([own, foreign], CancellationToken.None));

        Assert.Equal(50005, ex.Number);
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey IN (@a, @b)", ("@a", own.EventKey), ("@b", foreign.EventKey)));
    }

    [Fact]
    public async Task Ledger_EventKeyBereitsVonAnderemServerBelegt_Fehler50010_NichtsGeschrieben_Auditiert()
    {
        var otherConnection = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.OtherName);
        var serverA = await RegisterEnabledAsync(_watcher, enabled: true);
        var serverB = await RegisterEnabledAsync(otherConnection, enabled: true);
        var writerA = new SqlAuditEventWriter(_watcher);
        var writerB = new SqlAuditEventWriter(otherConnection);
        var victim = await LedgerEventAsync(serverB);
        Assert.Equal(1, await writerB.WriteBatchAsync([victim], CancellationToken.None));

        // A versucht, mit dem Schlüssel von B (plus einem eigenen Ereignis) zu schreiben
        var spoofed = (await LedgerEventAsync(serverA)) with { EventKey = victim.EventKey };
        var own = await LedgerEventAsync(serverA);
        var ex = await Assert.ThrowsAsync<SqlException>(() => writerA.WriteBatchAsync([own, spoofed], CancellationToken.None));

        Assert.Equal(50010, ex.Number);
        Assert.False(SqlTransientErrors.IsTransient(ex));
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", own.EventKey)));
        Assert.Equal(serverB, await db.ScalarAsync<int>("SELECT MonitoredServerId FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", victim.EventKey)));
        Assert.Equal(1, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.AppAuditLog WHERE Action = N'EventKeyCollision' AND ResourceId = @s AND Detail LIKE @d",
            ("@s", serverA.ToString(System.Globalization.CultureInfo.InvariantCulture)), ("@d", $"%{serverB}%")));

        // Derselbe Server darf seinen eigenen Schlüssel erneut senden (stilles Überspringen)
        Assert.Equal(0, await writerB.WriteBatchAsync([victim], CancellationToken.None));
    }

    [Fact]
    public async Task Ledger_WatcherLogin_BatchIstAtomar_FehlerSchreibtNichts()
    {
        var serverId = await RegisterEnabledAsync(_watcher, enabled: true);
        var good = await LedgerEventAsync(serverId);
        var bad = good with { EventKey = Guid.NewGuid().ToString("N"), SubjectId = long.MaxValue }; // FK-Verletzung

        await Assert.ThrowsAsync<SqlException>(() => new SqlAuditEventWriter(_watcher).WriteBatchAsync([good, bad], CancellationToken.None));

        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", good.EventKey)));
    }

    [Fact]
    public async Task DeadLetter_WatcherLogin_KannSchreiben()
    {
        var serverId = await RegisterEnabledAsync(_watcher, enabled: true);
        var pending = new PendingAuditEvent(
            EventKey: Guid.NewGuid().ToString("N"), MachineName: "FS01", MonitoredServerId: serverId, MonitoredShareId: db.ShareId,
            FilePath: @"D:\x", PathTruncated: false, OldFilePath: null, Action: "Create", SubjectKey: "key",
            Timestamp: T0, AttributionState: "Unattributed", CorrelationConfidence: 0, CorrelationAmbiguity: null, ClientIpAddress: null);

        await new SqlDeadLetterSink(_watcher).WriteAsync(pending, "Test", CancellationToken.None);

        Assert.Equal(1, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.DeadLetterEvents WHERE MonitoredServerId = @s", ("@s", serverId)));
    }

    // --- Trennung der Rollen: Web-App darf nicht als Watcher auftreten (Issue #17) ---

    private LedgerAuditEvent LedgerEventSync() =>
        LedgerEventAsync(db.ServerId, db.ShareId).GetAwaiter().GetResult();

    [Fact]
    public async Task WebappLogin_KannWederRegistrierenNochLedgerSchreibenNochSubjektUpserten()
    {
        var webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");
        var identity = new WatcherIdentity(Guid.NewGuid(), $"WA{Guid.NewGuid():N}"[..20], null, null, null);
        var registry = new SqlWatcherRegistry(webapp);

        var register = await Assert.ThrowsAsync<SqlException>(() => registry.RegisterAsync(identity, CancellationToken.None));
        var heartbeat = await Assert.ThrowsAsync<SqlException>(() => registry.HeartbeatAsync(identity.InstanceId, null, null, null, CancellationToken.None));
        var write = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlAuditEventWriter(webapp).WriteBatchAsync([LedgerEventSync()], CancellationToken.None));
        var upsert = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlDataSubjectStore(webapp).UpsertAsync("k", new SubjectIdentity("S-1", @"LAB\x"), T0, CancellationToken.None));

        Assert.All([register, heartbeat, write, upsert], ex => Assert.Equal(PermissionDenied, ex.Number));
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.MonitoredServers WHERE InstanceId = @i", ("@i", identity.InstanceId)));
    }

    [Fact]
    public async Task LoginOhneRolleMitDirektemExecute_WirdInDenProzedurenAbgewiesen_Fehler50011()
    {
        var norole = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.NoRoleName, role: null);
        await db.ScalarAsync<int>($"""
            GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_Register TO {WatcherLogin.NoRoleName};
            GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_InsertAuditEvents TO {WatcherLogin.NoRoleName};
            GRANT EXECUTE ON TYPE::dbo.AuditEventBatch TO {WatcherLogin.NoRoleName};
            SELECT 0
            """);
        var identity = new WatcherIdentity(Guid.NewGuid(), $"NR{Guid.NewGuid():N}"[..20], null, null, null);

        var register = await Assert.ThrowsAsync<SqlException>(() => new SqlWatcherRegistry(norole).RegisterAsync(identity, CancellationToken.None));
        var write = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlAuditEventWriter(norole).WriteBatchAsync([LedgerEventSync()], CancellationToken.None));

        Assert.Equal(50011, register.Number);
        Assert.Equal(50011, write.Number);
    }

    [Fact]
    public async Task WebappLogin_DarfAdminProzedurenAusfuehren_ObwohlKeinSchemaExecute()
    {
        var webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");
        var serverId = await NewServerAsync(enabled: false, principal: null);
        await using var connection = new SqlConnection(webapp);
        await connection.OpenAsync();

        await using (var bind = new SqlCommand("dbo.usp_Admin_BindServerPrincipal", connection) { CommandType = System.Data.CommandType.StoredProcedure })
        {
            bind.Parameters.AddWithValue("@MonitoredServerId", serverId);
            bind.Parameters.AddWithValue("@DbPrincipal", WatcherLogin.DefaultName);
            await bind.ExecuteNonQueryAsync();
        }

        Assert.Equal(WatcherLogin.DefaultName, await db.ScalarAsync<string>("SELECT DbPrincipal FROM dbo.MonitoredServers WHERE Id = @s", ("@s", serverId)));
        await using var schemaExecute = new SqlCommand("SELECT HAS_PERMS_BY_NAME(N'dbo', N'SCHEMA', N'EXECUTE')", connection);
        Assert.Equal(0, (int)(await schemaExecute.ExecuteScalarAsync())!);
    }

    private async Task<T> ScalarAsync<T>(string sql)
    {
        await using var connection = new SqlConnection(_watcher);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);
        return (T)(await cmd.ExecuteScalarAsync())!;
    }
}
