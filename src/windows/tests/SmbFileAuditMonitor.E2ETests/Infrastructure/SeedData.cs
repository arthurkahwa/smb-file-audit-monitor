using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.E2ETests.Infrastructure;

/// <summary>
/// Testdaten der lokalen Instanz: zwei Server (einer offline), zwei Freigaben, 30 Ledger-Ereignisse mit Scores,
/// Dead-Letter-Einträge und Abgleichsläufe. Die Klaridentität der Subjekte (<see cref="ClearUserName"/>,
/// <see cref="ClearDisplayName"/>) steht nur in <c>DataSubjects</c>; Web-Konsole zeigt berechtigten Rollen den Anzeigenamen (Issue #85), nie SID oder Konto.
/// </summary>
internal sealed class SeedData(string connectionString)
{
    public const string OnlineServer = "E2E-FS01";
    public const string OfflineServer = "E2E-FS02";
    public const string ProjectShare = "Projekte";
    public const string AdminShare = "Verwaltung";
    public const string ClearUserName = @"LAB\klara.klarname";
    public const string ClearDisplayName = "Klara Klarname";
    public const string ClearSid = "S-1-5-21-900-901-902-1234";
    public const string DeadLetterReason = "Zeitüberschreitung beim Ledger-Schreiben (E2E)";
    public const string ReconciliationError = "Freigabe nicht erreichbar (E2E)";

    /// <summary>Anzahl Ereignisse je Aktion.</summary>
    public static readonly IReadOnlyDictionary<string, int> ActionCounts = new Dictionary<string, int>
    {
        ["Create"] = 10, ["Update"] = 8, ["Delete"] = 6, ["Rename"] = 6,
    };

    public static int EventCount => ActionCounts.Values.Sum();

    public int OnlineServerId { get; private set; }
    public int OfflineServerId { get; private set; }
    public int ProjectShareId { get; private set; }
    public int AdminShareId { get; private set; }
    public long SubjectId { get; private set; }

    /// <summary>Legt alle Testdaten an.</summary>
    public async Task ApplyAsync()
    {
        SubjectId = await ScalarAsync<long>(
            "INSERT INTO dbo.DataSubjects (SubjectKey, UserName, DisplayName, Sid, FirstSeen, LastSeen) OUTPUT inserted.Id VALUES (N'E2E-KEY-1', @u, @d, @s, SYSUTCDATETIME(), SYSUTCDATETIME())",
            ("@u", ClearUserName), ("@d", ClearDisplayName), ("@s", ClearSid));

        OnlineServerId = await ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, RegisteredOn, LastHeartbeatOn, WatcherVersion) OUTPUT inserted.Id VALUES (@m, NEWID(), @m, DATEADD(day, -3, SYSUTCDATETIME()), SYSUTCDATETIME(), N'1.0.0')",
            ("@m", OnlineServer));
        OfflineServerId = await ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, RegisteredOn, LastHeartbeatOn, WatcherVersion) OUTPUT inserted.Id VALUES (@m, NEWID(), @m, DATEADD(day, -3, SYSUTCDATETIME()), DATEADD(hour, -2, SYSUTCDATETIME()), N'1.0.0')",
            ("@m", OfflineServer));
        ProjectShareId = await ShareAsync(OnlineServerId, OnlineServer, ProjectShare);
        AdminShareId = await ShareAsync(OfflineServerId, OfflineServer, AdminShare);

        var n = 0;
        foreach (var (action, count) in ActionCounts)
        {
            for (var i = 0; i < count; i++, n++)
            {
                var onAdmin = n % 6 == 5;
                var id = await InsertEventAsync(
                    onAdmin ? AdminShareId : ProjectShareId,
                    $"bericht-{n:00}.docx",
                    action,
                    attribution: n % 7 == 3 ? "Inferred" : "Matched",
                    minutesAgo: 60 - n);
                if (n % 10 == 9)
                {
                    await ScoreAsync(id, n == 29 ? "Critical" : "High", 0.93);
                }
            }
        }

        foreach (var (status, reason) in new[] { ("Pending", DeadLetterReason), ("Pending", DeadLetterReason), ("Discarded", "Verworfen (E2E)") })
        {
            await ScalarAsync<long>(
                "INSERT INTO dbo.DeadLetterEvents (CapturedOn, MonitoredServerId, RawPayloadJson, FailureReason, Status) OUTPUT inserted.Id VALUES (DATEADD(minute, -30, SYSUTCDATETIME()), @s, N'{\"subjectId\":1}', @r, @st)",
                ("@s", OnlineServerId), ("@r", reason), ("@st", status));
        }

        await ScalarAsync<long>(
            "INSERT INTO dbo.ReconciliationScanRecords (MonitoredServerId, MonitoredShareId, StartedOn, CompletedOn, ScanType, FilesScanned, DiscrepanciesFound, Status) OUTPUT inserted.Id VALUES (@sv, @sh, DATEADD(minute, -50, SYSUTCDATETIME()), DATEADD(minute, -49, SYSUTCDATETIME()), N'Startup', 1250, 2, N'Completed')",
            ("@sv", OnlineServerId), ("@sh", ProjectShareId));
        await ScalarAsync<long>(
            "INSERT INTO dbo.ReconciliationScanRecords (MonitoredServerId, MonitoredShareId, StartedOn, CompletedOn, ScanType, FilesScanned, DiscrepanciesFound, Status, Error) OUTPUT inserted.Id VALUES (@sv, @sh, DATEADD(minute, -40, SYSUTCDATETIME()), DATEADD(minute, -39, SYSUTCDATETIME()), N'Scheduled', 0, 0, N'Failed', @e)",
            ("@sv", OfflineServerId), ("@sh", AdminShareId), ("@e", ReconciliationError));
    }

    /// <summary>
    /// Schreibt ein Ereignis in das Ledger, wie es der Watcher täte; liefert die Ledger-Id. Zeitpunkt eine Sekunde zurück:
    /// <c>DATETIME2(3)</c> rundet <c>SYSUTCDATETIME()</c> sonst ggf. auf und verletzt <c>CK_FileAuditEvents_TimestampLogic</c>.
    /// </summary>
    public Task<long> InsertEventAsync(int shareId, string fileName, string action, string attribution = "Matched", int minutesAgo = 0)
    {
        var (server, machine, share) = shareId == AdminShareId
            ? (OfflineServerId, OfflineServer, AdminShare)
            : (OnlineServerId, OnlineServer, ProjectShare);
        var path = $@"\\{machine}\{share}\{fileName}";
        return ScalarAsync<long>("""
            INSERT INTO dbo.FileAuditEvents
                (FilePath, Action, SubjectId, Timestamp, MachineName, MonitoredShareId, MonitoredServerId,
                 AttributionState, CorrelationConfidence, EventKey, OldFilePath)
            OUTPUT inserted.Id
            VALUES (@p, @a, @sub, DATEADD(second, -1, DATEADD(minute, -@ago, SYSUTCDATETIME())), @m, @sh, @sv, @att, 0.95, @k,
                    CASE WHEN @a = N'Rename' THEN @p + N'.alt' END)
            """,
            ("@p", path), ("@a", action), ("@sub", SubjectId), ("@ago", minutesAgo), ("@m", machine), ("@sh", shareId),
            ("@sv", server), ("@att", attribution), ("@k", Guid.NewGuid().ToString("N")));
    }

    private Task<int> ShareAsync(int serverId, string machine, string name) => ScalarAsync<int>(
        "INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn, LastEventOn) OUTPUT inserted.Id VALUES (@s, @u, @l, @d, DATEADD(day, -3, SYSUTCDATETIME()), SYSUTCDATETIME())",
        ("@s", serverId), ("@u", $@"\\{machine}\{name}"), ("@l", $@"D:\Shares\{name}"), ("@d", name));

    private Task<int> ScoreAsync(long eventId, string risk, double score) => ScalarAsync<int>(
        "INSERT INTO dbo.FileAuditEventScores (FileAuditEventId, AnomalyScore, RiskLevel, IsSuspicious, ScoredOn, ModelVersion) VALUES (@id, @sc, @r, 1, SYSUTCDATETIME(), N'e2e'); SELECT 0",
        ("@id", eventId), ("@sc", score), ("@r", risk));

    private async Task<T> ScalarAsync<T>(string sql, params (string Name, object? Value)[] parameters)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);
        foreach (var (name, value) in parameters)
        {
            cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        return (T)(await cmd.ExecuteScalarAsync())!;
    }
}
