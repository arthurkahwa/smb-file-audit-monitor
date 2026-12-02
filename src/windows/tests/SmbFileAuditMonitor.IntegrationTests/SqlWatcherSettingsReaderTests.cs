using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Leseweg des Watchers auf die gespeicherten Einstellungen (Issue #43): nur über <c>usp_Watcher_GetSettings</c>, nur
/// Watcher-Schlüssel (<c>CollectionEngine:*</c>, <c>EventLogScrubSettings:*</c>), kein Tabellenrecht.
/// </summary>
[Collection(SqlCollection.Name)]
public class SqlWatcherSettingsReaderTests(SqlServerFixture db) : IAsyncLifetime
{
    private const int PermissionDenied = 229;

    private static readonly string[] Keys =
        ["CollectionEngine:CoalesceWindowMs", "EventLogScrubSettings:ScrubIntervalMinutes", "EventFeed:BatchSize", "ConnectionStrings:FileAudit"];

    public async Task InitializeAsync()
    {
        await DeleteAsync();
        await ExecAsync("""
            INSERT INTO dbo.AppSettings (SettingKey, SettingValue, ChangedBy) VALUES
                (N'CollectionEngine:CoalesceWindowMs', N'900', N'LAB\anna'),
                (N'EventLogScrubSettings:ScrubIntervalMinutes', N'20', N'LAB\anna'),
                (N'EventFeed:BatchSize', N'100', N'LAB\anna'),
                (N'ConnectionStrings:FileAudit', N'Server=fremd', N'LAB\anna');
            """);
    }

    public Task DisposeAsync() => DeleteAsync();

    private Task DeleteAsync() => ExecAsync(
        "DELETE FROM dbo.AppSettings WHERE SettingKey IN (" + string.Join(", ", Keys.Select(k => $"N'{k}'")) + ");");

    private async Task ExecAsync(string sql)
    {
        await using var connection = new SqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);
        await cmd.ExecuteNonQueryAsync();
    }

    [Fact]
    public async Task Watcher_liest_nur_seine_Schluessel_ueber_die_Prozedur()
    {
        var watcher = await WatcherLogin.EnsureAsync(db.ConnectionString);

        var rows = await new SqlWatcherSettingsReader(watcher).ReadAsync(CancellationToken.None);

        Assert.Equal(new Dictionary<string, string>
        {
            ["CollectionEngine:CoalesceWindowMs"] = "900",
            ["EventLogScrubSettings:ScrubIntervalMinutes"] = "20",
        }, rows);
    }

    [Fact]
    public async Task WebApp_Rolle_darf_die_Watcher_Prozedur_nicht_ausfuehren()
    {
        var webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");

        var ex = await Assert.ThrowsAsync<SqlException>(() => new SqlWatcherSettingsReader(webapp).ReadAsync(CancellationToken.None));

        Assert.Equal(PermissionDenied, ex.Number);
    }
}
