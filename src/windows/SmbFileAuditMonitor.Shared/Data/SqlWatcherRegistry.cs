using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// SQL-Implementierung von <see cref="IWatcherRegistry"/> und <see cref="IServerClock"/>. Schreibzugriffe
/// gehen ausschließlich über <c>usp_Watcher_*</c>; <c>role_watcher</c> hat kein direktes UPDATE auf
/// <c>MonitoredServers</c> (Issue #17).
/// </summary>
public sealed class SqlWatcherRegistry(string connectionString) : IWatcherRegistry, IServerClock
{
    /// <inheritdoc />
    public async Task<WatcherRegistration> RegisterAsync(WatcherIdentity identity, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(identity);
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Proc("dbo.usp_Watcher_Register", connection);
        cmd.Parameters.Add("@InstanceId", SqlDbType.UniqueIdentifier).Value = identity.InstanceId;
        cmd.Parameters.Add(SqlParameters.Text("@MachineName", identity.MachineName, 256));
        cmd.Parameters.Add(SqlParameters.Text("@DisplayName", identity.DisplayName, 256));
        cmd.Parameters.Add(SqlParameters.Text("@WatcherVersion", identity.WatcherVersion, 50));
        cmd.Parameters.Add(SqlParameters.Text("@IpAddress", identity.IpAddress, 45));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        await reader.ReadAsync(ct).ConfigureAwait(false);
        return new WatcherRegistration(reader.GetInt32(0), reader.GetBoolean(1));
    }

    /// <inheritdoc />
    public async Task<bool> HeartbeatAsync(
        Guid instanceId, string? watcherVersion, string? ipAddress, DateTime? lastScrubOn, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Proc("dbo.usp_Watcher_Heartbeat", connection);
        cmd.Parameters.Add("@InstanceId", SqlDbType.UniqueIdentifier).Value = instanceId;
        cmd.Parameters.Add(SqlParameters.Text("@WatcherVersion", watcherVersion, 50));
        cmd.Parameters.Add(SqlParameters.Text("@IpAddress", ipAddress, 45));
        cmd.Parameters.Add(new SqlParameter("@LastScrubOn", SqlDbType.DateTime2)
        {
            Scale = 3,
            Value = lastScrubOn is { } scrub ? DateTime.SpecifyKind(scrub, DateTimeKind.Utc) : DBNull.Value,
        });
        return (bool)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    /// <inheritdoc />
    public async Task SetShareLocalPathAsync(Guid instanceId, int shareId, string? localPath, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Proc("dbo.usp_Watcher_SetShareLocalPath", connection);
        cmd.Parameters.Add("@InstanceId", SqlDbType.UniqueIdentifier).Value = instanceId;
        cmd.Parameters.Add("@ShareId", SqlDbType.Int).Value = shareId;
        cmd.Parameters.Add(SqlParameters.Text("@LocalPath", localPath, 256));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<MonitoredShareRow>> LoadSharesAsync(Guid instanceId, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Proc("dbo.usp_Watcher_GetMyConfig", connection);
        cmd.Parameters.Add("@InstanceId", SqlDbType.UniqueIdentifier).Value = instanceId;
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        // Erste Ergebnismenge: Server (Id, IsEnabled) – hier nicht benötigt; zweite: Freigaben
        await reader.NextResultAsync(ct).ConfigureAwait(false);
        var rows = new List<MonitoredShareRow>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new MonitoredShareRow(
                reader.GetInt32(0), reader.GetString(1), NullableString(reader, 2), reader.GetString(3),
                reader.GetBoolean(4), reader.GetBoolean(5), reader.GetBoolean(6),
                NullableString(reader, 7), NullableString(reader, 8), reader.GetBoolean(9)));
        }
        return rows;
    }

    /// <inheritdoc />
    public async Task<DateTime> GetUtcNowAsync(CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("SELECT SYSUTCDATETIME()", connection);
        return DateTime.SpecifyKind((DateTime)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!, DateTimeKind.Utc);
    }

    private async Task<SqlConnection> OpenAsync(CancellationToken ct)
    {
        var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        return connection;
    }

    private static SqlCommand Proc(string name, SqlConnection connection) =>
        new(name, connection) { CommandType = CommandType.StoredProcedure };

    private static string? NullableString(SqlDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
}
