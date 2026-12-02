using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>Schreibt Einträge in <c>dbo.AppAuditLog</c> (append-only; der Zeitpunkt kommt vom Server).</summary>
public sealed class SqlAppAuditLog(string connectionString) : IAppAuditLog
{
    /// <inheritdoc />
    public async Task WriteAsync(AppAuditEntry entry, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            """
            INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, SourceIpAddress, Result)
            VALUES (@Actor, @Action, @ResourceType, @ResourceId, @Detail, @Ip, @Result)
            """,
            connection);
        cmd.Parameters.Add(SqlParameters.Text("@Actor", entry.ActorName, 256));
        cmd.Parameters.Add(SqlParameters.Text("@Action", entry.Action, 256));
        cmd.Parameters.Add(SqlParameters.Text("@ResourceType", entry.ResourceType, 50));
        cmd.Parameters.Add(SqlParameters.Text("@ResourceId", entry.ResourceId, 256));
        cmd.Parameters.Add(SqlParameters.Text("@Detail", entry.Detail, -1));
        cmd.Parameters.Add(SqlParameters.Text("@Ip", entry.SourceIpAddress, 45));
        cmd.Parameters.Add(SqlParameters.Text("@Result", entry.Result, 50));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
