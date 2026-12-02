using System.Data;
using System.Text.Json;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Schreibt dauerhaft fehlgeschlagene Ereignisse nach <c>dbo.DeadLetterEvents</c>. Der Payload ist bereits
/// pseudonymisiert (nur <c>SubjectKey</c>, Spec 10.9, #40) und über die Replay-Funktion wiederholbar. Schreibt nur über
/// <c>usp_Watcher_WriteDeadLetter</c>: der Server muss an den Login gebunden sein, sonst SQL-Fehler 50005 (#30).
/// </summary>
public sealed class SqlDeadLetterSink(string connectionString) : IDeadLetterSink
{
    private const string ProcedureName = "dbo.usp_Watcher_WriteDeadLetter";

    /// <inheritdoc />
    public async Task WriteAsync(PendingAuditEvent e, string reason, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(e);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(ProcedureName, connection) { CommandType = CommandType.StoredProcedure };
        cmd.Parameters.Add("@MonitoredServerId", SqlDbType.Int).Value = e.MonitoredServerId;
        cmd.Parameters.Add(SqlParameters.Text("@Payload", JsonSerializer.Serialize(e), -1));
        cmd.Parameters.Add(SqlParameters.Text("@Reason", reason, -1));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
