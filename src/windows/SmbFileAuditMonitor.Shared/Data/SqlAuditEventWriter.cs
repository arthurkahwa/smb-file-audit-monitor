using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Idempotenter Insert in die Append-only-Ledger-Tabelle <c>dbo.FileAuditEvents</c> ausschließlich über
/// <c>usp_Watcher_InsertAuditEvents</c> (Tabellentyp-Parameter, eine Transaktion; <c>role_watcher</c> hat keinen
/// direkten Tabellenzugriff, Issue #17). Die Deduplizierung erfolgt in der Prozedur (<c>WHERE NOT EXISTS</c> unter
/// Sperre); Fehler 50005 = Server/Freigabe/Maschinenname passen nicht zum gebundenen, aktivierten Server.
/// </summary>
public sealed class SqlAuditEventWriter(string connectionString) : IAuditEventWriter
{
    // Spalten des Tabellentyps dbo.AuditEventBatch (Reihenfolge wie im DDL)
    private static readonly (string Name, Type Type)[] Columns =
    [
        ("Ordinal", typeof(int)), ("EventKey", typeof(string)), ("MachineName", typeof(string)),
        ("MonitoredServerId", typeof(int)), ("MonitoredShareId", typeof(int)), ("FilePath", typeof(string)),
        ("PathTruncated", typeof(bool)), ("OldFilePath", typeof(string)), ("Action", typeof(string)),
        ("SubjectId", typeof(long)), ("Timestamp", typeof(DateTime)), ("AttributionState", typeof(string)),
        ("CorrelationConfidence", typeof(double)), ("CorrelationAmbiguity", typeof(string)), ("ClientIpAddress", typeof(string)),
    ];

    /// <inheritdoc />
    public async Task<int> WriteBatchAsync(IReadOnlyList<LedgerAuditEvent> batch, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(batch);
        if (batch.Count == 0)
            return 0;

        var table = new DataTable();
        foreach (var (name, type) in Columns)
            table.Columns.Add(name, type);
        var ordinal = 0;
        foreach (var e in batch)
        {
            table.Rows.Add(
                ordinal++, e.EventKey, e.MachineName, e.MonitoredServerId, e.MonitoredShareId, e.FilePath, e.PathTruncated,
                (object?)e.OldFilePath ?? DBNull.Value, e.Action, e.SubjectId, DateTime.SpecifyKind(e.Timestamp, DateTimeKind.Utc),
                e.AttributionState, e.CorrelationConfidence, (object?)e.CorrelationAmbiguity ?? DBNull.Value,
                (object?)e.ClientIpAddress ?? DBNull.Value);
        }

        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("dbo.usp_Watcher_InsertAuditEvents", connection) { CommandType = CommandType.StoredProcedure };
        cmd.Parameters.Add(new SqlParameter("@Events", SqlDbType.Structured) { TypeName = "dbo.AuditEventBatch", Value = table });
        return (int)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }
}
