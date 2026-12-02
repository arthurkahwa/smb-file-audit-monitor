using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Bestätigt EventKeys über <c>usp_Watcher_ConfirmEventKeys</c>: die Datenbank liefert nur Schlüssel, die im Ledger
/// des eigenen, an den Login gebundenen Servers stehen (<c>role_watcher</c> hat kein SELECT auf das Ledger).
/// Fehler der Datenbank werden nicht abgefangen: ohne Antwort wird nichts bestätigt (fail-closed).
/// </summary>
public sealed class SqlLedgerConfirmer(string connectionString) : ILedgerConfirmer
{
    /// <inheritdoc />
    public async Task<IReadOnlySet<string>> ConfirmAsync(IReadOnlyCollection<string> keys, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (keys.Count > ScrubOptions.MaxBatchSize)
            throw new ArgumentException("Zu viele Schlüssel je Abfrage.", nameof(keys));
        var result = new HashSet<string>(StringComparer.Ordinal);
        if (keys.Count == 0)
            return result;

        var table = new DataTable();
        table.Columns.Add("EventKey", typeof(string));
        foreach (var key in keys.Distinct(StringComparer.Ordinal))
            table.Rows.Add(key);

        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("dbo.usp_Watcher_ConfirmEventKeys", connection) { CommandType = CommandType.StoredProcedure };
        cmd.Parameters.Add(new SqlParameter("@Keys", SqlDbType.Structured) { TypeName = "dbo.EventKeyBatch", Value = table });
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
            result.Add(reader.GetString(0));
        return result;
    }
}

/// <summary>Protokolliert Scrub-Läufe über <c>usp_Watcher_RecordScrub</c> (Server und Zeitpunkt setzt die Datenbank).</summary>
public sealed class SqlScrubRecorder(string connectionString) : IScrubRecorder
{
    /// <inheritdoc />
    public Task RecordAsync(ScrubRunRecord record, CancellationToken ct) => InsertAsync(record, ct);

    /// <summary>Legt die Zeile an und liefert ihre Id.</summary>
    public async Task<long> InsertAsync(ScrubRunRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("dbo.usp_Watcher_RecordScrub", connection) { CommandType = CommandType.StoredProcedure };
        cmd.Parameters.Add("@EventsProcessed", SqlDbType.Int).Value = record.EventsProcessed;
        cmd.Parameters.Add("@EventsScrubbed", SqlDbType.Int).Value = record.EventsScrubbed;
        cmd.Parameters.Add(SqlParameters.Text("@TriggerType", record.Trigger.ToString(), 50));
        cmd.Parameters.Add("@DurationMs", SqlDbType.Int).Value = record.DurationMs;
        cmd.Parameters.Add(SqlParameters.Text("@Outcome", record.Outcome.ToString(), 30));
        cmd.Parameters.Add("@RiskFromRecordId", SqlDbType.BigInt).Value = (object?)record.RiskFromRecordId ?? DBNull.Value;
        cmd.Parameters.Add("@RiskToRecordId", SqlDbType.BigInt).Value = (object?)record.RiskToRecordId ?? DBNull.Value;
        return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }
}
