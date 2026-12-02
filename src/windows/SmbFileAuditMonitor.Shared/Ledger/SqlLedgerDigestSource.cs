using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.Shared.Ledger;

/// <summary>Digest aus <c>sys.sp_generate_database_ledger_digest</c> (Spec 0.6.3); SQL schreibt nie selbst auf das Dateisystem.</summary>
public sealed class SqlLedgerDigestSource(string connectionString) : ILedgerDigestSource
{
    /// <inheritdoc />
    public async Task<string> GenerateAsync(CancellationToken ct)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("EXEC sys.sp_generate_database_ledger_digest", connection) { CommandTimeout = 120 };
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false) || reader.IsDBNull(0))
        {
            throw new InvalidOperationException("Die Datenbank lieferte keinen Ledger-Digest (noch keine Ledger-Blöcke).");
        }

        return reader.GetString(0);
    }
}
