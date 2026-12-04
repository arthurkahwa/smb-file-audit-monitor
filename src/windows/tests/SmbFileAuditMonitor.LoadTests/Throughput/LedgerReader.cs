using System.Diagnostics;
using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.LoadTests.Throughput;

/// <summary>
/// Liest Ledger-Zeilen eines Laufs (nur Pfad, Aktion, Zeiten; keine Identität) und misst den Uhrversatz zur SQL-Uhr.
/// Nur lesend; die Verbindung braucht SELECT auf <c>dbo.FileAuditEvents</c>.
/// </summary>
public static class LedgerReader
{
    /// <summary>Zeilen, deren Pfad <paramref name="marker"/> enthält, ab <paramref name="since"/> (nutzt den Zeitindex).</summary>
    public static async Task<List<LedgerRow>> ReadAsync(string connectionString, string marker, DateTimeOffset since, CancellationToken ct = default)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("""
            SELECT FilePath, Action, Timestamp, IngestTime
            FROM dbo.FileAuditEvents
            WHERE Timestamp >= @since AND CHARINDEX(@marker, FilePath) > 0
            """, connection) { CommandTimeout = 600 };
        cmd.Parameters.AddWithValue("@since", since.UtcDateTime);
        cmd.Parameters.AddWithValue("@marker", marker);
        var rows = new List<LedgerRow>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new LedgerRow(
                reader.GetString(0),
                reader.GetString(1),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(2), DateTimeKind.Utc)),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(3), DateTimeKind.Utc))));
        }

        return rows;
    }

    /// <summary>Anzahl der Zeilen des Laufs (für das Warten auf den Abschluss der Erfassung).</summary>
    public static async Task<int> CountAsync(string connectionString, string marker, DateTimeOffset since, CancellationToken ct = default)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            "SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE Timestamp >= @since AND CHARINDEX(@marker, FilePath) > 0", connection) { CommandTimeout = 600 };
        cmd.Parameters.AddWithValue("@since", since.UtcDateTime);
        cmd.Parameters.AddWithValue("@marker", marker);
        return (int)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    /// <summary>SQL-Uhr minus lokale Uhr (Mitte der kürzesten von fünf Rundreisen).</summary>
    public static async Task<TimeSpan> ClockOffsetAsync(string connectionString, CancellationToken ct = default)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        var best = (Rtt: TimeSpan.MaxValue, Offset: TimeSpan.Zero);
        for (var i = 0; i < 5; i++)
        {
            await using var cmd = new SqlCommand("SELECT SYSUTCDATETIME()", connection);
            var before = DateTimeOffset.UtcNow;
            var watch = Stopwatch.StartNew();
            var sql = (DateTime)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
            var rtt = watch.Elapsed;
            if (rtt < best.Rtt)
            {
                best = (rtt, new DateTimeOffset(DateTime.SpecifyKind(sql, DateTimeKind.Utc)) - (before + rtt / 2));
            }
        }

        return best.Offset;
    }
}
