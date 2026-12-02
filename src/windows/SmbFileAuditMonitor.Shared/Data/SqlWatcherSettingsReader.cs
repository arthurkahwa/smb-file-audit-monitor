using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Settings;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Liest die gespeicherten Watcher-Einstellungen über <c>usp_Watcher_GetSettings</c> (Issue #43): nur Schlüssel
/// <c>CollectionEngine:*</c> und <c>EventLogScrubSettings:*</c>; <c>role_watcher</c> hat kein Tabellenrecht auf
/// <c>dbo.AppSettings</c>. Geprüft werden die Werte erst im <see cref="StoredSettingsRefresher"/>.
/// </summary>
public sealed class SqlWatcherSettingsReader(string connectionString) : IStoredSettingsReader
{
    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, string>> ReadAsync(CancellationToken cancellationToken)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new SqlCommand("dbo.usp_Watcher_GetSettings", connection) { CommandType = CommandType.StoredProcedure };
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            result[reader.GetString(0)] = reader.GetString(1);
        return result;
    }
}
