using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.Shared.Ledger;

/// <summary>Persistenz in <c>dbo.LedgerVerificationRecords</c> (nur anhängen; <c>role_webapp</c> hat kein UPDATE/DELETE).</summary>
public sealed class SqlLedgerVerificationStore(string connectionString) : ILedgerVerificationStore
{
    private const int MaxText = 4000;
    private const int MaxPageSize = 200;
    private const string Columns = "VerifiedOn, Succeeded, TriggerType, DigestSource, FailureDetail, DurationMs";

    /// <inheritdoc />
    public async Task RecordAsync(LedgerVerificationResult result, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(result);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("""
            INSERT INTO dbo.LedgerVerificationRecords (VerifiedOn, Succeeded, TriggerType, DigestSource, FailureDetail, DurationMs)
            VALUES (@VerifiedOn, @Succeeded, @TriggerType, @DigestSource, @FailureDetail, @DurationMs)
            """, connection);
        cmd.Parameters.Add(SqlParameters.Utc("@VerifiedOn", result.VerifiedOn));
        cmd.Parameters.Add("@Succeeded", SqlDbType.Bit).Value = result.Succeeded;
        cmd.Parameters.Add(SqlParameters.Text("@TriggerType", result.TriggerType, 50));
        cmd.Parameters.Add(SqlParameters.Text("@DigestSource", Limit(result.DigestSource), -1));
        cmd.Parameters.Add(SqlParameters.Text("@FailureDetail", Limit(result.FailureDetail), -1));
        cmd.Parameters.Add("@DurationMs", SqlDbType.Int).Value = result.DurationMs;
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<LedgerVerificationResult?> GetLatestAsync(CancellationToken ct)
    {
        var page = await GetHistoryAsync(1, 1, ct).ConfigureAwait(false);
        return page.Items.Count == 0 ? null : page.Items[0];
    }

    /// <inheritdoc />
    public async Task<LedgerHistoryPage> GetHistoryAsync(int page, int pageSize, CancellationToken ct)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, MaxPageSize);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand($"""
            SELECT COUNT(*) FROM dbo.LedgerVerificationRecords;
            SELECT {Columns} FROM dbo.LedgerVerificationRecords
            ORDER BY VerifiedOn DESC, Id DESC
            OFFSET @Skip ROWS FETCH NEXT @Take ROWS ONLY
            """, connection);
        cmd.Parameters.Add("@Skip", SqlDbType.Int).Value = (page - 1) * pageSize;
        cmd.Parameters.Add("@Take", SqlDbType.Int).Value = pageSize;
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        await reader.ReadAsync(ct).ConfigureAwait(false);
        var total = reader.GetInt32(0);
        await reader.NextResultAsync(ct).ConfigureAwait(false);
        var items = new List<LedgerVerificationResult>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(new LedgerVerificationResult(
                reader.GetBoolean(1),
                DateTime.SpecifyKind(reader.GetDateTime(0), DateTimeKind.Utc),
                reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3),
                reader.IsDBNull(4) ? null : reader.GetString(4),
                reader.GetInt32(5)));
        }

        return new LedgerHistoryPage(items, page, pageSize, total);
    }

    private static string? Limit(string? text) => text is { Length: > MaxText } ? text[..MaxText] : text;
}
