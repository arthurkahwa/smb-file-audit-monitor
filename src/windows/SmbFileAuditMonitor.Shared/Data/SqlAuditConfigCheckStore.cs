using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Auditing;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Schreibt Prüfergebnisse ausschließlich über <c>usp_Watcher_RecordAuditConfigCheck</c>; <c>role_watcher</c> hat
/// kein INSERT auf <c>AuditConfigCheckRecords</c> (Issue #23). Der Zeitpunkt wird vom SQL-Server gesetzt.
/// </summary>
public sealed class SqlAuditConfigCheckStore(string connectionString, Guid instanceId) : IAuditConfigCheckStore
{
    private const int MaxDetail = 2000;

    /// <inheritdoc />
    public async Task RecordAsync(SaclCheckResult result, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(result);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("dbo.usp_Watcher_RecordAuditConfigCheck", connection)
        {
            CommandType = CommandType.StoredProcedure,
        };
        cmd.Parameters.Add("@InstanceId", SqlDbType.UniqueIdentifier).Value = instanceId;
        cmd.Parameters.Add("@ShareId", SqlDbType.Int).Value = result.ShareId;
        cmd.Parameters.Add("@AuditPolicyOk", SqlDbType.Bit).Value = result.AuditPolicyOk;
        cmd.Parameters.Add("@SaclPresent", SqlDbType.Bit).Value = result.SaclPresent;
        cmd.Parameters.Add("@Reachable", SqlDbType.Bit).Value = result.Reachable;
        cmd.Parameters.Add("@FileShareAuditPolicyOk", SqlDbType.Bit).Value = (object?)result.FileShareAuditPolicyOk ?? DBNull.Value;
        var detail = result.Detail.Length > MaxDetail ? result.Detail[..MaxDetail] : result.Detail;
        cmd.Parameters.Add(SqlParameters.Text("@Detail", detail, MaxDetail));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
