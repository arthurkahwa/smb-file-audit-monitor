using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Reconciliation;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Protokolliert Abgleichsläufe über <c>dbo.usp_Watcher_RecordReconciliationScan</c>. <c>role_watcher</c> hat kein
/// direktes INSERT auf <c>ReconciliationScanRecords</c>; Server und Freigabe werden in der Prozedur gegen den Login geprüft.
/// </summary>
public sealed class SqlReconciliationRunRecorder(string connectionString, Guid instanceId) : IReconciliationRunRecorder
{
    private const int MaxErrorLength = 500;

    /// <inheritdoc />
    public async Task RecordAsync(ReconciliationRunRecord run, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(run);
        var error = run.Error is { Length: > MaxErrorLength } text ? text[..MaxErrorLength] : run.Error;

        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("dbo.usp_Watcher_RecordReconciliationScan", connection)
        {
            CommandType = CommandType.StoredProcedure,
        };
        cmd.Parameters.Add("@InstanceId", SqlDbType.UniqueIdentifier).Value = instanceId;
        cmd.Parameters.Add("@ShareId", SqlDbType.Int).Value = run.ShareId;
        cmd.Parameters.Add(SqlParameters.Utc("@StartedOn", run.StartedOn));
        cmd.Parameters.Add(SqlParameters.Utc("@CompletedOn", run.CompletedOn));
        cmd.Parameters.Add(SqlParameters.Text("@ScanType", run.ScanType.ToString(), 50));
        cmd.Parameters.Add("@FilesScanned", SqlDbType.Int).Value = run.FilesScanned;
        cmd.Parameters.Add("@DiscrepanciesFound", SqlDbType.Int).Value = run.DiscrepanciesFound;
        cmd.Parameters.Add(SqlParameters.Text("@Status", run.Status.ToString(), 50));
        cmd.Parameters.Add(SqlParameters.Text("@Error", error, MaxErrorLength));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
