using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Operations;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Dead-Letter-Aktionen über <c>dbo.usp_Admin_ReplayDeadLetter</c> und <c>dbo.usp_Admin_DiscardDeadLetter</c>
/// (nur <c>role_webapp</c>). Die Prozeduren sperren den Eintrag, schreiben idempotent über den EventKey und
/// protokollieren jede Aktion im <c>AppAuditLog</c> in derselben Transaktion.
/// </summary>
public sealed class SqlDeadLetterAdmin(string connectionString) : IDeadLetterAdmin
{
    /// <summary>Höchstlänge der Begründung (Parameter der Prozedur).</summary>
    public const int MaxReasonLength = 500;

    /// <inheritdoc />
    public Task<DeadLetterOutcome> ReplayAsync(long id, string actor, string? sourceIp, CancellationToken ct) =>
        ExecuteAsync("dbo.usp_Admin_ReplayDeadLetter", id, actor, sourceIp, null, ct);

    /// <inheritdoc />
    public Task<DeadLetterOutcome> DiscardAsync(long id, string actor, string reason, string? sourceIp, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        return ExecuteAsync("dbo.usp_Admin_DiscardDeadLetter", id, actor, sourceIp, reason.Length > MaxReasonLength ? reason[..MaxReasonLength] : reason, ct);
    }

    private async Task<DeadLetterOutcome> ExecuteAsync(
        string procedure, long id, string actor, string? sourceIp, string? reason, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(procedure, connection) { CommandType = CommandType.StoredProcedure };
        cmd.Parameters.Add("@DeadLetterId", SqlDbType.BigInt).Value = id;
        cmd.Parameters.Add(SqlParameters.Text("@Actor", actor, 256));
        cmd.Parameters.Add(SqlParameters.Text("@SourceIp", sourceIp, 45));
        if (reason is not null)
            cmd.Parameters.Add(SqlParameters.Text("@Reason", reason, MaxReasonLength));
        var result = (string)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
        return Enum.Parse<DeadLetterOutcome>(result);
    }
}
