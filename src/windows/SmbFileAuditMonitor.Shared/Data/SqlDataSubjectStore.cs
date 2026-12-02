using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// SQL-Implementierung von <see cref="IDataSubjectStore"/> auf <c>dbo.DataSubjects</c>.
/// Zugriff ausschließlich über <c>usp_Watcher_*</c> (Issue #17): <c>role_watcher</c> hat keine Tabellenrechte auf
/// <c>DataSubjects</c>; geschredderte (<c>ErasedOn</c>) und gesperrte (<c>LegalHold</c>) Subjekte bleiben unverändert.
/// </summary>
public sealed class SqlDataSubjectStore(string connectionString) : IDataSubjectStore
{
    // THROW-Nummer von usp_Watcher_UpsertDataSubject bei abweichender SID
    private const int SidConflictError = 50006;

    /// <inheritdoc />
    public async Task<long?> FindIdAsync(string subjectKey, CancellationToken ct)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Proc("dbo.usp_Watcher_FindDataSubjectId", connection);
        cmd.Parameters.Add("@SubjectKey", SqlDbType.NVarChar, 256).Value = subjectKey;
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is long id ? id : null;
    }

    /// <inheritdoc />
    public async Task<long> UpsertAsync(string subjectKey, SubjectIdentity identity, DateTime seenUtc, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(identity);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Proc("dbo.usp_Watcher_UpsertDataSubject", connection);
        cmd.Parameters.Add("@SubjectKey", SqlDbType.NVarChar, 256).Value = subjectKey;
        cmd.Parameters.Add("@UserName", SqlDbType.NVarChar, 256).Value = identity.UserName;
        cmd.Parameters.Add("@Sid", SqlDbType.NVarChar, 256).Value = identity.Sid;
        cmd.Parameters.Add(SqlParameters.Utc("@Seen", seenUtc));
        try
        {
            return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
        }
        catch (SqlException ex) when (ex.Number == SidConflictError)
        {
            throw new SubjectIdentityConflictException(subjectKey);
        }
    }

    private static SqlCommand Proc(string name, SqlConnection connection) =>
        new(name, connection) { CommandType = CommandType.StoredProcedure };
}
