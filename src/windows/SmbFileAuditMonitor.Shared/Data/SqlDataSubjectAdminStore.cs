using System.Data;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Administrativer Zugriff der WebApp (<c>role_webapp</c>) auf <c>dbo.DataSubjects</c>. Der Shred ist ein einziges
/// atomares UPDATE, das Legal Hold, offene Anträge und Systemsubjekte selbst prüft – eine zu frühe oder
/// konkurrierende Löschung ist damit auch bei Aufrufen außerhalb des Retention-Jobs ausgeschlossen.
/// </summary>
public sealed class SqlDataSubjectAdminStore(string connectionString) : IDataSubjectAdminStore
{
    private const string ShredSql = """
        UPDATE dbo.DataSubjects
           SET UserName = NULL, DisplayName = NULL, Sid = NULL, ErasedOn = SYSUTCDATETIME()
         WHERE Id = @Id AND ErasedOn IS NULL AND LegalHold = 0
           AND SubjectKey NOT IN (N'UNKNOWN', N'SYSTEM')
           AND NOT EXISTS (SELECT 1 FROM dbo.DataSubjectRequests r
                            WHERE r.SubjectId = @Id AND r.Status IN (N'Open', N'InProgress'));
        SELECT @@ROWCOUNT;
        """;

    /// <inheritdoc />
    public async Task<SubjectRecord?> GetAsync(long subjectId, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        return await ReadSubjectAsync(connection, subjectId, ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<long, SubjectRecord>> GetManyAsync(IReadOnlyCollection<long> subjectIds, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(subjectIds);
        var result = new Dictionary<long, SubjectRecord>();
        if (subjectIds.Count == 0)
            return result;

        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        // Ids als JSON-Array: ein parametrisierter Aufruf, unabhängig von der Anzahl (kein Parameterlimit)
        await using var cmd = new SqlCommand(
            SelectSubject + " WHERE Id IN (SELECT CAST([value] AS bigint) FROM OPENJSON(@Ids))", connection);
        cmd.Parameters.Add("@Ids", SqlDbType.NVarChar, -1).Value = System.Text.Json.JsonSerializer.Serialize(subjectIds);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var record = MapSubject(reader);
            result[record.Id] = record;
        }

        return result;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<SubjectRecord>> ListActiveAsync(int limit, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            "SELECT TOP (@Limit) Id, UserName, DisplayName, Sid, FirstSeen, LastSeen, LegalHold, ErasedOn FROM dbo.DataSubjects"
            + " WHERE ErasedOn IS NULL AND (UserName IS NOT NULL OR DisplayName IS NOT NULL)"
            + " ORDER BY COALESCE(DisplayName, UserName), Id",
            connection);
        cmd.Parameters.Add("@Limit", SqlDbType.Int).Value = Math.Clamp(limit, 1, 5000);
        var list = new List<SubjectRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
            list.Add(MapSubject(reader));
        return list;
    }

    /// <inheritdoc />
    public async Task<ShredOutcome> ShredAsync(long subjectId, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(ShredSql, connection);
        cmd.Parameters.Add("@Id", SqlDbType.BigInt).Value = subjectId;
        if ((int)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))! == 1)
            return ShredOutcome.Shredded;

        // Nicht geschreddert: Grund bestimmen
        var subject = await ReadSubjectAsync(connection, subjectId, ct).ConfigureAwait(false);
        if (subject is null)
            return ShredOutcome.NotFound;
        if (subject.ErasedOn is not null)
            return ShredOutcome.AlreadyErased;
        if (subject.LegalHold)
            return ShredOutcome.LegalHold;
        return await IsReservedAsync(connection, subjectId, ct).ConfigureAwait(false)
            ? ShredOutcome.Reserved
            : ShredOutcome.OpenRequest;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<long>> ListShredEligibleAsync(int retentionDays, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("dbo.usp_MarkExpiredSubjectsShredEligible", connection)
        {
            CommandType = CommandType.StoredProcedure,
        };
        cmd.Parameters.Add("@RetentionDays", SqlDbType.Int).Value = retentionDays;
        var ids = new List<long>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
            ids.Add(reader.GetInt64(0));
        return ids;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<DsarEvent>> ReadEventsAsync(long subjectId, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            """
            SELECT Id, Timestamp, Action, FilePath, OldFilePath, MachineName, AttributionState
              FROM dbo.FileAuditEvents WHERE SubjectId = @Id ORDER BY Id
            """,
            connection);
        cmd.Parameters.Add("@Id", SqlDbType.BigInt).Value = subjectId;
        var events = new List<DsarEvent>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            events.Add(new DsarEvent(
                reader.GetInt64(0),
                DateTime.SpecifyKind(reader.GetDateTime(1), DateTimeKind.Utc),
                reader.GetString(2),
                reader.GetString(3),
                reader.IsDBNull(4) ? null : reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6)));
        }

        return events;
    }

    private async Task<SqlConnection> OpenAsync(CancellationToken ct)
    {
        var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        return connection;
    }

    private const string SelectSubject =
        "SELECT Id, UserName, DisplayName, Sid, FirstSeen, LastSeen, LegalHold, ErasedOn FROM dbo.DataSubjects";

    private static async Task<SubjectRecord?> ReadSubjectAsync(SqlConnection connection, long id, CancellationToken ct)
    {
        await using var cmd = new SqlCommand(SelectSubject + " WHERE Id = @Id", connection);
        cmd.Parameters.Add("@Id", SqlDbType.BigInt).Value = id;
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
            return null;
        return MapSubject(reader);
    }

    private static SubjectRecord MapSubject(SqlDataReader reader)
    {
        return new SubjectRecord(
            reader.GetInt64(0),
            reader.IsDBNull(1) ? null : reader.GetString(1),
            reader.IsDBNull(2) ? null : reader.GetString(2),
            reader.IsDBNull(3) ? null : reader.GetString(3),
            DateTime.SpecifyKind(reader.GetDateTime(4), DateTimeKind.Utc),
            DateTime.SpecifyKind(reader.GetDateTime(5), DateTimeKind.Utc),
            reader.GetBoolean(6),
            reader.IsDBNull(7) ? null : DateTime.SpecifyKind(reader.GetDateTime(7), DateTimeKind.Utc));
    }

    private static async Task<bool> IsReservedAsync(SqlConnection connection, long id, CancellationToken ct)
    {
        await using var cmd = new SqlCommand(
            "SELECT COUNT(*) FROM dbo.DataSubjects WHERE Id = @Id AND SubjectKey IN (N'UNKNOWN', N'SYSTEM')", connection);
        cmd.Parameters.Add("@Id", SqlDbType.BigInt).Value = id;
        return (int)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))! > 0;
    }
}
