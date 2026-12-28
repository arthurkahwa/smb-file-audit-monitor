using System.Data;
using System.Globalization;
using System.Text.Json;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.ML;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>Aktiver Eintrag in <c>dbo.MlModelMetadata</c> inklusive SHA-256 von <c>model.zip</c> und <c>meta.json</c> (null bei Altbeständen).</summary>
public sealed record ActiveModelRecord(
    int Id, string ModelName, DateTime TrainedOn, int TrainingEventCount, double Accuracy, string ModelFilePath, string? ModelSha256, string? MetaSha256);

/// <summary>Datenzugriff des Bewertungsdienstes (Issue #70). Liest das Ledger, schreibt ausschließlich in <c>FileAuditEventScores</c> und <c>MlModelMetadata</c>.</summary>
public interface IMlScoringStore
{
    /// <summary>Unbewertete Ereignisse (ab <paramref name="notBefore"/>, eingefügt bis <paramref name="ingestedBefore"/>), älteste zuerst.</summary>
    Task<IReadOnlyList<AuditActivity>> GetUnscoredAsync(DateTime notBefore, DateTime ingestedBefore, int max, CancellationToken ct);

    /// <summary>Anzahl unbewerteter Ereignisse ab <paramref name="notBefore"/>.</summary>
    Task<long> CountUnscoredAsync(DateTime notBefore, CancellationToken ct);

    /// <summary>Ereignisse der Subjekte im Zeitraum (<paramref name="from"/>, <paramref name="to"/>] als Serienkontext.</summary>
    Task<IReadOnlyList<AuditActivity>> GetSubjectContextAsync(IReadOnlyCollection<long> subjectIds, DateTime from, DateTime to, CancellationToken ct);

    /// <summary>
    /// Trainingshistorie ab <paramref name="from"/>, höchstens <paramref name="max"/> jüngste Ereignisse. Ereignisse unter einem
    /// der <paramref name="excludedPathSegments"/> (<see cref="MlSettings.ExcludedPathSegments"/>) werden schon vor der Obergrenze
    /// ausgenommen, damit Generatorverkehr das Fenster nicht füllt.
    /// </summary>
    Task<IReadOnlyList<AuditActivity>> GetTrainingHistoryAsync(DateTime from, int max, IReadOnlyCollection<string> excludedPathSegments, CancellationToken ct);

    /// <summary>Fügt Bewertungen ein (idempotent: vorhandene Zeilen bleiben unverändert); liefert die Zahl neuer Zeilen.</summary>
    Task<int> InsertScoresAsync(IReadOnlyList<ActivityScore> scores, DateTime scoredOn, CancellationToken ct);

    /// <summary>Aktives Modell eines Namens oder null.</summary>
    Task<ActiveModelRecord?> GetActiveModelAsync(string modelName, CancellationToken ct);

    /// <summary>Trägt ein neues Modell als aktiv ein und deaktiviert das bisherige (eine Transaktion).</summary>
    Task RecordModelAsync(string modelName, DateTime trainedOn, int trainingEventCount, double accuracy, string modelFilePath,
        string modelSha256, string metaSha256, CancellationToken ct);
}

/// <summary>SQL-Server-Implementierung von <see cref="IMlScoringStore"/> (Rechte: role_webapp, Migration 012).</summary>
public sealed class SqlMlScoringStore(string connectionString) : IMlScoringStore
{
    private const string Columns = "e.Id, e.SubjectId, e.MonitoredShareId, e.Action, e.FilePath, e.Timestamp";

    /// <inheritdoc />
    public Task<IReadOnlyList<AuditActivity>> GetUnscoredAsync(DateTime notBefore, DateTime ingestedBefore, int max, CancellationToken ct) =>
        QueryAsync(
            $"""
            SELECT TOP (@Max) {Columns}
            FROM dbo.FileAuditEvents e
            WHERE e.Timestamp >= @NotBefore AND e.IngestTime <= @IngestedBefore
              AND NOT EXISTS (SELECT 1 FROM dbo.FileAuditEventScores s WHERE s.FileAuditEventId = e.Id)
            ORDER BY e.Timestamp, e.Id
            """,
            ct,
            Int("@Max", max), Time("@NotBefore", notBefore), Time("@IngestedBefore", ingestedBefore));

    /// <inheritdoc />
    public async Task<long> CountUnscoredAsync(DateTime notBefore, CancellationToken ct)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            """
            SELECT COUNT_BIG(*) FROM dbo.FileAuditEvents e
            WHERE e.Timestamp >= @NotBefore
              AND NOT EXISTS (SELECT 1 FROM dbo.FileAuditEventScores s WHERE s.FileAuditEventId = e.Id)
            """,
            connection);
        cmd.Parameters.Add(Time("@NotBefore", notBefore));
        return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0L);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<AuditActivity>> GetSubjectContextAsync(IReadOnlyCollection<long> subjectIds, DateTime from, DateTime to, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(subjectIds);
        if (subjectIds.Count == 0)
            return Task.FromResult<IReadOnlyList<AuditActivity>>([]);
        return QueryAsync(
            $"""
            SELECT {Columns}
            FROM dbo.FileAuditEvents e
            WHERE e.SubjectId IN (SELECT CAST(value AS BIGINT) FROM OPENJSON(@Ids))
              AND e.Timestamp > @From AND e.Timestamp <= @To
            """,
            ct,
            Json("@Ids", JsonSerializer.Serialize(subjectIds)), Time("@From", from), Time("@To", to));
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<AuditActivity>> GetTrainingHistoryAsync(DateTime from, int max, IReadOnlyCollection<string> excludedPathSegments, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(excludedPathSegments);
        var parameters = new List<SqlParameter> { Int("@Max", max), Time("@From", from) };
        var filter = new System.Text.StringBuilder();
        var index = 0;
        foreach (var segment in excludedPathSegments.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()))
        {
            // LIKE-Sonderzeichen (auch "_") maskieren; Segment mitten im Pfad oder als letztes Pfadsegment
            var escaped = segment.Replace("!", "!!", StringComparison.Ordinal).Replace("%", "!%", StringComparison.Ordinal)
                .Replace("_", "!_", StringComparison.Ordinal).Replace("[", "![", StringComparison.Ordinal);
            filter.Append(CultureInfo.InvariantCulture,
                $" AND e.FilePath NOT LIKE @Ex{index}Mid ESCAPE '!' AND e.FilePath NOT LIKE @Ex{index}End ESCAPE '!'");
            parameters.Add(new SqlParameter($"@Ex{index}Mid", SqlDbType.NVarChar, 1100) { Value = $@"%\{escaped}\%" });
            parameters.Add(new SqlParameter($"@Ex{index}End", SqlDbType.NVarChar, 1100) { Value = $@"%\{escaped}" });
            index++;
        }

        return QueryAsync(
            $"""
            SELECT TOP (@Max) {Columns}
            FROM dbo.FileAuditEvents e
            WHERE e.Timestamp >= @From{filter}
            ORDER BY e.Timestamp DESC, e.Id DESC
            """,
            ct,
            [.. parameters]);
    }

    /// <inheritdoc />
    public async Task<int> InsertScoresAsync(IReadOnlyList<ActivityScore> scores, DateTime scoredOn, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(scores);
        if (scores.Count == 0)
            return 0;
        var rows = JsonSerializer.Serialize(scores.Select(s => new { i = s.EventId, s = s.AnomalyScore, r = s.RiskLevel, x = s.IsSuspicious, v = s.ModelVersion }));
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            """
            INSERT INTO dbo.FileAuditEventScores (FileAuditEventId, AnomalyScore, RiskLevel, IsSuspicious, ScoredOn, ModelVersion)
            SELECT j.Id, j.Score, j.RiskLevel, j.Suspicious, @ScoredOn, j.Version
            FROM OPENJSON(@Rows) WITH (Id BIGINT '$.i', Score FLOAT '$.s', RiskLevel NVARCHAR(50) '$.r',
                                       Suspicious BIT '$.x', Version NVARCHAR(100) '$.v') j
            WHERE EXISTS (SELECT 1 FROM dbo.FileAuditEvents e WHERE e.Id = j.Id)
              AND NOT EXISTS (SELECT 1 FROM dbo.FileAuditEventScores s WITH (UPDLOCK, HOLDLOCK) WHERE s.FileAuditEventId = j.Id)
            """,
            connection);
        cmd.Parameters.Add(Json("@Rows", rows));
        cmd.Parameters.Add(Time("@ScoredOn", scoredOn));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<ActiveModelRecord?> GetActiveModelAsync(string modelName, CancellationToken ct)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            """
            SELECT TOP (1) Id, ModelName, TrainedOn, TrainingEventCount, Accuracy, ModelFilePath, ModelSha256, MetaSha256
            FROM dbo.MlModelMetadata WHERE ModelName = @Name AND IsActive = 1
            """,
            connection);
        cmd.Parameters.Add(new SqlParameter("@Name", SqlDbType.NVarChar, 256) { Value = modelName });
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
            return null;
        return new ActiveModelRecord(
            reader.GetInt32(0), reader.GetString(1), DateTime.SpecifyKind(reader.GetDateTime(2), DateTimeKind.Utc),
            reader.GetInt32(3), reader.GetDouble(4), reader.GetString(5),
            reader.IsDBNull(6) ? null : reader.GetString(6), reader.IsDBNull(7) ? null : reader.GetString(7));
    }

    /// <inheritdoc />
    public async Task RecordModelAsync(string modelName, DateTime trainedOn, int trainingEventCount, double accuracy, string modelFilePath,
        string modelSha256, string metaSha256, CancellationToken ct)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqlTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            """
            UPDATE dbo.MlModelMetadata SET IsActive = 0 WHERE ModelName = @Name AND IsActive = 1;
            INSERT INTO dbo.MlModelMetadata (ModelName, TrainedOn, TrainingEventCount, Accuracy, ModelFilePath, IsActive, ModelSha256, MetaSha256)
            VALUES (@Name, @TrainedOn, @Count, @Accuracy, @Path, 1, @ModelSha, @MetaSha);
            """,
            connection,
            tx);
        cmd.Parameters.Add(new SqlParameter("@Name", SqlDbType.NVarChar, 256) { Value = modelName });
        cmd.Parameters.Add(Time("@TrainedOn", trainedOn));
        cmd.Parameters.Add(Int("@Count", trainingEventCount));
        cmd.Parameters.Add(new SqlParameter("@Accuracy", SqlDbType.Float) { Value = accuracy });
        cmd.Parameters.Add(new SqlParameter("@Path", SqlDbType.NVarChar, -1) { Value = modelFilePath });
        cmd.Parameters.Add(new SqlParameter("@ModelSha", SqlDbType.Char, 64) { Value = modelSha256 });
        cmd.Parameters.Add(new SqlParameter("@MetaSha", SqlDbType.Char, 64) { Value = metaSha256 });
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<AuditActivity>> QueryAsync(string sql, CancellationToken ct, params SqlParameter[] parameters)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(sql, connection) { CommandTimeout = 120 };
        cmd.Parameters.AddRange(parameters);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var result = new List<AuditActivity>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            result.Add(new AuditActivity(
                reader.GetInt64(0), reader.GetInt64(1), reader.GetInt32(2), reader.GetString(3), reader.GetString(4),
                DateTime.SpecifyKind(reader.GetDateTime(5), DateTimeKind.Utc)));
        }

        return result;
    }

    private static SqlParameter Int(string name, int value) => new(name, SqlDbType.Int) { Value = value };

    private static SqlParameter Time(string name, DateTime value) => new(name, SqlDbType.DateTime2) { Value = value };

    private static SqlParameter Json(string name, string value) => new(name, SqlDbType.NVarChar, -1) { Value = value };
}
