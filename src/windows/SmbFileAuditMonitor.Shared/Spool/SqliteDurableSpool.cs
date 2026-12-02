using System.Text.Json;
using Microsoft.Data.Sqlite;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Spool;

/// <summary>Konfiguration des Spools (Spec 3b.12, <c>CollectionEngine:Spool</c>).</summary>
public sealed class SpoolOptions
{
    /// <summary>Pfad der SQLite-Datei; muss auf einem verschlüsselten Volume liegen.</summary>
    public required string Path { get; init; }

    /// <summary>Kapazität als Summe der Nutzdaten in Byte.</summary>
    public long MaxSizeBytes { get; init; } = 2048L * 1024 * 1024;

    /// <summary>Hochwassermarke in Prozent von <see cref="MaxSizeBytes"/>.</summary>
    public int HighWaterMarkPct { get; init; } = 80;
}

/// <summary>
/// Single-File-SQLite-Queue im WAL-Modus. Nutzdaten sind pseudonymisierte <see cref="PendingAuditEvent"/>s.
/// </summary>
public sealed class SqliteDurableSpool : IDurableSpool, IDisposable
{
    private readonly SpoolOptions _options;
    private readonly SqliteConnection _connection;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long _depth;
    private long _bytes;

    /// <summary>Öffnet oder erzeugt den Spool und liest den Bestand eines vorherigen Laufs.</summary>
    public SqliteDurableSpool(SpoolOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = options.Path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        _connection.Open();

        Execute("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            CREATE TABLE IF NOT EXISTS Spool (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                EventKey TEXT NOT NULL UNIQUE,
                Payload TEXT NOT NULL);
            """);

        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*), COALESCE(SUM(LENGTH(Payload)), 0) FROM Spool";
        using var reader = cmd.ExecuteReader();
        reader.Read();
        _depth = reader.GetInt64(0);
        _bytes = reader.GetInt64(1);
    }

    /// <inheritdoc />
    public long Depth => Interlocked.Read(ref _depth);

    /// <inheritdoc />
    public bool IsAboveHighWaterMark =>
        Interlocked.Read(ref _bytes) * 100 >= _options.MaxSizeBytes * _options.HighWaterMarkPct;

    /// <inheritdoc />
    public async Task EnqueueAsync(PendingAuditEvent e, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(e);
        var payload = JsonSerializer.Serialize(e);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_bytes >= _options.MaxSizeBytes)
                throw new SpoolFullException();

            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "INSERT OR IGNORE INTO Spool (EventKey, Payload) VALUES ($key, $payload)";
            cmd.Parameters.AddWithValue("$key", e.EventKey);
            cmd.Parameters.AddWithValue("$payload", payload);
            if (await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1)
            {
                Interlocked.Increment(ref _depth);
                Interlocked.Add(ref _bytes, System.Text.Encoding.UTF8.GetByteCount(payload));
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<SpooledEvent>> DequeueBatchAsync(int max, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(max);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT Id, Payload FROM Spool ORDER BY Id LIMIT $max";
            cmd.Parameters.AddWithValue("$max", max);
            var result = new List<SpooledEvent>();
            using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var payload = JsonSerializer.Deserialize<PendingAuditEvent>(reader.GetString(1))
                    ?? throw new InvalidDataException($"Spool-Eintrag {reader.GetInt64(0)} ist leer.");
                result.Add(new SpooledEvent(reader.GetInt64(0), payload));
            }
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task CommitAsync(IEnumerable<long> ids, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(ids);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var tx = _connection.BeginTransaction();
            using var cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "DELETE FROM Spool WHERE Id = $id RETURNING LENGTH(Payload)";
            var idParam = cmd.Parameters.Add("$id", SqliteType.Integer);

            long removed = 0, removedBytes = 0;
            foreach (var id in ids)
            {
                idParam.Value = id;
                if (await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is long length)
                {
                    removed++;
                    removedBytes += length;
                }
            }
            tx.Commit();
            Interlocked.Add(ref _depth, -removed);
            Interlocked.Add(ref _bytes, -removedBytes);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _connection.Dispose();
        _gate.Dispose();
    }

    private void Execute(string sql)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
