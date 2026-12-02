using Microsoft.Data.Sqlite;

namespace SmbFileAuditMonitor.Shared.Reconciliation;

/// <summary>Konfiguration des eingebetteten Abgleichsspeichers.</summary>
public sealed class ReconciliationStoreOptions
{
    /// <summary>Pfad der SQLite-Datei; liegt wie der Spool auf einem lokalen, geschützten Volume.</summary>
    public required string Path { get; init; }
}

/// <summary>
/// SQLite-Implementierung von <see cref="IBaselineStore"/> und <see cref="ICoverageStore"/>. Alle Anweisungen sind
/// parametrisiert; das Manifest wird in einer Transaktion ersetzt. Enthält Pfade, Größen, Zeiten und Hashes, keine
/// Identitäten. Zugriff serialisiert über ein Gate (eine Verbindung).
/// </summary>
public sealed class SqliteReconciliationStore : IBaselineStore, ICoverageStore, IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>Öffnet oder erzeugt den Speicher.</summary>
    /// <exception cref="ArgumentException">Leerer Pfad.</exception>
    public SqliteReconciliationStore(ReconciliationStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Path);
        _connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = options.Path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        _connection.Open();

        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            CREATE TABLE IF NOT EXISTS BaselineEntries (
                ShareId INTEGER NOT NULL,
                CanonicalPath TEXT NOT NULL,
                DisplayPath TEXT NOT NULL,
                IsDirectory INTEGER NOT NULL,
                Length INTEGER NOT NULL,
                LastWriteTicks INTEGER NOT NULL,
                Sha256 TEXT NULL,
                PRIMARY KEY (ShareId, CanonicalPath)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS BaselineUncertain (
                ShareId INTEGER NOT NULL,
                Directory TEXT NOT NULL,
                PRIMARY KEY (ShareId, Directory)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS BaselineMeta (
                ShareId INTEGER NOT NULL PRIMARY KEY,
                CapturedTicks INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS Coverage (
                ShareId INTEGER NOT NULL PRIMARY KEY,
                LastSeenRecordId INTEGER NULL,
                LastMonitoredTicks INTEGER NULL,
                LastReconciledTicks INTEGER NULL,
                ReconstructedThroughTicks INTEGER NULL,
                KnownLostRecords INTEGER NOT NULL DEFAULT 0);
            """;
        cmd.ExecuteNonQuery();
    }

    /// <inheritdoc />
    public async Task<BaselineManifest?> LoadAsync(int shareId, int maxEntries, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            long captured;
            using (var meta = _connection.CreateCommand())
            {
                meta.CommandText = "SELECT CapturedTicks FROM BaselineMeta WHERE ShareId = $s";
                meta.Parameters.AddWithValue("$s", shareId);
                if (meta.ExecuteScalar() is not long ticks)
                    return null;
                captured = ticks;
            }

            using (var count = _connection.CreateCommand())
            {
                count.CommandText = "SELECT COUNT(*) FROM BaselineEntries WHERE ShareId = $s";
                count.Parameters.AddWithValue("$s", shareId);
                if ((long)count.ExecuteScalar()! > maxEntries)
                    throw new InvalidDataException("Das Baseline-Manifest überschreitet die Obergrenze.");
            }

            var entries = new List<BaselineEntry>();
            using (var cmd = _connection.CreateCommand())
            {
                cmd.CommandText = """
                    SELECT CanonicalPath, DisplayPath, IsDirectory, Length, LastWriteTicks, Sha256
                    FROM BaselineEntries WHERE ShareId = $s ORDER BY CanonicalPath
                    """;
                cmd.Parameters.AddWithValue("$s", shareId);
                using var reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    ct.ThrowIfCancellationRequested();
                    entries.Add(new BaselineEntry(
                        reader.GetString(0), reader.GetString(1), reader.GetInt64(2) != 0, reader.GetInt64(3),
                        FromTicks(reader.GetInt64(4)), reader.IsDBNull(5) ? null : reader.GetString(5)));
                }
            }

            var uncertain = new List<string>();
            using (var cmd = _connection.CreateCommand())
            {
                cmd.CommandText = "SELECT Directory FROM BaselineUncertain WHERE ShareId = $s ORDER BY Directory";
                cmd.Parameters.AddWithValue("$s", shareId);
                using var reader = cmd.ExecuteReader();
                while (reader.Read())
                    uncertain.Add(reader.GetString(0));
            }

            return new BaselineManifest(entries, uncertain, FromTicks(captured));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task ReplaceAsync(int shareId, BaselineManifest manifest, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var tx = _connection.BeginTransaction();
            Execute(tx, "DELETE FROM BaselineEntries WHERE ShareId = $s", ("$s", shareId));
            Execute(tx, "DELETE FROM BaselineUncertain WHERE ShareId = $s", ("$s", shareId));

            using (var insert = _connection.CreateCommand())
            {
                insert.Transaction = tx;
                insert.CommandText = """
                    INSERT OR REPLACE INTO BaselineEntries
                        (ShareId, CanonicalPath, DisplayPath, IsDirectory, Length, LastWriteTicks, Sha256)
                    VALUES ($s, $c, $d, $dir, $len, $lw, $h)
                    """;
                var pShare = insert.Parameters.Add("$s", SqliteType.Integer);
                var pCanon = insert.Parameters.Add("$c", SqliteType.Text);
                var pDisplay = insert.Parameters.Add("$d", SqliteType.Text);
                var pDir = insert.Parameters.Add("$dir", SqliteType.Integer);
                var pLen = insert.Parameters.Add("$len", SqliteType.Integer);
                var pLw = insert.Parameters.Add("$lw", SqliteType.Integer);
                var pHash = insert.Parameters.Add("$h", SqliteType.Text);
                foreach (var e in manifest.Entries)
                {
                    ct.ThrowIfCancellationRequested();
                    pShare.Value = shareId;
                    pCanon.Value = e.CanonicalPath;
                    pDisplay.Value = e.DisplayPath;
                    pDir.Value = e.IsDirectory ? 1 : 0;
                    pLen.Value = e.Length;
                    pLw.Value = ToTicks(e.LastWriteUtc);
                    pHash.Value = (object?)e.Sha256 ?? DBNull.Value;
                    insert.ExecuteNonQuery();
                }
            }

            foreach (var directory in manifest.UncertainDirectories)
                Execute(tx, "INSERT OR IGNORE INTO BaselineUncertain (ShareId, Directory) VALUES ($s, $d)",
                    ("$s", shareId), ("$d", directory));

            Execute(tx, """
                INSERT INTO BaselineMeta (ShareId, CapturedTicks) VALUES ($s, $t)
                ON CONFLICT (ShareId) DO UPDATE SET CapturedTicks = excluded.CapturedTicks
                """, ("$s", shareId), ("$t", ToTicks(manifest.CapturedOn)));
            tx.Commit();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task ApplyAsync(int shareId, IReadOnlyList<BaselineEntry> upserts, IReadOnlyList<string> removed,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(upserts);
        ArgumentNullException.ThrowIfNull(removed);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var tx = _connection.BeginTransaction();
            using (var meta = _connection.CreateCommand())
            {
                meta.Transaction = tx;
                meta.CommandText = "SELECT 1 FROM BaselineMeta WHERE ShareId = $s";
                meta.Parameters.AddWithValue("$s", shareId);
                if (meta.ExecuteScalar() is null)
                    return;
            }

            // '0' bzw. ']' folgen unmittelbar auf '/' bzw. '\': Bereichsabfragen treffen genau den Teilbaum über den Index
            foreach (var path in removed)
                Execute(tx, """
                    DELETE FROM BaselineEntries WHERE ShareId = $s AND (CanonicalPath = $p
                        OR (CanonicalPath >= $p || '\' AND CanonicalPath < $p || ']')
                        OR (CanonicalPath >= $p || '/' AND CanonicalPath < $p || '0'))
                    """, ("$s", shareId), ("$p", path));

            foreach (var e in upserts)
            {
                ct.ThrowIfCancellationRequested();
                Execute(tx, """
                    INSERT OR REPLACE INTO BaselineEntries
                        (ShareId, CanonicalPath, DisplayPath, IsDirectory, Length, LastWriteTicks, Sha256)
                    VALUES ($s, $c, $d, $dir, $len, $lw, $h)
                    """, ("$s", shareId), ("$c", e.CanonicalPath), ("$d", e.DisplayPath), ("$dir", e.IsDirectory ? 1 : 0),
                    ("$len", e.Length), ("$lw", ToTicks(e.LastWriteUtc)), ("$h", (object?)e.Sha256 ?? DBNull.Value));
            }
            tx.Commit();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<ShareCoverage?> GetAsync(int shareId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT LastSeenRecordId, LastMonitoredTicks, LastReconciledTicks, ReconstructedThroughTicks, KnownLostRecords
                FROM Coverage WHERE ShareId = $s
                """;
            cmd.Parameters.AddWithValue("$s", shareId);
            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
                return null;
            return new ShareCoverage(
                shareId,
                reader.IsDBNull(0) ? null : reader.GetInt64(0),
                reader.IsDBNull(1) ? null : FromTicks(reader.GetInt64(1)),
                reader.IsDBNull(2) ? null : FromTicks(reader.GetInt64(2)),
                reader.IsDBNull(3) ? null : FromTicks(reader.GetInt64(3)),
                reader.GetInt64(4));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task AdvanceMonitoredAsync(int shareId, long recordId, DateTime monitoredOn, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO Coverage (ShareId, LastSeenRecordId, LastMonitoredTicks) VALUES ($s, $r, $t)
                ON CONFLICT (ShareId) DO UPDATE SET
                    LastSeenRecordId = excluded.LastSeenRecordId,
                    LastMonitoredTicks = excluded.LastMonitoredTicks
                WHERE Coverage.LastSeenRecordId IS NULL OR excluded.LastSeenRecordId > Coverage.LastSeenRecordId
                """;
            cmd.Parameters.AddWithValue("$s", shareId);
            cmd.Parameters.AddWithValue("$r", recordId);
            cmd.Parameters.AddWithValue("$t", ToTicks(monitoredOn));
            cmd.ExecuteNonQuery();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task RecordReconciledAsync(int shareId, long? lastSeenRecordId, DateTime reconciledOn,
        DateTime reconstructedThroughOn, long knownLostRecords, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO Coverage (ShareId, LastSeenRecordId, LastReconciledTicks, ReconstructedThroughTicks, KnownLostRecords)
                VALUES ($s, $r, $rt, $th, $l)
                ON CONFLICT (ShareId) DO UPDATE SET
                    LastSeenRecordId = COALESCE($r, Coverage.LastSeenRecordId),
                    LastReconciledTicks = excluded.LastReconciledTicks,
                    ReconstructedThroughTicks = excluded.ReconstructedThroughTicks,
                    KnownLostRecords = excluded.KnownLostRecords
                """;
            cmd.Parameters.AddWithValue("$s", shareId);
            cmd.Parameters.AddWithValue("$r", lastSeenRecordId is { } r ? r : DBNull.Value);
            cmd.Parameters.AddWithValue("$rt", ToTicks(reconciledOn));
            cmd.Parameters.AddWithValue("$th", ToTicks(reconstructedThroughOn));
            cmd.Parameters.AddWithValue("$l", knownLostRecords);
            cmd.ExecuteNonQuery();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Schließt die Verbindung.</summary>
    public void Dispose()
    {
        _connection.Dispose();
        _gate.Dispose();
    }

    private void Execute(SqliteTransaction tx, string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
            cmd.Parameters.AddWithValue(name, value);
        cmd.ExecuteNonQuery();
    }

    private static long ToTicks(DateTime value) => value.Kind == DateTimeKind.Local ? value.ToUniversalTime().Ticks : value.Ticks;

    private static DateTime FromTicks(long ticks) => new(ticks, DateTimeKind.Utc);
}
