using Microsoft.Data.Sqlite;

namespace SmbFileAuditMonitor.Shared.Scrubbing;

/// <summary>Konfiguration des Scrub-Journals.</summary>
public sealed class ScrubJournalOptions
{
    /// <summary>Pfad der SQLite-Datei; liegt wie der Spool auf einem lokalen, geschützten Volume.</summary>
    public required string Path { get; init; }
}

/// <summary>Schreibseite des Scrub-Journals (Erzeuger, #42).</summary>
public interface IScrubJournalWriter
{
    /// <summary>
    /// Nimmt Einträge idempotent auf. Ein <see cref="ScrubRecordClass.Ledger"/>-Eintrag ersetzt einen vorhandenen
    /// <see cref="ScrubRecordClass.Noise"/>-Eintrag derselben RecordId, nie umgekehrt; ein vorhandener Ledger-Eintrag
    /// bleibt unverändert. Einträge bis einschließlich des Wasserzeichens werden ignoriert.
    /// </summary>
    /// <exception cref="ArgumentException">Ledger-Eintrag ohne EventKey (nichts wird geschrieben).</exception>
    Task AppendAsync(IReadOnlyCollection<ScrubJournalEntry> entries, CancellationToken ct);
}

/// <summary>
/// SQLite-Implementierung des Scrub-Journals (RecordId → EventKey bzw. Rauschen) mit persistentem Wasserzeichen.
/// Enthält nur RecordIds, Zeiten und EventKeys, nie Identitäten oder Pfade. Bestätigte Einträge (bis zum Wasserzeichen)
/// werden beim Anheben entfernt; der Bestand bleibt so klein.
/// </summary>
public sealed class SqliteScrubJournal : IScrubJournal, IScrubJournalWriter, IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>Öffnet oder erzeugt das Journal.</summary>
    /// <exception cref="ArgumentException">Leerer Pfad.</exception>
    public SqliteScrubJournal(ScrubJournalOptions options)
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
            CREATE TABLE IF NOT EXISTS JournalEntries (
                RecordId INTEGER NOT NULL PRIMARY KEY,
                CreatedTicks INTEGER NOT NULL,
                Class INTEGER NOT NULL,
                EventKey TEXT NULL);
            CREATE TABLE IF NOT EXISTS JournalMeta (
                Id INTEGER NOT NULL PRIMARY KEY CHECK (Id = 1),
                Watermark INTEGER NOT NULL);
            INSERT OR IGNORE INTO JournalMeta (Id, Watermark) VALUES (1, 0);
            """;
        cmd.ExecuteNonQuery();
    }

    /// <summary>Anzahl offener (noch nicht bestätigter) Einträge.</summary>
    public long Count
    {
        get
        {
            _gate.Wait();
            try
            {
                using var cmd = _connection.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM JournalEntries";
                return (long)cmd.ExecuteScalar()!;
            }
            finally
            {
                _gate.Release();
            }
        }
    }

    /// <inheritdoc />
    public async Task AppendAsync(IReadOnlyCollection<ScrubJournalEntry> entries, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Any(e => e.Class == ScrubRecordClass.Ledger && string.IsNullOrEmpty(e.EventKey)))
            throw new ArgumentException("Ledger-Einträge benötigen einen EventKey.", nameof(entries));
        if (entries.Count == 0)
            return;

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var tx = _connection.BeginTransaction();
            using var cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            // Ledger verdrängt Rauschen, sonst gewinnt der vorhandene Eintrag
            cmd.CommandText = """
                INSERT INTO JournalEntries (RecordId, CreatedTicks, Class, EventKey)
                SELECT $id, $ticks, $class, $key
                WHERE $id > (SELECT Watermark FROM JournalMeta WHERE Id = 1)
                ON CONFLICT (RecordId) DO UPDATE SET
                    CreatedTicks = excluded.CreatedTicks, Class = excluded.Class, EventKey = excluded.EventKey
                WHERE JournalEntries.Class = $noise AND excluded.Class = $ledger
                """;
            var id = cmd.Parameters.Add("$id", SqliteType.Integer);
            var ticks = cmd.Parameters.Add("$ticks", SqliteType.Integer);
            var cls = cmd.Parameters.Add("$class", SqliteType.Integer);
            var key = cmd.Parameters.Add("$key", SqliteType.Text);
            cmd.Parameters.AddWithValue("$noise", (int)ScrubRecordClass.Noise);
            cmd.Parameters.AddWithValue("$ledger", (int)ScrubRecordClass.Ledger);
            foreach (var e in entries)
            {
                ct.ThrowIfCancellationRequested();
                id.Value = e.RecordId;
                ticks.Value = DateTime.SpecifyKind(e.TimeCreatedUtc, DateTimeKind.Utc).Ticks;
                cls.Value = (int)e.Class;
                key.Value = e.Class == ScrubRecordClass.Ledger ? e.EventKey : DBNull.Value;
                cmd.ExecuteNonQuery();
            }
            tx.Commit();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<long> GetWatermarkAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT Watermark FROM JournalMeta WHERE Id = 1";
            return (long)cmd.ExecuteScalar()!;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ScrubJournalEntry>> ReadAfterAsync(long afterRecordId, int max, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(max);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT RecordId, CreatedTicks, Class, EventKey FROM JournalEntries
                WHERE RecordId > $after ORDER BY RecordId LIMIT $max
                """;
            cmd.Parameters.AddWithValue("$after", afterRecordId);
            cmd.Parameters.AddWithValue("$max", max);
            var result = new List<ScrubJournalEntry>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                result.Add(new ScrubJournalEntry(
                    reader.GetInt64(0),
                    new DateTime(reader.GetInt64(1), DateTimeKind.Utc),
                    (ScrubRecordClass)reader.GetInt32(2),
                    reader.IsDBNull(3) ? null : reader.GetString(3)));
            }
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task AdvanceWatermarkAsync(long recordId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var tx = _connection.BeginTransaction();
            using var cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                UPDATE JournalMeta SET Watermark = $w WHERE Id = 1 AND Watermark < $w;
                DELETE FROM JournalEntries WHERE RecordId <= (SELECT Watermark FROM JournalMeta WHERE Id = 1);
                """;
            cmd.Parameters.AddWithValue("$w", recordId);
            cmd.ExecuteNonQuery();
            tx.Commit();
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
}
