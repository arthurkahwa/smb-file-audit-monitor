using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>Konfiguration des Identitätspuffers.</summary>
public sealed class PendingIdentityStoreOptions
{
    /// <summary>Pfad der SQLite-Datei; liegt wie der Spool auf einem verschlüsselten Volume.</summary>
    public required string Path { get; init; }
}

/// <summary>
/// SQLite-Implementierung von <see cref="IPendingIdentityStore"/>. SID und Benutzername liegen ausschließlich
/// als Chiffrat von <see cref="IIdentityProtector"/> in der Datei; der <c>SubjectKey</c> ist als Zusatzdaten
/// gebunden, sodass ein Chiffrat nicht unter einem anderen Pseudonym eingesetzt werden kann.
/// <c>secure_delete</c> überschreibt gelöschte Einträge.
/// </summary>
public sealed class SqlitePendingIdentityStore : IPendingIdentityStore, IDisposable
{
    private readonly IIdentityProtector _protector;
    private readonly SqliteConnection _connection;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long _count;

    /// <summary>Öffnet oder erzeugt den Puffer und übernimmt den Bestand eines vorherigen Laufs.</summary>
    public SqlitePendingIdentityStore(PendingIdentityStoreOptions options, IIdentityProtector protector)
    {
        ArgumentNullException.ThrowIfNull(options);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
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
            PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS PendingIdentities (
                SubjectKey TEXT NOT NULL PRIMARY KEY,
                Payload BLOB NOT NULL,
                LastSeenTicks INTEGER NOT NULL,
                Version INTEGER NOT NULL);
            """;
        cmd.ExecuteNonQuery();
        cmd.CommandText = "SELECT COUNT(*) FROM PendingIdentities";
        _count = (long)cmd.ExecuteScalar()!;
    }

    /// <inheritdoc />
    public long Count => Interlocked.Read(ref _count);

    /// <inheritdoc />
    public async Task PutAsync(string subjectKey, SubjectIdentity identity, DateTime seenUtc, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subjectKey);
        ArgumentNullException.ThrowIfNull(identity);
        var payload = _protector.Protect(JsonSerializer.SerializeToUtf8Bytes(identity), Encoding.UTF8.GetBytes(subjectKey));

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO PendingIdentities (SubjectKey, Payload, LastSeenTicks, Version)
                VALUES ($key, $payload, $seen, 1)
                ON CONFLICT (SubjectKey) DO UPDATE SET
                    Payload = excluded.Payload,
                    LastSeenTicks = MAX(LastSeenTicks, excluded.LastSeenTicks),
                    Version = Version + 1;
                SELECT COUNT(*) FROM PendingIdentities;
                """;
            cmd.Parameters.AddWithValue("$key", subjectKey);
            cmd.Parameters.AddWithValue("$payload", payload);
            cmd.Parameters.AddWithValue("$seen", ToUtc(seenUtc).Ticks);
            Interlocked.Exchange(ref _count, (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    /// <exception cref="System.Security.Cryptography.CryptographicException">Eintrag nicht entschlüsselbar (falscher Schlüssel, Manipulation).</exception>
    public async Task<IReadOnlyList<PendingIdentity>> ReadBatchAsync(int max, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(max);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT SubjectKey, Payload, LastSeenTicks, Version FROM PendingIdentities ORDER BY rowid LIMIT $max";
            cmd.Parameters.AddWithValue("$max", max);
            var result = new List<PendingIdentity>();
            using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var key = reader.GetString(0);
                var plain = _protector.Unprotect((byte[])reader.GetValue(1), Encoding.UTF8.GetBytes(key));
                var identity = JsonSerializer.Deserialize<SubjectIdentity>(plain)
                    ?? throw new InvalidDataException("Ausstehende Identität ist leer.");
                result.Add(new PendingIdentity(key, identity, new DateTime(reader.GetInt64(2), DateTimeKind.Utc), reader.GetInt64(3)));
            }
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task RemoveAsync(PendingIdentity identity, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(identity);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                DELETE FROM PendingIdentities WHERE SubjectKey = $key AND Version = $version;
                SELECT COUNT(*) FROM PendingIdentities;
                """;
            cmd.Parameters.AddWithValue("$key", identity.SubjectKey);
            cmd.Parameters.AddWithValue("$version", identity.Version);
            Interlocked.Exchange(ref _count, (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!);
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

    private static DateTime ToUtc(DateTime value) => value.Kind switch
    {
        DateTimeKind.Utc => value,
        DateTimeKind.Local => value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(value, DateTimeKind.Utc),
    };
}
