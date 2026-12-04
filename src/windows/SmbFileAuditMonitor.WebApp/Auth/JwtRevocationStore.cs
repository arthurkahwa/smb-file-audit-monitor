using System.Collections.Concurrent;
using System.Data;
using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Art einer Sperre.</summary>
public enum JwtRevocationKind
{
    /// <summary>Einzelnes Token, Schlüssel ist die <c>jti</c>.</summary>
    Token,

    /// <summary>Alle bis <see cref="JwtRevocation.RevokedOn"/> ausgestellten Token eines Benutzers, Schlüssel ist der Anmeldename.</summary>
    User,
}

/// <summary>Eine gespeicherte Sperre; nach <paramref name="ExpiresOn"/> ist sie bedeutungslos und wird entfernt.</summary>
public sealed record JwtRevocation(JwtRevocationKind Kind, string Key, DateTimeOffset RevokedOn, DateTimeOffset ExpiresOn);

/// <summary>Dauerhafte Ablage der Sperrliste (Issue #71).</summary>
public interface IJwtRevocationStore
{
    /// <summary>Speichert eine Sperre; eine vorhandene Sperre mit gleicher Art und gleichem Schlüssel wird überschrieben.</summary>
    Task AddAsync(JwtRevocation revocation, CancellationToken cancellationToken);

    /// <summary>Entfernt abgelaufene Sperren und liefert alle noch gültigen.</summary>
    Task<IReadOnlyList<JwtRevocation>> LoadActiveAsync(DateTimeOffset now, CancellationToken cancellationToken);
}

/// <summary>Ablage im Speicher: nur für Tests und den Workstation-Betrieb ohne Datenbank.</summary>
public sealed class InMemoryJwtRevocationStore : IJwtRevocationStore
{
    private readonly ConcurrentDictionary<(JwtRevocationKind, string), JwtRevocation> _entries = new();

    /// <inheritdoc />
    public Task AddAsync(JwtRevocation revocation, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        _entries[(revocation.Kind, Normalize(revocation))] = revocation;
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<JwtRevocation>> LoadActiveAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        foreach (var (key, entry) in _entries)
        {
            if (entry.ExpiresOn <= now)
            {
                _entries.TryRemove(key, out _);
            }
        }

        return Task.FromResult<IReadOnlyList<JwtRevocation>>([.. _entries.Values]);
    }

    private static string Normalize(JwtRevocation r) => r.Kind == JwtRevocationKind.User ? r.Key.ToUpperInvariant() : r.Key;
}

/// <summary>
/// Ablage in <c>dbo.JwtRevocations</c> (Migration 012). Benutzernamen werden in Großschreibung gespeichert, damit eine
/// Sperre unabhängig von der Schreibweise bei der Anmeldung greift. Gespeichert wird nur der Anmeldename eines
/// Plattformbenutzers (wie im <c>AppAuditLog</c>), höchstens 24 h lang.
/// </summary>
public sealed class SqlJwtRevocationStore(string connectionString) : IJwtRevocationStore
{
    private const int MaxKeyLength = 256;

    /// <inheritdoc />
    public async Task AddAsync(JwtRevocation revocation, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        var key = revocation.Kind == JwtRevocationKind.User ? revocation.Key.ToUpperInvariant() : revocation.Key;
        if (key.Length > MaxKeyLength)
        {
            throw new ArgumentException("Schlüssel der Sperre ist zu lang.", nameof(revocation));
        }

        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        // UPDATE vor INSERT unter Sperre: wiederholte Sperren desselben Schlüssels sind idempotent
        await using var cmd = new SqlCommand(
            """
            SET XACT_ABORT ON;
            BEGIN TRANSACTION;
            UPDATE dbo.JwtRevocations WITH (UPDLOCK, HOLDLOCK)
               SET RevokedOn = @RevokedOn, ExpiresOn = IIF(ExpiresOn > @ExpiresOn, ExpiresOn, @ExpiresOn)
             WHERE RevocationKind = @Kind AND RevocationKey = @Key;
            IF @@ROWCOUNT = 0
                INSERT INTO dbo.JwtRevocations (RevocationKind, RevocationKey, RevokedOn, ExpiresOn)
                VALUES (@Kind, @Key, @RevokedOn, @ExpiresOn);
            COMMIT TRANSACTION;
            """,
            connection);
        cmd.Parameters.Add(new SqlParameter("@Kind", SqlDbType.NVarChar, 10) { Value = revocation.Kind.ToString() });
        cmd.Parameters.Add(new SqlParameter("@Key", SqlDbType.NVarChar, MaxKeyLength) { Value = key });
        cmd.Parameters.Add(new SqlParameter("@RevokedOn", SqlDbType.DateTime2) { Value = revocation.RevokedOn.UtcDateTime });
        cmd.Parameters.Add(new SqlParameter("@ExpiresOn", SqlDbType.DateTime2) { Value = revocation.ExpiresOn.UtcDateTime });
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<JwtRevocation>> LoadActiveAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        var result = new List<JwtRevocation>();
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new SqlCommand(
            """
            DELETE FROM dbo.JwtRevocations WHERE ExpiresOn <= @Now;
            SELECT RevocationKind, RevocationKey, RevokedOn, ExpiresOn FROM dbo.JwtRevocations;
            """,
            connection);
        cmd.Parameters.Add(new SqlParameter("@Now", SqlDbType.DateTime2) { Value = now.UtcDateTime });
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (!Enum.TryParse<JwtRevocationKind>(reader.GetString(0), out var kind))
            {
                continue;
            }

            result.Add(new JwtRevocation(kind, reader.GetString(1), Utc(reader.GetDateTime(2)), Utc(reader.GetDateTime(3))));
        }

        return result;
    }

    private static DateTimeOffset Utc(DateTime value) => new(DateTime.SpecifyKind(value, DateTimeKind.Utc));
}
