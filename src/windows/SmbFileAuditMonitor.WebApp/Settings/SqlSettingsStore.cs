using System.Data;
using System.Text.Json;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Settings;

namespace SmbFileAuditMonitor.WebApp.Settings;

/// <summary>
/// Ablage in <c>dbo.AppSettings</c>. Jede tatsächliche Änderung schreibt in derselben Transaktion einen Eintrag
/// <c>SettingChanged</c> ins <c>AppAuditLog</c> (Akteur, Herkunfts-IP, alter und neuer Wert). Schlägt ein Schritt fehl,
/// wird der gesamte Auftrag zurückgerollt.
/// </summary>
public sealed class SqlSettingsStore(string connectionString) : ISettingsStore
{
    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, StoredSetting>> GetAllAsync(CancellationToken cancellationToken)
    {
        var result = new Dictionary<string, StoredSetting>(StringComparer.Ordinal);
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var cmd = new SqlCommand("SELECT SettingKey, SettingValue, ChangedBy, ChangedOn FROM dbo.AppSettings", connection);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            result[reader.GetString(0)] = new StoredSetting(
                reader.GetString(1), reader.GetString(2), DateTime.SpecifyKind(reader.GetDateTime(3), DateTimeKind.Utc));
        }

        return result;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<SettingChange>> ApplyAsync(
        IReadOnlyDictionary<string, string?> values, string actor, string? sourceIp, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(values);
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);

        // Vorab prüfen statt still abschneiden: SqlParameter kürzt zu lange Werte sonst stillschweigend
        foreach (var (key, value) in values)
        {
            if (string.IsNullOrEmpty(key) || key.Length > SettingsCatalog.MaxKeyLength || value?.Length > SettingsCatalog.MaxValueLength)
            {
                throw new ArgumentException("Schlüssel oder Wert überschreitet die zulässige Länge.", nameof(values));
            }
        }

        var changes = new List<SettingChange>();
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var tx = (SqlTransaction)await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken).ConfigureAwait(false);
        try
        {
            foreach (var (key, value) in values.OrderBy(v => v.Key, StringComparer.Ordinal)) // feste Sperrreihenfolge
            {
                var old = await ReadLockedAsync(connection, tx, key, cancellationToken).ConfigureAwait(false);
                if (old == value)
                {
                    continue;
                }

                await WriteAsync(connection, tx, key, old, value, actor, cancellationToken).ConfigureAwait(false);
                await AuditAsync(connection, tx, key, old, value, actor, sourceIp, cancellationToken).ConfigureAwait(false);
                changes.Add(new SettingChange(key, old, value));
            }

            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        return changes;
    }

    private static async Task<string?> ReadLockedAsync(SqlConnection connection, SqlTransaction tx, string key, CancellationToken ct)
    {
        // UPDLOCK + HOLDLOCK: zwei gleichzeitige Admins sehen nie denselben alten Wert
        await using var cmd = new SqlCommand(
            "SELECT SettingValue FROM dbo.AppSettings WITH (UPDLOCK, HOLDLOCK) WHERE SettingKey = @Key", connection, tx);
        cmd.Parameters.Add(Text("@Key", key, SettingsCatalog.MaxKeyLength));
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
    }

    private static async Task WriteAsync(
        SqlConnection connection, SqlTransaction tx, string key, string? old, string? value, string actor, CancellationToken ct)
    {
        var sql = (old, value) switch
        {
            (_, null) => "DELETE FROM dbo.AppSettings WHERE SettingKey = @Key",
            (null, _) => "INSERT INTO dbo.AppSettings (SettingKey, SettingValue, ChangedBy) VALUES (@Key, @Value, @Actor)",
            _ => "UPDATE dbo.AppSettings SET SettingValue = @Value, ChangedBy = @Actor, ChangedOn = SYSUTCDATETIME() WHERE SettingKey = @Key",
        };
        await using var cmd = new SqlCommand(sql, connection, tx);
        cmd.Parameters.Add(Text("@Key", key, SettingsCatalog.MaxKeyLength));
        cmd.Parameters.Add(Text("@Value", value, SettingsCatalog.MaxValueLength));
        cmd.Parameters.Add(Text("@Actor", Truncate(actor, 256), 256));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task AuditAsync(
        SqlConnection connection, SqlTransaction tx, string key, string? old, string? value, string actor, string? sourceIp, CancellationToken ct)
    {
        await using var cmd = new SqlCommand(
            """
            INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, SourceIpAddress, Result)
            VALUES (@Actor, N'SettingChanged', N'Setting', @Key, @Detail, @Ip, N'Success')
            """,
            connection, tx);
        cmd.Parameters.Add(Text("@Actor", Truncate(actor, 256), 256));
        cmd.Parameters.Add(Text("@Key", key, 256));
        cmd.Parameters.Add(Text("@Detail", JsonSerializer.Serialize(new AuditDetail(old, value)), -1));
        cmd.Parameters.Add(Text("@Ip", sourceIp is null ? null : Truncate(sourceIp, 45), 45));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];

    private static SqlParameter Text(string name, string? value, int size) =>
        new(name, SqlDbType.NVarChar, size) { Value = (object?)value ?? DBNull.Value };

    // Feldnamen im JSON klein geschrieben: {"oldValue":…,"newValue":…}
    private sealed record AuditDetail(
        [property: System.Text.Json.Serialization.JsonPropertyName("oldValue")] string? OldValue,
        [property: System.Text.Json.Serialization.JsonPropertyName("newValue")] string? NewValue);
}
