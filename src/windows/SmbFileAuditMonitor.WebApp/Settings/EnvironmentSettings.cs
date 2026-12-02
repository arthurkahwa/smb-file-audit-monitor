using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.WebApp.Settings;

/// <summary>Nur lesbarer Eintrag der Umgebungssicht; <c>Value</c> ist <c>null</c>, wenn der Schlüssel nicht gesetzt ist.</summary>
public sealed record EnvironmentSettingDto(string Key, string Label, string? Value);

/// <summary>
/// Die fünf umgebungsspezifischen Schlüssel (Spec 0.3), ausschließlich lesend und ohne Geheimnisse: Von der
/// Verbindungszeichenfolge erscheinen nur Server und Datenbank, nie Anmeldename oder Kennwort.
/// </summary>
public static class EnvironmentSettings
{
    private const string ConnectionKey = "ConnectionStrings:FileAudit";

    private static readonly (string Key, string Label)[] Keys =
    [
        ("Auth:Ldap:Server", "AD-Domäne (LDAPS)"),
        (ConnectionKey, "SQL-Server / Datenbank"),
        ("WatcherSettings:WebAppNotifyUrl", "Benachrichtigungs-URL der Watcher"),
        ("LedgerSettings:DigestStorageTarget", "WORM-Ablage der Ledger-Digests"),
        ("Paths:LogDirectory", "Protokoll-/Archivpfad"),
    ];

    /// <summary>Liest die Schlüssel aus der wirksamen Konfiguration.</summary>
    public static IReadOnlyList<EnvironmentSettingDto> Read(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return Keys.Select(k => new EnvironmentSettingDto(k.Key, k.Label,
            k.Key == ConnectionKey ? ServerPortion(configuration[k.Key]) : Blank(configuration[k.Key]))).ToList();
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    private static string? ServerPortion(string? connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return null;
        }

        try
        {
            var builder = new SqlConnectionStringBuilder(connectionString);
            return string.IsNullOrEmpty(builder.InitialCatalog) ? builder.DataSource : $"{builder.DataSource} / {builder.InitialCatalog}";
        }
        catch (ArgumentException)
        {
            return "ungültig"; // Inhalt nie ausgeben: er könnte ein Kennwort enthalten
        }
        catch (FormatException)
        {
            return "ungültig";
        }
        catch (KeyNotFoundException)
        {
            return "ungültig";
        }
    }
}
