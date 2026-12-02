using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Legt im Test-Container einen SQL-Login an, der ausschließlich Mitglied der angegebenen Rolle ist (Standard <c>role_watcher</c>),
/// damit die Tests die tatsächlich vergebenen Rechte prüfen und nicht die von <c>sa</c>.
/// </summary>
internal static class WatcherLogin
{
    /// <summary>Standard-Login der Tests.</summary>
    public const string DefaultName = "sfam_test_watcher";

    /// <summary>Zweiter Login für Tests mit fremdem Watcher.</summary>
    public const string OtherName = "sfam_test_watcher2";

    /// <summary>Login nur in <c>role_webapp</c> (Admin-Seite).</summary>
    public const string WebappName = "sfam_test_webapp";

    /// <summary>Login ohne Rolle; erhält in Tests einzelne EXECUTE-Rechte direkt.</summary>
    public const string NoRoleName = "sfam_test_norole";

    private const string Password = "Wa7cher!Test-Pw-2026-xK9q";

    /// <summary>Stellt Login, Datenbankbenutzer und Rollenmitgliedschaft sicher; liefert die Verbindungszeichenfolge.</summary>
    public static async Task<string> EnsureAsync(
        string adminConnectionString, string loginName = DefaultName, string? role = "role_watcher")
    {
        var admin = new SqlConnectionStringBuilder(adminConnectionString);
        var database = admin.InitialCatalog;

        admin.InitialCatalog = "master";
        await ExecuteAsync(admin.ConnectionString, $"""
            IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'{loginName}')
                CREATE LOGIN {loginName} WITH PASSWORD = N'{Password}', CHECK_POLICY = OFF;
            """);

        admin.InitialCatalog = database;
        await ExecuteAsync(admin.ConnectionString, $"""
            IF USER_ID(N'{loginName}') IS NULL CREATE USER {loginName} FOR LOGIN {loginName};
            """);
        if (role is not null)
        {
            await ExecuteAsync(admin.ConnectionString, $"""
                IF IS_ROLEMEMBER(N'{role}', N'{loginName}') = 0 ALTER ROLE {role} ADD MEMBER {loginName};
                """);
        }

        return new SqlConnectionStringBuilder(admin.ConnectionString)
        {
            UserID = loginName,
            Password = Password,
            IntegratedSecurity = false,
            Pooling = false,
        }.ConnectionString;
    }

    private static async Task ExecuteAsync(string connectionString, string sql)
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);
        await cmd.ExecuteNonQueryAsync();
    }
}
