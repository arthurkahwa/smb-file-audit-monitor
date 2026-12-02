using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>Führt SQL-Skripte aus dem Ausgabeordner <c>Sql/</c> batchweise (GO-getrennt) aus.</summary>
internal static partial class SqlScript
{
    /// <summary>Pfad eines mitkopierten Skripts relativ zu <c>Sql/</c>.</summary>
    public static string PathOf(string relative) => Path.Combine(AppContext.BaseDirectory, "Sql", relative);

    /// <summary>
    /// Spielt das Skript über die angegebene Verbindung ein. <paramref name="sessionPrologue"/> wird vorher als eigener
    /// Batch ausgeführt, z. B. um die Sitzungsoptionen von <c>sqlcmd</c> ohne <c>-I</c> nachzustellen (Issue #47).
    /// </summary>
    public static async Task RunAsync(string connectionString, string relative, string? sessionPrologue = null)
    {
        var script = await File.ReadAllTextAsync(PathOf(relative));
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();
        if (sessionPrologue is not null)
        {
            await using var prologue = new SqlCommand(sessionPrologue, connection);
            await prologue.ExecuteNonQueryAsync();
        }
        // Blockkommentare zuerst entfernen: das Skript enthält auskommentierte Abschnitte mit GO
        foreach (var batch in GoSeparator().Split(BlockComment().Replace(script, string.Empty))
                     .Where(b => !string.IsNullOrWhiteSpace(b)))
        {
            await using var cmd = new SqlCommand(batch, connection) { CommandTimeout = 300 };
            await cmd.ExecuteNonQueryAsync();
        }
    }

    /// <summary>Liest die erste Spalte aller Ergebniszeilen als Text.</summary>
    public static async Task<List<string>> QueryListAsync(string connectionString, string sql)
    {
        var result = new List<string>();
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
            result.Add(reader.IsDBNull(0) ? string.Empty : reader.GetString(0));
        return result;
    }

    [GeneratedRegex(@"^\s*GO\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase)]
    private static partial Regex GoSeparator();

    [GeneratedRegex(@"/\*.*?\*/", RegexOptions.Singleline)]
    private static partial Regex BlockComment();
}
