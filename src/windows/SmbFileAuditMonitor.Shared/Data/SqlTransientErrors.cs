using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Klassifiziert SQL-Fehler für <see cref="Spool.SpoolDrainer"/>: transient = später erneut versuchen,
/// sonst dauerhaft (Constraint-/Datenfehler → Dead-Letter).
/// </summary>
public static class SqlTransientErrors
{
    // Verbindungsabbrüche, Timeouts, Deadlock, DB nicht verfügbar, Drosselung
    private static readonly HashSet<int> TransientNumbers =
    [
        -2, 20, 64, 233, 1205, 4060, 4221, 10053, 10054, 10060, 10928, 10929,
        40143, 40197, 40501, 40613, 49918, 49919, 49920,
    ];

    /// <summary>Ob die Ausnahme (oder eine innere) vorübergehend ist.</summary>
    public static bool IsTransient(Exception ex) => ex switch
    {
        TimeoutException => true,
        SqlException sql => sql.Errors.Cast<SqlError>().Any(e => TransientNumbers.Contains(e.Number)),
        _ => ex.InnerException is { } inner && IsTransient(inner),
    };
}
