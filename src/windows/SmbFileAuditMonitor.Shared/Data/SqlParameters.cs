using System.Data;
using Microsoft.Data.SqlClient;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>Hilfen für typisierte Parameter passend zum DDL in <c>init-database.sql</c>.</summary>
internal static class SqlParameters
{
    /// <summary><c>datetime2(3)</c> in UTC (Spec 3b.11).</summary>
    public static SqlParameter Utc(string name, DateTime value) =>
        new(name, SqlDbType.DateTime2) { Scale = 3, Value = DateTime.SpecifyKind(value, DateTimeKind.Utc) };

    /// <summary><c>nvarchar(n)</c> bzw. <c>nvarchar(max)</c> bei <paramref name="size"/> = -1; <c>null</c> → DBNull.</summary>
    public static SqlParameter Text(string name, string? value, int size) =>
        new(name, SqlDbType.NVarChar, size) { Value = (object?)value ?? DBNull.Value };
}
