using Microsoft.Data.SqlClient;
using Testcontainers.MsSql;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Prüft <c>src/windows/sql/migrations/001-rename-at-to-on.sql</c> (Issue #10) und
/// <c>002-watcher-procs-least-privilege.sql</c> (Issue #17) sowie <c>003-watcher-principal-binding.sql</c>, <c>005-reconciliation-proc.sql</c> (Issue #24) und <c>006-scrub-procs.sql</c> (#25): Ausgangsstand ist die unveränderte
/// Spec-Fassung von <c>init-database.sql</c>; nach der Migration muss das Schema einer Neuinstallation aus
/// <c>src/windows/sql/init-database.sql</c> entsprechen. Eigener Container, da die Datenbank gelöscht und neu angelegt wird.
/// </summary>
public sealed class SchemaMigrationTests : IAsyncLifetime
{
    private static readonly string[] Migrations =
    [
        "migrations/001-rename-at-to-on.sql",
        "migrations/002-watcher-procs-least-privilege.sql",
        "migrations/003-watcher-principal-binding.sql",
        "migrations/004-audit-config-check-proc.sql",
        "migrations/005-reconciliation-proc.sql",
        "migrations/006-scrub-procs.sql",
        "migrations/007-ledger-verification-permission.sql",
        "migrations/008-dead-letter-admin-procs.sql",
        "migrations/009-app-settings.sql",
        "migrations/010-watcher-settings-proc.sql",
        "migrations/012-jwt-revocations.sql",
        "migrations/013-ml-scoring-permission.sql",
    ];

    private readonly MsSqlContainer _container = SqlTestContainer.Create();
    private string _master = string.Empty;
    private string _db = string.Empty;

    // Spalten mit Typ, Länge, Nullbarkeit und Position je Benutzertabelle
    private const string ColumnsSql = """
        SELECT CONCAT(t.name, '.', c.name, '|', ty.name, '|', c.max_length, '|', c.precision, '|', c.scale, '|',
                      c.is_nullable, '|', c.column_id)
        FROM sys.columns c
        JOIN sys.tables t ON t.object_id = c.object_id
        JOIN sys.types ty ON ty.user_type_id = c.user_type_id
        WHERE t.is_ms_shipped = 0
        ORDER BY t.name, c.column_id
        """;

    // Benannte Indizes mit Schlüsselspalten und Filter (systemgenerierte PK/UQ-Namen ausgenommen)
    private const string IndexesSql = """
        SELECT CONCAT(t.name, '.', i.name, '|', i.is_unique, '|', i.filter_definition, '|',
                      (SELECT STRING_AGG(CONCAT(c.name, IIF(ic.is_descending_key = 1, ' DESC', '')), ',')
                              WITHIN GROUP (ORDER BY ic.key_ordinal)
                       FROM sys.index_columns ic
                       JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
                       WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.key_ordinal > 0))
        FROM sys.indexes i
        JOIN sys.tables t ON t.object_id = i.object_id
        WHERE t.is_ms_shipped = 0 AND i.name IS NOT NULL
          AND i.name NOT LIKE 'PK[_][_]%' AND i.name NOT LIKE 'UQ[_][_]%'
        ORDER BY t.name, i.name
        """;

    private const string CheckConstraintsSql = """
        SELECT CONCAT(name, '|', definition) FROM sys.check_constraints ORDER BY name
        """;

    private const string ModulesSql = """
        SELECT CONCAT(OBJECT_NAME(m.object_id), '|', m.definition)
        FROM sys.sql_modules m JOIN sys.objects o ON o.object_id = m.object_id
        WHERE o.is_ms_shipped = 0
        ORDER BY OBJECT_NAME(m.object_id)
        """;

    // Rechte der beiden Rollen (Klasse, Objekt/Schema, Berechtigung, Status)
    private const string PermissionsSql = """
        SELECT x FROM (
            SELECT CONCAT(pr.name COLLATE DATABASE_DEFAULT, '|', p.state_desc COLLATE DATABASE_DEFAULT, '|',
                          p.permission_name COLLATE DATABASE_DEFAULT, '|', p.class_desc COLLATE DATABASE_DEFAULT, '|',
                          CASE p.class WHEN 1 THEN OBJECT_NAME(p.major_id) WHEN 3 THEN SCHEMA_NAME(p.major_id) WHEN 6 THEN TYPE_NAME(p.major_id) END
                              COLLATE DATABASE_DEFAULT,
                          '|', p.minor_id) COLLATE DATABASE_DEFAULT AS x
            FROM sys.database_permissions p
            JOIN sys.database_principals pr ON pr.principal_id = p.grantee_principal_id
            WHERE pr.name IN ('role_watcher', 'role_webapp')) q
        ORDER BY x
        """;

    // Tabellentypen (Spalten, Typ, Länge, Nullbarkeit)
    private const string TableTypesSql = """
        SELECT CONCAT(tt.name, '.', c.name, '|', ty.name, '|', c.max_length, '|', c.precision, '|', c.scale, '|',
                      c.is_nullable, '|', c.column_id)
        FROM sys.table_types tt
        JOIN sys.columns c ON c.object_id = tt.type_table_object_id
        JOIN sys.types ty ON ty.user_type_id = c.user_type_id
        WHERE tt.is_user_defined = 1
        ORDER BY tt.name, c.column_id
        """;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        var builder = SqlTestContainer.Master(_container);
        _master = builder.ConnectionString;
        builder.InitialCatalog = "FileAuditDb";
        _db = builder.ConnectionString;
    }

    public Task DisposeAsync() => _container.DisposeAsync().AsTask();

    [Fact]
    public async Task Migration_AufSpecStand_ZweimalIdempotent_EntsprichtNeuinstallation()
    {
        // Ausgangsstand: Spec-Fassung mit „…At“-Spalten
        await SqlScript.RunAsync(_master, "spec-init-database.sql");
        Assert.NotEmpty(await AtColumnsAsync());

        // Ausgangsstand der Spec: role_watcher darf noch direkt schreiben (Befund aus Issue #17)
        Assert.Contains("role_watcher|GRANT|UPDATE|OBJECT_OR_COLUMN|MonitoredServers|0", await PermissionsAsync());

        // Zweimal ausführen: der zweite Lauf darf weder scheitern noch etwas ändern
        await RunMigrationsAsync();
        var afterFirst = await SnapshotAsync();
        await RunMigrationsAsync();
        var migrated = await SnapshotAsync();

        var watcherRights = (await PermissionsAsync()).Where(p => p.StartsWith("role_watcher|", StringComparison.Ordinal)).ToList();
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|UPDATE|", StringComparison.Ordinal));
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|EXECUTE|SCHEMA|", StringComparison.Ordinal));
        Assert.Equal(13, watcherRights.Count(p => p.Contains("|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_", StringComparison.Ordinal)));
        // Gespeicherte Einstellungen nur über die Prozedur, kein Tabellenrecht (Issue #43)
        Assert.Contains("role_watcher|GRANT|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_GetSettings|0", watcherRights);
        Assert.DoesNotContain(watcherRights, p => p.Contains("|OBJECT_OR_COLUMN|AppSettings|", StringComparison.Ordinal));
        Assert.Contains("role_watcher|GRANT|EXECUTE|TYPE|AuditEventBatch|0", watcherRights);
        // Abgleichsläufe nur über die Prozedur, kein direktes INSERT mehr (Issue #24)
        Assert.Contains("role_watcher|GRANT|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_RecordReconciliationScan|0", watcherRights);
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|INSERT|OBJECT_OR_COLUMN|ReconciliationScanRecords|", StringComparison.Ordinal));
        Assert.Contains("role_watcher|GRANT|EXECUTE|TYPE|EventKeyBatch|0", watcherRights);
        Assert.Contains("role_watcher|GRANT|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_ConfirmEventKeys|0", watcherRights);
        Assert.Contains("role_watcher|GRANT|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_RecordScrub|0", watcherRights);
        // Scrub-Läufe nur über usp_Watcher_RecordScrub, kein direktes INSERT mehr
        Assert.DoesNotContain(watcherRights, p => p.Contains("|EventLogScrubRecords|", StringComparison.Ordinal));
        Assert.DoesNotContain(watcherRights, p => p.Contains("fn_Watcher_MayWriteServer", StringComparison.Ordinal));
        // Dead-Letter nur über usp_Watcher_WriteDeadLetter (Bindung an den Server), kein direktes INSERT (#30)
        Assert.Contains("role_watcher|GRANT|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_WriteDeadLetter|0", watcherRights);
        Assert.Contains("role_watcher|DENY|INSERT|OBJECT_OR_COLUMN|DeadLetterEvents|0", watcherRights);
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|", StringComparison.Ordinal) && p.Contains("|DeadLetterEvents|", StringComparison.Ordinal));
        // Ledger: kein direkter Zugriff, nur über usp_Watcher_InsertAuditEvents
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|", StringComparison.Ordinal) && p.Contains("|FileAuditEvents|", StringComparison.Ordinal));
        var webappRights = (await PermissionsAsync()).Where(p => p.StartsWith("role_webapp|", StringComparison.Ordinal)).ToList();
        Assert.DoesNotContain(webappRights, p => p.StartsWith("role_webapp|GRANT|EXECUTE|SCHEMA|", StringComparison.Ordinal));
        foreach (var proc in new[] { "usp_Admin_BindServerPrincipal", "usp_Admin_RenameServer", "usp_Admin_ReplayDeadLetter", "usp_Admin_DiscardDeadLetter", "usp_PurgeOldScores", "usp_MarkExpiredSubjectsShredEligible", "usp_GetEventStats" })
            Assert.Contains($"role_webapp|GRANT|EXECUTE|OBJECT_OR_COLUMN|{proc}|0", webappRights);
        Assert.Equal(13, webappRights.Count(p => p.StartsWith("role_webapp|DENY|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_", StringComparison.Ordinal)));
        Assert.Contains("role_webapp|DENY|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_GetSettings|0", webappRights);
        Assert.Contains("role_webapp|DENY|EXECUTE|TYPE|AuditEventBatch|0", webappRights);
        // Issue #28: Ledger-Verifikation unter dem Web-App-Konto
        Assert.Contains("role_webapp|GRANT|VIEW LEDGER CONTENT|DATABASE||0", webappRights);
        // Issue #71: JWT-Sperrliste
        foreach (var right in new[] { "SELECT", "INSERT", "UPDATE", "DELETE" })
            Assert.Contains($"role_webapp|GRANT|{right}|OBJECT_OR_COLUMN|JwtRevocations|0", webappRights);
        // ML-Bewertung schreibt nur in FileAuditEventScores (Issue #70), das Ledger bleibt gesperrt
        Assert.Contains("role_webapp|GRANT|INSERT|OBJECT_OR_COLUMN|FileAuditEventScores|0", webappRights);
        Assert.Contains("role_webapp|DENY|UPDATE|OBJECT_OR_COLUMN|FileAuditEvents|0", webappRights);
        Assert.Contains("role_webapp|DENY|EXECUTE|TYPE|EventKeyBatch|0", webappRights);
        Assert.Equal(4, watcherRights.Count(p => p.StartsWith("role_watcher|DENY|EXECUTE|OBJECT_OR_COLUMN|usp_Admin_", StringComparison.Ordinal)));
        // Issue #23: Prüfergebnisse nur über usp_Watcher_RecordAuditConfigCheck, kein direktes INSERT
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|", StringComparison.Ordinal) && p.Contains("|AuditConfigCheckRecords|", StringComparison.Ordinal));
        Assert.Contains("role_watcher|DENY|INSERT|OBJECT_OR_COLUMN|AuditConfigCheckRecords|0", watcherRights);
        Assert.Contains("role_watcher|GRANT|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_RecordAuditConfigCheck|0", watcherRights);
        Assert.Contains("role_webapp|DENY|EXECUTE|OBJECT_OR_COLUMN|usp_Watcher_RecordAuditConfigCheck|0", webappRights);
        Assert.Contains("role_watcher|DENY|SELECT|OBJECT_OR_COLUMN|FileAuditEvents|0", watcherRights);
        Assert.Contains("role_watcher|DENY|INSERT|OBJECT_OR_COLUMN|FileAuditEvents|0", watcherRights);
        // Kein Lesen der Server-/Freigabetabellen (InstanceIds fremder Server bleiben unsichtbar)
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|SELECT|OBJECT_OR_COLUMN|MonitoredServers|", StringComparison.Ordinal));
        Assert.DoesNotContain(watcherRights, p => p.StartsWith("role_watcher|GRANT|SELECT|OBJECT_OR_COLUMN|MonitoredShares|", StringComparison.Ordinal));
        Assert.Equal(afterFirst, migrated);

        Assert.Empty(await AtColumnsAsync());
        Assert.DoesNotContain(migrated, line => line.Contains("ErasedAt", StringComparison.Ordinal));

        // Vergleich mit einer Neuinstallation aus src/windows/sql/init-database.sql
        await DropDatabaseAsync();
        await SqlScript.RunAsync(_master, "init-database.sql");
        var fresh = await SnapshotAsync();

        Assert.Equal(fresh, migrated);
    }

    [Fact]
    public async Task Migration_AufNeuinstallation_AendertNichts()
    {
        await SqlScript.RunAsync(_master, "init-database.sql");
        var before = await SnapshotAsync();

        await RunMigrationsAsync();

        Assert.Equal(before, await SnapshotAsync());
    }

    [Fact]
    public async Task NeuinstallationUndMigrationen_MitSqlcmdStandardoptionen_SpeichernModuleMitQuotedIdentifierUndAnsiNulls()
    {
        // sqlcmd ohne -I arbeitet mit QUOTED_IDENTIFIER OFF; Microsoft.Data.SqlClient setzt ON und verdeckt den Fehler.
        // Module mit uses_quoted_identifier = 0 scheitern zur Laufzeit an gefilterten Indizes (Fehler 1934, Issue #47).
        const string sqlcmdDefaults = "SET QUOTED_IDENTIFIER OFF; SET ANSI_NULLS OFF;";

        await SqlScript.RunAsync(_master, "init-database.sql", sqlcmdDefaults);
        foreach (var migration in Migrations)
            await SqlScript.RunAsync(_db, migration, sqlcmdDefaults);

        var falscheOptionen = await SqlScript.QueryListAsync(_db, """
            SELECT CONCAT(OBJECT_NAME(m.object_id), '|QI=', m.uses_quoted_identifier, '|AN=', m.uses_ansi_nulls)
            FROM sys.sql_modules m JOIN sys.objects o ON o.object_id = m.object_id
            WHERE o.is_ms_shipped = 0 AND (m.uses_quoted_identifier = 0 OR m.uses_ansi_nulls = 0)
            ORDER BY OBJECT_NAME(m.object_id)
            """);

        Assert.Empty(falscheOptionen);
    }

    private Task<List<string>> AtColumnsAsync() => SqlScript.QueryListAsync(_db, """
        SELECT CONCAT(OBJECT_NAME(c.object_id), '.', c.name)
        FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id
        WHERE t.is_ms_shipped = 0 AND c.name COLLATE Latin1_General_CS_AS LIKE '%At'
        """);

    private async Task RunMigrationsAsync()
    {
        foreach (var migration in Migrations)
            await SqlScript.RunAsync(_db, migration);
    }

    private Task<List<string>> PermissionsAsync() => SqlScript.QueryListAsync(_db, PermissionsSql);

    private async Task<List<string>> SnapshotAsync()
    {
        var all = new List<string>();
        foreach (var sql in new[] { ColumnsSql, IndexesSql, CheckConstraintsSql, ModulesSql, PermissionsSql, TableTypesSql })
            all.AddRange(await SqlScript.QueryListAsync(_db, sql));
        return all;
    }

    private async Task DropDatabaseAsync()
    {
        SqlConnection.ClearAllPools();
        await using var connection = new SqlConnection(_master);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(
            "ALTER DATABASE FileAuditDb SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE FileAuditDb;", connection);
        await cmd.ExecuteNonQueryAsync();
    }
}
