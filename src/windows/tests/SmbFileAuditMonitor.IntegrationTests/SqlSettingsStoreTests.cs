using SmbFileAuditMonitor.WebApp.Settings;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>Einstellungsablage gegen das echte Schema: Werte, Zurücksetzen und Einträge im App-Audit-Log (Issue #31).</summary>
[Collection(SqlCollection.Name)]
public class SqlSettingsStoreTests(SqlServerFixture db)
{
    // Eigener Schlüssel je Test, damit die Tests im gemeinsamen Container unabhängig bleiben
    private static string Key() => "Test:" + Guid.NewGuid().ToString("N");

    private Task<int> AuditCountAsync(string key) => db.ScalarAsync<int>(
        "SELECT COUNT(*) FROM dbo.AppAuditLog WHERE Action = N'SettingChanged' AND ResourceType = N'Setting' AND ResourceId = @k", ("@k", key));

    [Fact]
    public async Task Aenderung_wird_gespeichert_und_im_AppAuditLog_vermerkt()
    {
        var store = new SqlSettingsStore(db.ConnectionString);
        var key = Key();

        var changes = await store.ApplyAsync(new Dictionary<string, string?> { [key] = "800" }, @"LAB\anna", "10.0.0.5", CancellationToken.None);

        Assert.Equal(new SettingChange(key, null, "800"), Assert.Single(changes));
        var row = (await store.GetAllAsync(CancellationToken.None))[key];
        Assert.Equal(("800", @"LAB\anna"), (row.Value, row.ChangedBy));
        Assert.True(DateTime.UtcNow - row.ChangedOn < TimeSpan.FromMinutes(5));

        var audit = await SqlScript.QueryListAsync(db.ConnectionString, $"""
            SELECT CONCAT(ActorName, '|', Result, '|', SourceIpAddress, '|', Detail) FROM dbo.AppAuditLog
            WHERE Action = N'SettingChanged' AND ResourceId = N'{key}'
            """);
        var entry = Assert.Single(audit);
        Assert.StartsWith(@"LAB\anna|Success|10.0.0.5|", entry, StringComparison.Ordinal);
        Assert.Contains("\"oldValue\":null", entry, StringComparison.Ordinal);
        Assert.Contains("\"newValue\":\"800\"", entry, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unveraenderter_Wert_erzeugt_keinen_Audit_Eintrag()
    {
        var store = new SqlSettingsStore(db.ConnectionString);
        var key = Key();
        await store.ApplyAsync(new Dictionary<string, string?> { [key] = "5" }, "anna", null, CancellationToken.None);

        var changes = await store.ApplyAsync(new Dictionary<string, string?> { [key] = "5" }, "bert", null, CancellationToken.None);

        Assert.Empty(changes);
        Assert.Equal(1, await AuditCountAsync(key));
        Assert.Equal("anna", (await store.GetAllAsync(CancellationToken.None))[key].ChangedBy);
    }

    [Fact]
    public async Task Ueberschreiben_und_Zuruecksetzen_werden_mit_altem_Wert_protokolliert()
    {
        var store = new SqlSettingsStore(db.ConnectionString);
        var key = Key();
        await store.ApplyAsync(new Dictionary<string, string?> { [key] = "1" }, "anna", null, CancellationToken.None);

        var update = await store.ApplyAsync(new Dictionary<string, string?> { [key] = "2" }, "anna", null, CancellationToken.None);
        var reset = await store.ApplyAsync(new Dictionary<string, string?> { [key] = null }, "anna", null, CancellationToken.None);
        var resetAgain = await store.ApplyAsync(new Dictionary<string, string?> { [key] = null }, "anna", null, CancellationToken.None);

        Assert.Equal(new SettingChange(key, "1", "2"), Assert.Single(update));
        Assert.Equal(new SettingChange(key, "2", null), Assert.Single(reset));
        Assert.Empty(resetAgain);
        Assert.False((await store.GetAllAsync(CancellationToken.None)).ContainsKey(key));
        Assert.Equal(3, await AuditCountAsync(key));
    }

    [Fact]
    public async Task Mehrere_Schluessel_atomar_je_ein_Audit_Eintrag()
    {
        var store = new SqlSettingsStore(db.ConnectionString);
        var a = Key();
        var b = Key();

        var changes = await store.ApplyAsync(new Dictionary<string, string?> { [a] = "true", [b] = "0.8" }, "anna", null, CancellationToken.None);

        Assert.Equal(2, changes.Count);
        Assert.Equal(1, await AuditCountAsync(a));
        Assert.Equal(1, await AuditCountAsync(b));
    }

    [Fact]
    public async Task Fehler_beim_Schreiben_rollt_Wert_und_Audit_zurueck()
    {
        var store = new SqlSettingsStore(db.ConnectionString);
        var ok = Key();
        var tooLong = new string('x', 300); // länger als SettingKey zulässt

        await Assert.ThrowsAnyAsync<Exception>(() =>
            store.ApplyAsync(new Dictionary<string, string?> { [ok] = "1", [tooLong] = "1" }, "anna", null, CancellationToken.None));

        Assert.False((await store.GetAllAsync(CancellationToken.None)).ContainsKey(ok));
        Assert.Equal(0, await AuditCountAsync(ok));
    }

    [Fact]
    public async Task Webapp_Rolle_darf_Einstellungen_lesen_und_schreiben()
    {
        var rights = await SqlScript.QueryListAsync(db.ConnectionString, """
            SELECT p.permission_name FROM sys.database_permissions p
            JOIN sys.database_principals pr ON pr.principal_id = p.grantee_principal_id
            WHERE pr.name = 'role_webapp' AND p.state_desc = 'GRANT' AND OBJECT_NAME(p.major_id) = 'AppSettings'
            ORDER BY p.permission_name
            """);

        Assert.Equal(["DELETE", "INSERT", "SELECT", "UPDATE"], rights);
    }
}
