using Microsoft.Extensions.Configuration;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.WebApp.Settings;

namespace SmbFileAuditMonitor.WebApp.Tests.Settings;

/// <summary>Katalog der änderbaren Engine-/Anzeigeparameter und Sicht auf die fünf Umgebungsschlüssel (Issue #31).</summary>
public sealed class SettingsCatalogTests
{
    [Theory]
    [InlineData("CollectionEngine:CoalesceWindowMs", "800", "800")]
    [InlineData("CollectionEngine:CoalesceWindowMs", " 1000 ", "1000")]
    [InlineData("CollectionEngine:EnableBaselineScan", "False", "false")]
    [InlineData("CollectionEngine:EnableBaselineScan", "true", "true")]
    [InlineData("MlSettings:AnomalyScoreThreshold", "0.8", "0.8")]
    [InlineData("MlSettings:AnomalyScoreThreshold", "0.80", "0.8")]
    public void Gueltige_Werte_werden_invariant_normalisiert(string key, string raw, string expected)
    {
        Assert.True(SettingsCatalog.TryGet(key, out var def));

        Assert.True(def.TryNormalize(raw, out var normalized, out var error), error);
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData("CollectionEngine:CoalesceWindowMs", "99")]      // unter Minimum
    [InlineData("CollectionEngine:CoalesceWindowMs", "10001")]   // über Maximum
    [InlineData("CollectionEngine:CoalesceWindowMs", "7.5")]     // keine Ganzzahl
    [InlineData("CollectionEngine:CoalesceWindowMs", "1e3")]
    [InlineData("CollectionEngine:CoalesceWindowMs", "")]
    [InlineData("CollectionEngine:EnableBaselineScan", "ja")]
    [InlineData("CollectionEngine:EnableBaselineScan", "1")]
    [InlineData("MlSettings:AnomalyScoreThreshold", "1.5")]
    [InlineData("MlSettings:AnomalyScoreThreshold", "0,8")]      // nur invariantes Format
    public void Ungueltige_Werte_werden_mit_Begruendung_abgelehnt(string key, string raw)
    {
        Assert.True(SettingsCatalog.TryGet(key, out var def));

        Assert.False(def.TryNormalize(raw, out _, out var error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Theory]
    [InlineData("ConnectionStrings:FileAudit")]
    [InlineData("Auth:Ldap:Server")]
    [InlineData("LedgerSettings:DigestStorageTarget")]
    [InlineData("WatcherSettings:WebAppNotifyUrl")]
    [InlineData("WatcherSettings:NotifyApiKey")]
    [InlineData("Auth:Jwt:SigningKey")]
    [InlineData("collectionengine:coalescewindowms")] // Schlüssel sind exakt, keine Groß-/Kleinschreibungs-Varianten
    public void Umgebungsschluessel_und_Geheimnisse_sind_nicht_aenderbar(string key)
    {
        Assert.False(SettingsCatalog.TryGet(key, out _));
    }

    [Fact]
    public void Katalog_enthaelt_Engine_und_Anzeigeparameter_mit_gueltigen_Standardwerten()
    {
        Assert.Contains(SettingsCatalog.All, d => d.Group == "Engine");
        Assert.Contains(SettingsCatalog.All, d => d.Group == "Anzeige");
        Assert.Equal(SettingsCatalog.All.Count, SettingsCatalog.All.Select(d => d.Key).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        foreach (var def in SettingsCatalog.All)
        {
            Assert.True(def.TryNormalize(def.Fallback, out var normalized, out var error), $"{def.Key}: {error}");
            Assert.Equal(def.Fallback, normalized);
            Assert.True(def.Key.Length <= SettingsCatalog.MaxKeyLength);
            Assert.False(def.Key.EndsWith("At", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void Standardwert_kommt_aus_der_Konfiguration_sonst_aus_dem_Katalog()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["EventFeed:PollIntervalMs"] = "1500",
        }).Build();
        Assert.True(SettingsCatalog.TryGet("EventFeed:PollIntervalMs", out var poll));
        Assert.True(SettingsCatalog.TryGet("CollectionEngine:CoalesceWindowMs", out var coalesce));

        Assert.Equal("1500", poll.DefaultFrom(config));
        Assert.Equal("750", coalesce.DefaultFrom(config));
    }

    [Fact]
    public void Umgebungssicht_zeigt_genau_fuenf_Schluessel_ohne_Geheimnisse()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:FileAudit"] = "Server=sql01.example.test,1433;Database=FileAuditDb;User Id=sa;Password=GeheimesPasswort1;TrustServerCertificate=true",
            ["Auth:Ldap:Server"] = "example.test",
            ["LedgerSettings:DigestStorageTarget"] = @"\\worm01\digests",
            ["Auth:Jwt:SigningKey"] = "GeheimerSchluessel",
        }).Build();

        var entries = EnvironmentSettings.Read(config);

        Assert.Equal(5, entries.Count);
        var text = string.Join("\n", entries.Select(e => $"{e.Key}={e.Value}"));
        Assert.DoesNotContain("GeheimesPasswort1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Password", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("User Id", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("GeheimerSchluessel", text, StringComparison.Ordinal);
        Assert.Contains(entries, e => e.Key == "ConnectionStrings:FileAudit" && e.Value == "sql01.example.test,1433 / FileAuditDb");
        Assert.Contains(entries, e => e.Key == "Auth:Ldap:Server" && e.Value == "example.test");
        Assert.Contains(entries, e => e.Key == "LedgerSettings:DigestStorageTarget" && e.Value == @"\\worm01\digests");
        Assert.Contains(entries, e => e.Key == "WatcherSettings:WebAppNotifyUrl" && e.Value is null);
    }

    [Fact]
    public void Umgebungssicht_uebersteht_ungueltige_Verbindungszeichenfolge()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:FileAudit"] = "kein=gueltiger;;=Wert;Password=Geheim2",
        }).Build();

        var entry = EnvironmentSettings.Read(config).Single(e => e.Key == "ConnectionStrings:FileAudit");

        Assert.Equal("ungültig", entry.Value);
    }
}
