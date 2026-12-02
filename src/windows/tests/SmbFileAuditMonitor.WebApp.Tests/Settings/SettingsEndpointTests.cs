using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Settings;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Settings;

/// <summary>REST-Endpunkte der Einstellungsseite: Autorisierung, keine Geheimnisse, Validierung, Akteur (Issue #31).</summary>
public sealed class SettingsEndpointTests
{
    private const string Secret = "GeheimesPasswort1";

    private static Uri U(string path) => new(path, UriKind.Relative);

    private static Dictionary<string, string?> WithSecrets() => new()
    {
        ["ConnectionStrings:FileAudit"] = $"Server=sql01.example.test,1433;Database=FileAuditDb;User Id=sa;Password={Secret};TrustServerCertificate=true",
        ["Auth:Ldap:Server"] = "example.test",
    };

    private static StringContent Json(string json) => new(json, System.Text.Encoding.UTF8, "application/json");

    [Fact]
    public async Task Ohne_Anmeldung_401()
    {
        await using var app = SettingsTestApp.Create(new FakeSettingsStore());
        using var client = app.CreateClient();

        using var get = await client.GetAsync(U("/api/settings"));
        using var put = await client.PutAsync(U("/api/settings"), Json("{\"values\":{\"EventFeed:BatchSize\":\"100\"}}"));

        Assert.Equal(HttpStatusCode.Unauthorized, get.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, put.StatusCode);
    }

    [Fact]
    public async Task Ohne_Rolle_403()
    {
        await using var app = SettingsTestApp.Create(new FakeSettingsStore());
        var tokens = app.Services.GetRequiredService<ITokenService>();
        using var client = Support.TestApp.WithBearer(app, tokens.Issue("nina", "Nina Nobody", ["Gast"]).Token);

        using var response = await client.GetAsync(U("/api/settings"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Auditor_sieht_Einstellungen_ohne_Geheimnisse()
    {
        var store = new FakeSettingsStore();
        store.Rows["CollectionEngine:CoalesceWindowMs"] = new StoredSetting("900", "LAB\\anna", new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc));
        await using var app = SettingsTestApp.Create(store, WithSecrets());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/api/settings"));
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.DoesNotContain(Secret, body, StringComparison.Ordinal);
        Assert.DoesNotContain("Password", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Support.TestApp.SigningKey, body, StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(body);
        var env = doc.RootElement.GetProperty("environment").EnumerateArray().ToList();
        Assert.Equal(5, env.Count);
        Assert.Contains(env, e => e.GetProperty("value").GetString() == "sql01.example.test,1433 / FileAuditDb");

        var items = doc.RootElement.GetProperty("settings").EnumerateArray()
            .ToDictionary(e => e.GetProperty("key").GetString()!);
        var coalesce = items["CollectionEngine:CoalesceWindowMs"];
        Assert.Equal("900", coalesce.GetProperty("value").GetString());
        Assert.Equal("750", coalesce.GetProperty("defaultValue").GetString());
        Assert.True(coalesce.GetProperty("isOverridden").GetBoolean());
        Assert.Equal("LAB\\anna", coalesce.GetProperty("changedBy").GetString());
        Assert.Equal("Number", coalesce.GetProperty("kind").GetString());
        var poll = items["EventFeed:PollIntervalMs"];
        Assert.Equal("1000", poll.GetProperty("value").GetString()); // Standard aus appsettings.json
        Assert.False(poll.GetProperty("isOverridden").GetBoolean());
        Assert.Equal(JsonValueKind.Null, poll.GetProperty("changedOn").ValueKind);
    }

    [Fact]
    public async Task Auditor_darf_nicht_aendern()
    {
        var store = new FakeSettingsStore();
        await using var app = SettingsTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.PutAsync(U("/api/settings"), Json("{\"values\":{\"EventFeed:BatchSize\":\"100\"}}"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(store.Calls);
    }

    [Fact]
    public async Task Admin_aendert_mit_normalisierten_Werten_und_Akteur()
    {
        var store = new FakeSettingsStore();
        await using var app = SettingsTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsJsonAsync(U("/api/settings"), new
        {
            values = new Dictionary<string, string?>
            {
                ["EventFeed:BatchSize"] = " 100 ",
                ["CollectionEngine:EnableBaselineScan"] = "False",
            },
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var call = Assert.Single(store.Calls);
        Assert.Equal("100", call.Values["EventFeed:BatchSize"]);
        Assert.Equal("false", call.Values["CollectionEngine:EnableBaselineScan"]);
        Assert.False(string.IsNullOrWhiteSpace(call.Actor));
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(2, doc.RootElement.GetProperty("changed").GetArrayLength());
        var batch = doc.RootElement.GetProperty("view").GetProperty("settings").EnumerateArray()
            .Single(e => e.GetProperty("key").GetString() == "EventFeed:BatchSize");
        Assert.Equal("100", batch.GetProperty("value").GetString());
    }

    [Fact]
    public async Task Null_setzt_auf_Standard_zurueck()
    {
        var store = new FakeSettingsStore();
        store.Rows["EventFeed:BatchSize"] = new StoredSetting("100", "anna", DateTime.UtcNow);
        await using var app = SettingsTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsync(U("/api/settings"), Json("{\"values\":{\"EventFeed:BatchSize\":null}}"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(Assert.Single(store.Calls).Values["EventFeed:BatchSize"]);
        Assert.False(store.Rows.ContainsKey("EventFeed:BatchSize"));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"values\":{}}")]
    [InlineData("{\"values\":{\"ConnectionStrings:FileAudit\":\"Server=evil\"}}")]       // Umgebungsschlüssel
    [InlineData("{\"values\":{\"Auth:Jwt:SigningKey\":\"x\"}}")]                         // Geheimnis
    [InlineData("{\"values\":{\"EventFeed:BatchSize\":\"abc\"}}")]
    [InlineData("{\"values\":{\"EventFeed:BatchSize\":\"100\",\"Unbekannt:Key\":\"1\"}}")] // alles oder nichts
    public async Task Ungueltige_Aenderung_400_ohne_Schreibzugriff(string json)
    {
        var store = new FakeSettingsStore();
        await using var app = SettingsTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsync(U("/api/settings"), Json(json));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Empty(store.Calls);
    }

    [Fact]
    public async Task Fehlerantwort_nennt_den_Schluessel_aber_keinen_Wert()
    {
        var store = new FakeSettingsStore();
        await using var app = SettingsTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsync(U("/api/settings"), Json("{\"values\":{\"EventFeed:BatchSize\":\"Wert-123456\"}}"));
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("EventFeed:BatchSize", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Wert-123456", body, StringComparison.Ordinal);
    }
}
