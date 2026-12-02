using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Servers;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Servers;

/// <summary>REST-Endpunkte für Server und Freigaben: Autorisierung, Inhalt, Verwaltung (Issue #27).</summary>
public sealed class ServersEndpointTests
{
    private static Uri U(string path) => new(path, UriKind.Relative);

    [Theory]
    [InlineData("/api/servers")]
    [InlineData("/api/servers/1")]
    [InlineData("/api/shares")]
    [InlineData("/api/shares/10")]
    public async Task Ohne_Anmeldung_401(string path)
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U(path));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Ohne_Rolle_403()
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        var tokens = app.Services.GetRequiredService<ITokenService>();
        using var client = Support.TestApp.WithBearer(app, tokens.Issue("nina", "Nina Nobody", ["Gast"]).Token);

        using var response = await client.GetAsync(U("/api/servers"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Offline_Watcher_wird_in_der_Serverliste_gemeldet()
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/api/servers"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var items = doc.RootElement.EnumerateArray().ToDictionary(e => e.GetProperty("displayName").GetString()!);
        Assert.Equal("Online", items["FS01"].GetProperty("status").GetString());
        Assert.Equal("Offline", items["FS02"].GetProperty("status").GetString());
        Assert.Equal(1, items["FS02"].GetProperty("auditProblemCount").GetInt32());
    }

    [Fact]
    public async Task Einzelner_Server_und_404()
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var ok = await client.GetAsync(U("/api/servers/2"));
        using var missing = await client.GetAsync(U("/api/servers/99"));

        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    [Fact]
    public async Task Freigaben_zeigen_rote_Warnung_bei_AuditingNotConfigured_und_Unresolved()
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var doc = JsonDocument.Parse(await client.GetStringAsync(U("/api/shares")));

        var audit = doc.RootElement.EnumerateArray().ToDictionary(
            e => e.GetProperty("displayName").GetString()!, e => e.GetProperty("audit"));
        Assert.Equal(("Critical", "Unresolved"), (audit["Archiv"].GetProperty("severity").GetString(), audit["Archiv"].GetProperty("state").GetString()));
        Assert.Equal(("Critical", "AuditingNotConfigured"), (audit["Plaene"].GetProperty("severity").GetString(), audit["Plaene"].GetProperty("state").GetString()));
        Assert.Equal("None", audit["Finance"].GetProperty("severity").GetString());
    }

    [Fact]
    public async Task Freigaben_Filter_nach_Server()
    {
        var store = new FakeServerStore();
        await using var app = ServersTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var doc = JsonDocument.Parse(await client.GetStringAsync(U("/api/shares?serverId=2")));

        Assert.Equal(2, store.LastServerFilter);
        Assert.Equal(1, doc.RootElement.GetArrayLength());
    }

    [Theory]
    [InlineData("/api/shares?serverId=abc")]
    [InlineData("/api/shares?serverId=-1")]
    public async Task Ungueltiger_serverId_400(string path)
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U(path));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Einzelne_Freigabe_und_404()
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var ok = await client.GetAsync(U("/api/shares/10"));
        using var missing = await client.GetAsync(U("/api/shares/99"));

        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    [Fact]
    public async Task Auditor_darf_nicht_aendern()
    {
        var store = new FakeServerStore();
        await using var app = ServersTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var share = await client.PutAsJsonAsync(U("/api/shares/10"), new { isEnabled = false });
        using var server = await client.PutAsJsonAsync(U("/api/servers/1"), new { isEnabled = false });

        Assert.Equal(HttpStatusCode.Forbidden, share.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, server.StatusCode);
        Assert.Null(store.ShareUpdate);
        Assert.Null(store.ServerUpdate);
    }

    [Fact]
    public async Task Admin_deaktiviert_Freigabe_mit_Akteur()
    {
        var store = new FakeServerStore();
        await using var app = ServersTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsJsonAsync(U("/api/shares/10"), new { isEnabled = false, displayName = "Finanzen" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var update = store.ShareUpdate!.Value;
        Assert.Equal((10, false, "Finanzen"), (update.Id, update.Dto.IsEnabled, update.Dto.DisplayName));
        Assert.False(string.IsNullOrWhiteSpace(update.Actor));
    }

    [Fact]
    public async Task Admin_deaktiviert_Server()
    {
        var store = new FakeServerStore();
        await using var app = ServersTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsJsonAsync(U("/api/servers/1"), new { isEnabled = false });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal((1, false), (store.ServerUpdate!.Value.Id, store.ServerUpdate!.Value.Dto.IsEnabled));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"displayName\":\"   \"}")]
    [InlineData("{\"displayName\":\"x\"}", true)] // gültig, Gegenprobe unten
    public async Task Leere_oder_ungueltige_Aenderung_400(string json, bool valid = false)
    {
        var store = new FakeServerStore();
        await using var app = ServersTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsync(U("/api/shares/10"), new StringContent(json, System.Text.Encoding.UTF8, "application/json"));

        Assert.Equal(valid ? HttpStatusCode.OK : HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(valid, store.ShareUpdate is not null);
    }

    [Fact]
    public async Task Zu_langer_Anzeigename_400()
    {
        var store = new FakeServerStore();
        await using var app = ServersTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PutAsJsonAsync(U("/api/servers/1"), new { displayName = new string('x', 257) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(store.ServerUpdate);
    }

    [Fact]
    public async Task Aendern_unbekannter_Eintraege_404()
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var share = await client.PutAsJsonAsync(U("/api/shares/99"), new { isEnabled = false });
        using var server = await client.PutAsJsonAsync(U("/api/servers/99"), new { isEnabled = false });

        Assert.Equal(HttpStatusCode.NotFound, share.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, server.StatusCode);
    }

    [Fact]
    public async Task Antworten_enthalten_keine_Klaridentitaet_oder_IP()
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        var json = await client.GetStringAsync(U("/api/servers")) + await client.GetStringAsync(U("/api/shares"));

        foreach (var forbidden in new[] { "userName", "sid", "subjectKey", "clientIp", "ipAddress", "dbPrincipal", "detail" })
        {
            Assert.DoesNotContain(forbidden, json, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Dtos_haben_keine_Zeitstempel_mit_At_Suffix()
    {
        var names = new[] { typeof(ServerDto), typeof(ShareDto), typeof(AuditStatusDto) }
            .SelectMany(t => t.GetProperties()).Select(p => p.Name);

        Assert.DoesNotContain(names, n => n.EndsWith("At", StringComparison.Ordinal));
    }
}
