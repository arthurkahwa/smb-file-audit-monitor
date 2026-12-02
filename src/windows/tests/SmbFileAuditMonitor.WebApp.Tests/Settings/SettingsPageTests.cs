using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Settings;

/// <summary>Einstellungsseite: Zugriff, Zugänglichkeit, Ausgabe-Kodierung, keine Geheimnisse (Issue #31).</summary>
public sealed class SettingsPageTests
{
    private static async Task<string> GetAsync(string path, string user = "olaf", Dictionary<string, string?>? settings = null)
    {
        await using var app = SettingsTestApp.Create(new FakeSettingsStore(), settings);
        using var client = await EventsTestApp.ClientAsync(app, user);
        using var response = await client.GetAsync(new Uri(path, UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Seite_verlangt_Auditor_Policy_wenn_Negotiate_aktiv_ist()
    {
        await using var app = SettingsTestApp.Create(new FakeSettingsStore(), new() { ["Auth:Negotiate:Enabled"] = "true" });

        var endpoint = app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == "Settings");

        Assert.Contains(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AuthPolicies.Auditor);
    }

    [Fact]
    public async Task Seite_ist_zugaenglich_aufgebaut()
    {
        var html = await GetAsync("/Settings");

        Assert.Contains("<caption", html, StringComparison.Ordinal);
        Assert.Contains("scope=\"col\"", html, StringComparison.Ordinal);
        Assert.Contains("id=\"errorBox\"", html, StringComparison.Ordinal);
        Assert.Contains("role=\"alert\"", html, StringComparison.Ordinal);
        Assert.Contains("aria-live=\"polite\"", html, StringComparison.Ordinal); // Erfolgsmeldung wird angesagt
        Assert.Contains("aria-current=\"page\"", html, StringComparison.Ordinal);
        Assert.Contains(">Einstellungen</a>", html, StringComparison.Ordinal);
        Assert.Contains("js/settings.js", html, StringComparison.Ordinal);
        Assert.Contains("css/settings.css", html, StringComparison.Ordinal);
        Assert.DoesNotContain("Html.Raw", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Seite_enthaelt_keine_Geheimnisse()
    {
        var html = await GetAsync("/Settings", settings: new()
        {
            ["ConnectionStrings:FileAudit"] = "Server=sql01;Database=FileAuditDb;User Id=sa;Password=GeheimesPasswort1",
        });

        Assert.DoesNotContain("GeheimesPasswort1", html, StringComparison.Ordinal);
        Assert.DoesNotContain(Support.TestApp.SigningKey, html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("anna", "true")]
    [InlineData("olaf", "false")]
    public async Task Aenderung_wird_nur_Admins_angeboten(string user, string admin)
    {
        var html = await GetAsync("/Settings", user);

        Assert.Contains($"data-admin=\"{admin}\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Skript_schreibt_keine_Daten_als_Html_und_bestaetigt_Aenderungen()
    {
        var js = await GetAsync("/js/settings.js");

        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
        {
            Assert.DoesNotContain(sink, js, StringComparison.Ordinal);
        }

        Assert.Contains("textContent", js, StringComparison.Ordinal);
        Assert.Contains("confirm(", js, StringComparison.Ordinal);
        Assert.Contains("/api/settings", js, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Stylesheet_nutzt_nur_Theme_Variablen()
    {
        var css = await GetAsync("/css/settings.css");

        Assert.DoesNotMatch(@"#[0-9a-fA-F]{3,8}\b", css);
    }
}
