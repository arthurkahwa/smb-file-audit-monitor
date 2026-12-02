using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Servers;

/// <summary>Server- und Freigabenseite: Zugriff, Zugänglichkeit, Ausgabe-Kodierung (Issue #27).</summary>
public sealed class ServersPageTests
{
    private static async Task<string> GetAsync(string path, string user = "olaf")
    {
        await using var app = ServersTestApp.Create(new FakeServerStore());
        using var client = await EventsTestApp.ClientAsync(app, user);
        using var response = await client.GetAsync(new Uri(path, UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    [Theory]
    [InlineData("Servers")]
    [InlineData("Shares")]
    public async Task Seite_verlangt_Auditor_Policy_wenn_Negotiate_aktiv_ist(string page)
    {
        await using var app = ServersTestApp.Create(new FakeServerStore(), new() { ["Auth:Negotiate:Enabled"] = "true" });

        var endpoint = app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == page);

        Assert.Contains(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AuthPolicies.Auditor);
    }

    [Theory]
    [InlineData("/Servers", "servers")]
    [InlineData("/Shares", "shares")]
    public async Task Seite_ist_zugaenglich_aufgebaut(string path, string script)
    {
        var html = await GetAsync(path);

        Assert.Contains("<caption", html, StringComparison.Ordinal);
        Assert.Contains("scope=\"col\"", html, StringComparison.Ordinal);
        Assert.Contains("id=\"alertBanner\"", html, StringComparison.Ordinal);
        Assert.Contains("role=\"alert\"", html, StringComparison.Ordinal); // rote Warnung wird angesagt
        Assert.Contains("aria-current=\"page\"", html, StringComparison.Ordinal);
        Assert.Contains($"js/{script}.js", html, StringComparison.Ordinal);
        Assert.Contains("css/servers.css", html, StringComparison.Ordinal);
        Assert.DoesNotContain("Html.Raw", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("anna", "true")]
    [InlineData("olaf", "false")]
    public async Task Verwaltung_wird_nur_Admins_angeboten(string user, string admin)
    {
        var html = await GetAsync("/Shares", user);

        Assert.Contains($"data-admin=\"{admin}\"", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/js/servers.js")]
    [InlineData("/js/shares.js")]
    public async Task Skripte_schreiben_keine_Daten_als_Html(string path)
    {
        var js = await GetAsync(path);

        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
        {
            Assert.DoesNotContain(sink, js, StringComparison.Ordinal);
        }

        Assert.Contains("textContent", js, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Skripte_kennen_Warnzustaende_und_Offline()
    {
        var servers = await GetAsync("/js/servers.js");
        var shares = await GetAsync("/js/shares.js");

        Assert.Contains("Offline", servers, StringComparison.Ordinal);
        Assert.Contains("AuditingNotConfigured", shares, StringComparison.Ordinal);
        Assert.Contains("Unresolved", shares, StringComparison.Ordinal);
        Assert.Contains("Critical", shares, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Stylesheet_nutzt_nur_Theme_Variablen()
    {
        var css = await GetAsync("/css/servers.css");

        Assert.DoesNotMatch(@"#[0-9a-fA-F]{3,8}\b", css); // keine festen Farben
    }
}
