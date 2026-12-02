using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace SmbFileAuditMonitor.WebApp.Tests;

/// <summary>Web-Shell: Startseite, Layout, Theme-Bootstrap und Navigation (Issue #14).</summary>
public sealed class LayoutTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    private async Task<string> GetIndexAsync()
    {
        using var client = factory.CreateClient();
        using var response = await client.GetAsync(new Uri("/", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Startseite_liefert_200_und_Html()
    {
        using var client = factory.CreateClient();
        using var response = await client.GetAsync(new Uri("/", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Theme_Bootstrap_steht_im_Head_vor_dem_Stylesheet()
    {
        var html = await GetIndexAsync();

        var head = html.IndexOf("<head>", StringComparison.Ordinal);
        var headEnd = html.IndexOf("</head>", StringComparison.Ordinal);
        var bootstrap = html.IndexOf("localStorage.getItem('sfam-theme')", StringComparison.Ordinal);
        var stylesheet = html.IndexOf("css/theme.css", StringComparison.Ordinal);

        Assert.True(head >= 0 && headEnd > head, "Kein <head> gefunden.");
        Assert.True(bootstrap > head && bootstrap < headEnd, "Bootstrap-Skript muss im <head> stehen.");
        Assert.True(stylesheet > bootstrap, "Bootstrap-Skript muss vor dem Stylesheet stehen.");
        Assert.True(stylesheet < headEnd, "Stylesheet muss im <head> stehen.");

        var firstLink = html.IndexOf("<link", head, StringComparison.Ordinal);
        Assert.True(firstLink < 0 || firstLink > bootstrap, "Kein Stylesheet vor dem Bootstrap-Skript.");
    }

    [Fact]
    public async Task Theme_Bootstrap_ist_gegen_fehlenden_localStorage_abgesichert_und_dunkel_als_Standard()
    {
        var html = await GetIndexAsync();
        var start = html.IndexOf("localStorage.getItem('sfam-theme')", StringComparison.Ordinal);
        var scriptStart = html.LastIndexOf("<script", start, StringComparison.Ordinal);
        var scriptEnd = html.IndexOf("</script>", start, StringComparison.Ordinal);
        var script = html[scriptStart..scriptEnd];

        Assert.Contains("try", script, StringComparison.Ordinal);
        Assert.Contains("catch", script, StringComparison.Ordinal);
        Assert.Contains("t === 'light' ? 'light' : 'dark'", script, StringComparison.Ordinal);
        Assert.Contains("data-theme=\"dark\"", html[..scriptStart], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Header_enthaelt_Produktname_und_Theme_Umschalter()
    {
        var html = await GetIndexAsync();

        Assert.Contains("<header class=\"bar\"", html, StringComparison.Ordinal);
        Assert.Contains("SMB File Audit Monitor", html, StringComparison.Ordinal);
        Assert.Contains("id=\"themeBtn\"", html, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Farbschema wechseln\"", html, StringComparison.Ordinal);
        Assert.Contains("js/site.js", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Dashboard")]
    [InlineData("Server")]
    [InlineData("Freigaben")]
    [InlineData("ML")]
    [InlineData("Ereignisse")]
    [InlineData("Sicherheit")]
    [InlineData("Datenschutz")]
    [InlineData("Betrieb")]
    [InlineData("Einstellungen")]
    public async Task Navigation_enthaelt_Platzhalter(string label)
    {
        var html = await GetIndexAsync();
        Assert.Contains($">{label}</a>", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Layout_bietet_Sprunglink_zum_Inhalt()
    {
        var html = await GetIndexAsync();
        Assert.Contains("href=\"#inhalt\"", html, StringComparison.Ordinal);
        Assert.Contains("id=\"inhalt\"", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("b-Create")]
    [InlineData("b-Update")]
    [InlineData("b-Delete")]
    [InlineData("b-Rename")]
    [InlineData("b-Low")]
    [InlineData("b-Medium")]
    [InlineData("b-High")]
    [InlineData("b-Critical")]
    [InlineData("lvl-High")]
    public async Task Startseite_demonstriert_Komponenten(string cssClass)
    {
        var html = await GetIndexAsync();
        Assert.Contains(cssClass, html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/css/theme.css", "text/css")]
    [InlineData("/js/site.js", "text/javascript")]
    public async Task Statische_Dateien_werden_ausgeliefert(string path, string mediaType)
    {
        using var client = factory.CreateClient();
        using var response = await client.GetAsync(new Uri(path, UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(mediaType, response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Umschalter_Skript_persistiert_unter_sfam_theme()
    {
        using var client = factory.CreateClient();
        var js = await client.GetStringAsync(new Uri("/js/site.js", UriKind.Relative));

        Assert.Contains("localStorage.setItem('sfam-theme'", js, StringComparison.Ordinal);
        Assert.Contains("catch", js, StringComparison.Ordinal);
    }
}
