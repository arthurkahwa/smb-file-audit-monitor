using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>Ereignisprotokoll-Seite: Zugänglichkeit, Layout-Einbindung, Ausgabe-Kodierung (Issue #26).</summary>
public sealed partial class EventsPageTests
{
    private static async Task<string> GetAsync(string path, string user = "olaf")
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, user);
        using var response = await client.GetAsync(new Uri(path, UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Seite_verlangt_Auditor_Policy_wenn_Negotiate_aktiv_ist()
    {
        // Der TestServer kann kein Negotiate; geprüft wird daher die Endpunkt-Metadaten statt einer anonymen Anfrage
        await using var app = EventsTestApp.Create(new FakeLedger(), new() { ["Auth:Negotiate:Enabled"] = "true" });

        var endpoint = app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == "Events");

        Assert.Contains(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AuthPolicies.Auditor);
    }

    [Fact]
    public async Task Seite_ist_zugaenglich_aufgebaut()
    {
        var html = await GetAsync("/Events");

        Assert.Contains("<caption", html, StringComparison.Ordinal);
        Assert.Contains("scope=\"col\"", html, StringComparison.Ordinal);
        Assert.Matches(LiveRegion(), html); // Live-Region für neue Zeilen
        Assert.Contains("aria-current=\"page\"", html, StringComparison.Ordinal);
        Assert.Contains("lang=\"de\"", html, StringComparison.Ordinal);
        Assert.Contains("js/events.js", html, StringComparison.Ordinal);
        Assert.Contains("css/theme.css", html, StringComparison.Ordinal); // Layout aus #14
    }

    [Fact]
    public async Task SignalR_Client_kommt_von_cdnjs_mit_fester_Version_und_Integritaet()
    {
        var html = await GetAsync("/Events");

        Assert.Matches(CdnScript(), html);
    }

    [Fact]
    public async Task Filter_haben_beschriftete_Felder()
    {
        var html = await GetAsync("/Events");

        foreach (var id in new[] { "f-server", "f-share", "f-action", "f-attribution", "f-from", "f-to", "f-subject" })
        {
            Assert.Contains($"id=\"{id}\"", html, StringComparison.Ordinal);
            Assert.Contains($"for=\"{id}\"", html, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Seiten_und_Skripte_zeigen_den_Klarnamen_statt_des_Pseudonyms()
    {
        var events = await GetAsync("/js/events.js");
        var ml = await GetAsync("/js/ml.js");
        var index = await GetAsync("/");

        Assert.Contains("ev.subjectName", events, StringComparison.Ordinal);
        Assert.Contains("/api/events/subjects", events, StringComparison.Ordinal);
        Assert.Contains("r.subjectName", ml, StringComparison.Ordinal);
        Assert.Contains("u.subjectName", ml, StringComparison.Ordinal);
        Assert.Contains("evt.subjectName", index, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Seite_und_Skript_schreiben_keine_Daten_als_Html()
    {
        var html = await GetAsync("/Events");
        var js = await GetAsync("/js/events.js");

        Assert.DoesNotContain("Html.Raw", html, StringComparison.Ordinal);
        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
        {
            Assert.DoesNotContain(sink, js, StringComparison.Ordinal);
        }

        Assert.Contains("textContent", js, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Skript_vergleicht_den_Anomalie_Score_mit_dem_wirksamen_Schwellwert()
    {
        var js = await GetAsync("/js/events.js");

        Assert.Contains("/api/events/display", js, StringComparison.Ordinal);
        Assert.Contains("anomalyScoreThreshold", js, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Skript_nutzt_feste_Farbklassen_fuer_Aktion_und_Risiko_nur_aus_Whitelist()
    {
        var js = await GetAsync("/js/events.js");

        foreach (var action in new[] { "Create", "Update", "Delete", "Rename" })
        {
            Assert.Contains(action, js, StringComparison.Ordinal);
        }

        foreach (var level in new[] { "Low", "Medium", "High", "Critical" })
        {
            Assert.Contains(level, js, StringComparison.Ordinal);
        }

        Assert.Contains("Resume", js, StringComparison.Ordinal); // Gap-Replay nach Reconnect
    }

    [GeneratedRegex("aria-live=\"(polite|assertive)\"|role=\"status\"")]
    private static partial Regex LiveRegion();

    [GeneratedRegex("<script src=\"https://cdnjs\\.cloudflare\\.com/ajax/libs/microsoft-signalr/\\d+\\.\\d+\\.\\d+/signalr\\.min\\.js\" integrity=\"sha384-[A-Za-z0-9+/=]+\" crossorigin=\"anonymous\"")]
    private static partial Regex CdnScript();
}
