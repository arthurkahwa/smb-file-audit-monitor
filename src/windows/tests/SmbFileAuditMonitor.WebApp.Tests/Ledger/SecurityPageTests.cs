using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Ledger;

/// <summary>Sicherheits- &amp; Integritätsseite und Integritäts-Plakette im Kopf (Issue #28, Spec Component 4).</summary>
public sealed partial class SecurityPageTests
{
    private static async Task<string> GetAsync(string path, string user = "olaf")
    {
        await using var app = LedgerTestApp.Create();
        using var client = await EventsTestApp.ClientAsync(app, user);
        using var response = await client.GetAsync(new Uri(path, UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Seite_verlangt_Auditor_Policy()
    {
        await using var app = LedgerTestApp.Create(negotiate: true);

        var endpoint = app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == "Security");

        Assert.Contains(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AuthPolicies.Auditor);
    }

    [Fact]
    public async Task Seite_enthaeltLedgerPanelVerlaufUndDeadLetter()
    {
        var html = await GetAsync("/Security");

        foreach (var id in new[] { "ledgerPanel", "ledgerStatus", "verifyBtn", "historyRows", "deadLetterPanel", "alertBox" })
        {
            Assert.Contains($"id=\"{id}\"", html, StringComparison.Ordinal);
        }

        Assert.Contains("<caption", html, StringComparison.Ordinal);
        Assert.Contains("scope=\"col\"", html, StringComparison.Ordinal);
        Assert.Matches(LiveRegion(), html);
        Assert.Contains("role=\"alert\"", html, StringComparison.Ordinal);
        Assert.Contains("aria-current=\"page\"", html, StringComparison.Ordinal);
        Assert.Contains("js/security.js", html, StringComparison.Ordinal);
        Assert.Contains("WORM", html, StringComparison.Ordinal); // Erklärtext: wo die Digests liegen
    }

    [Fact]
    public async Task Skript_schreibtKeineDatenAlsHtml_undNutztLedgerHub()
    {
        var js = await GetAsync("/js/security.js");

        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
        {
            Assert.DoesNotContain(sink, js, StringComparison.Ordinal);
        }

        Assert.Contains("textContent", js, StringComparison.Ordinal);
        Assert.Contains("LedgerTamperAlert", js, StringComparison.Ordinal);
        Assert.Contains("/api/ledger/status", js, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Kopfzeile_hatIntegritaetsPlaketteMitLinkZurSicherheitsseite()
    {
        var html = await GetAsync("/Events");

        Assert.Matches(Badge(), html);
        Assert.Contains("js/ledger-badge.js", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PlakettenSkript_liestStatus_undSchreibtNurTextContent()
    {
        var js = await GetAsync("/js/ledger-badge.js");

        Assert.Contains("/api/ledger/status", js, StringComparison.Ordinal);
        Assert.DoesNotContain("innerHTML", js, StringComparison.Ordinal);
    }

    [GeneratedRegex("aria-live=\"(polite|assertive)\"|role=\"status\"")]
    private static partial Regex LiveRegion();

    [GeneratedRegex("<a [^>]*id=\"ledgerBadge\"[^>]*href=\"/Security\"|<a [^>]*href=\"/Security\"[^>]*id=\"ledgerBadge\"")]
    private static partial Regex Badge();
}
