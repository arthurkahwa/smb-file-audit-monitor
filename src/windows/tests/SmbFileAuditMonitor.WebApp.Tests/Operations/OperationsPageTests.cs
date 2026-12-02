using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Operations;

/// <summary>Betriebsseite (Issue #30, Spec Component 4 „Operations“): Dead-Letter-Warteschlange und Abgleich-Abdeckung.</summary>
public sealed partial class OperationsPageTests
{
    private static async Task<string> GetAsync(string path, string user = "olaf")
    {
        await using var app = OperationsTestApp.Create(new FakeOperations());
        using var client = await EventsTestApp.ClientAsync(app, user);
        using var response = await client.GetAsync(new Uri(path, UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Seite_verlangt_Auditor_Policy()
    {
        await using var app = OperationsTestApp.Create(new FakeOperations(), negotiate: true);

        var endpoint = app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == "Operations");

        Assert.Contains(endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AuthPolicies.Auditor);
    }

    [Fact]
    public async Task Seite_enthaeltDeadLetterUndAbgleich_barrierefrei()
    {
        var html = await GetAsync("/Operations");

        foreach (var id in new[] { "deadLetterPanel", "dlStatus", "deadLetterRows", "reconPanel", "coverageRows", "scanRows", "discardDialog", "discardReason" })
        {
            Assert.Contains($"id=\"{id}\"", html, StringComparison.Ordinal);
        }

        Assert.Contains("<caption", html, StringComparison.Ordinal);
        Assert.Contains("scope=\"col\"", html, StringComparison.Ordinal);
        Assert.Matches(LiveRegion(), html);
        Assert.Matches(ActiveNav(), html);
        Assert.Contains("js/operations.js", html, StringComparison.Ordinal);
        Assert.Contains("maxlength=\"500\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Auditor_siehtAktionenDeaktiviert_AdminAktiv()
    {
        var auditor = await GetAsync("/Operations", "olaf");
        var admin = await GetAsync("/Operations", "anna");

        Assert.Contains("data-can-act=\"false\"", auditor, StringComparison.Ordinal);
        Assert.Contains("data-can-act=\"true\"", admin, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Skript_schreibtKeineDatenAlsHtml_undNutztOpsApi()
    {
        var js = await GetAsync("/js/operations.js");

        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
        {
            Assert.DoesNotContain(sink, js, StringComparison.Ordinal);
        }

        Assert.Contains("textContent", js, StringComparison.Ordinal);
        Assert.Contains("/api/ops/dead-letters", js, StringComparison.Ordinal);
        Assert.Contains("/api/ops/reconciliation", js, StringComparison.Ordinal);
        Assert.Contains("/replay", js, StringComparison.Ordinal);
        Assert.Contains("/discard", js, StringComparison.Ordinal);
    }

    [GeneratedRegex("aria-live=\"(polite|assertive)\"|role=\"status\"")]
    private static partial Regex LiveRegion();

    [GeneratedRegex("<a class=\"nav-item active\" href=\"/Operations\" aria-current=\"page\">")]
    private static partial Regex ActiveNav();
}
