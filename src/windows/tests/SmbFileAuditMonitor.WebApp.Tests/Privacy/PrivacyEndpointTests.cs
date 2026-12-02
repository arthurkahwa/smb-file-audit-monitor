using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Privacy;

/// <summary>Identitätsauflösung und Auskunftsexport über die REST-API (Issue #29).</summary>
public class PrivacyEndpointTests
{
    private static readonly Uri Resolve7 = new("/api/privacy/subjects/7/resolve", UriKind.Relative);

    [Fact]
    public async Task Resolve_ohne_Anmeldung_401()
    {
        await using var app = PrivacyTestApp.Create(new RecordingAuditLog());
        using var client = app.CreateClient();

        using var response = await client.PostAsync(Resolve7, null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("anna")] // Admin ohne SecurityAuditor-Rolle
    public async Task Resolve_ohne_SecurityAuditor_403_und_protokolliert(string user)
    {
        var audit = new RecordingAuditLog();
        await using var app = PrivacyTestApp.Create(audit);
        using var client = await EventsTestApp.ClientAsync(app, user);

        using var response = await client.PostAsync(Resolve7, null);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain("alice", body, StringComparison.OrdinalIgnoreCase);
        var entry = Assert.Single(audit.Entries);
        Assert.Equal("IdentityResolutionDenied", entry.Action);
        Assert.Equal(user, entry.ActorName);
        Assert.Equal("7", entry.ResourceId);
    }

    [Fact]
    public async Task Resolve_als_SecurityAuditor_liefert_Identitaet_und_protokolliert()
    {
        var audit = new RecordingAuditLog();
        await using var app = PrivacyTestApp.Create(audit);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.PostAsync(Resolve7, null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(@"LAB\alice", doc.RootElement.GetProperty("userName").GetString());
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(("IdentityResolved", "Success", "olaf"), (entry.Action, entry.Result, entry.ActorName));
    }

    [Fact]
    public async Task Resolve_unbekannt_404_und_geschreddert_410()
    {
        await using var app = PrivacyTestApp.Create(new RecordingAuditLog());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var missing = await client.PostAsync(new Uri("/api/privacy/subjects/99/resolve", UriKind.Relative), null);
        using var erased = await client.PostAsync(new Uri("/api/privacy/subjects/8/resolve", UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal(HttpStatusCode.Gone, erased.StatusCode);
    }

    [Fact]
    public async Task Dsar_nur_fuer_Admin()
    {
        await using var app = PrivacyTestApp.Create(new RecordingAuditLog());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/privacy/subjects/7/dsar", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Dsar_json_und_pdf_werden_geliefert_und_protokolliert()
    {
        var audit = new RecordingAuditLog();
        await using var app = PrivacyTestApp.Create(audit);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var json = await client.GetAsync(new Uri("/api/privacy/subjects/7/dsar", UriKind.Relative));
        using var pdf = await client.GetAsync(new Uri("/api/privacy/subjects/7/dsar?format=pdf", UriKind.Relative));

        Assert.Equal("application/json", json.Content.Headers.ContentType?.MediaType);
        Assert.Contains("eventCount", await json.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal("application/pdf", pdf.Content.Headers.ContentType?.MediaType);
        Assert.StartsWith("%PDF-1.4", System.Text.Encoding.Latin1.GetString(await pdf.Content.ReadAsByteArrayAsync()), StringComparison.Ordinal);
        Assert.Equal("no-store", pdf.Headers.CacheControl?.ToString());
        Assert.Equal(2, audit.Entries.Count(e => e.Action == "DsarExported" && e.ActorName == "anna" && e.Result == "Success"));
        Assert.All(audit.Entries, e => Assert.DoesNotContain("alice", e.Detail ?? "", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Dsar_unbekanntes_Format_400_und_unbekanntes_Subjekt_404()
    {
        await using var app = PrivacyTestApp.Create(new RecordingAuditLog());
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var format = await client.GetAsync(new Uri("/api/privacy/subjects/7/dsar?format=xml", UriKind.Relative));
        using var missing = await client.GetAsync(new Uri("/api/privacy/subjects/99/dsar", UriKind.Relative));

        Assert.Equal(HttpStatusCode.BadRequest, format.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }
}
