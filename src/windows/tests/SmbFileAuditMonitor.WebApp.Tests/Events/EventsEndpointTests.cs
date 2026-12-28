using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>REST-Endpunkte des Ereignisprotokolls: Autorisierung, Filter, Paging, Datensparsamkeit (Issue #26).</summary>
public sealed class EventsEndpointTests
{
    [Fact]
    public async Task Ohne_Anmeldung_401()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = app.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/events", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Ohne_Rolle_403()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        var tokens = app.Services.GetRequiredService<ITokenService>();
        var issued = tokens.Issue("nina", "Nina Nobody", ["Gast"]);
        using var client = Support.TestApp.WithBearer(app, issued.Token);

        using var response = await client.GetAsync(new Uri("/api/events", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Theory]
    [InlineData("anna")]
    [InlineData("olaf")]
    public async Task Auditor_und_Admin_duerfen_lesen(string user)
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1), FakeLedger.Row(2));
        await using var app = EventsTestApp.Create(ledger);
        using var client = await EventsTestApp.ClientAsync(app, user);

        using var response = await client.GetAsync(new Uri("/api/events", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(2, doc.RootElement.GetProperty("items").GetArrayLength());
        Assert.Equal(2, doc.RootElement.GetProperty("items")[0].GetProperty("id").GetInt64());
    }

    [Fact]
    public async Task Filter_werden_an_die_Abfrage_uebergeben()
    {
        var ledger = new FakeLedger();
        await using var app = EventsTestApp.Create(ledger);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri(
            "/api/events?serverId=1&shareId=2&action=Delete&attribution=Matched&subjectId=42&from=2026-01-01T00:00:00Z&pageSize=10", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var f = ledger.LastFilter!;
        Assert.Equal((1, 2, "Delete", "Matched", 42L, 10), (f.ServerId, f.ShareId, f.Action, f.AttributionState, f.SubjectId, f.PageSize));
        Assert.NotNull(f.FromUtc);
    }

    [Fact]
    public async Task Seitengroesse_ueber_Maximum_wird_gekappt()
    {
        var ledger = new FakeLedger();
        await using var app = EventsTestApp.Create(ledger);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/events?pageSize=99999", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(EventFilterParser.MaxPageSize, ledger.LastFilter!.PageSize);
    }

    [Fact]
    public async Task Ungueltiger_Filter_400_ProblemDetails_ohne_Eingabe_und_ohne_Abfrage()
    {
        var ledger = new FakeLedger();
        await using var app = EventsTestApp.Create(ledger);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/events?action=x%27%3BDROP%20TABLE%20a--", UriKind.Relative));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("DROP", body, StringComparison.Ordinal);
        Assert.Equal(0, ledger.PageCalls);
    }

    [Fact]
    public async Task Keyset_Cursor_fuehrt_ohne_Ueberlappung_durch_die_Seiten()
    {
        var ledger = new FakeLedger();
        for (var i = 1; i <= 5; i++)
        {
            ledger.Add(FakeLedger.Row(i));
        }

        await using var app = EventsTestApp.Create(ledger);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var p1 = JsonDocument.Parse(await client.GetStringAsync(new Uri("/api/events?pageSize=2", UriKind.Relative)));
        var c1 = p1.RootElement.GetProperty("nextCursor").GetInt64();
        using var p2 = JsonDocument.Parse(await client.GetStringAsync(new Uri($"/api/events?pageSize=2&before={c1}", UriKind.Relative)));
        var c2 = p2.RootElement.GetProperty("nextCursor").GetInt64();
        using var p3 = JsonDocument.Parse(await client.GetStringAsync(new Uri($"/api/events?pageSize=2&before={c2}", UriKind.Relative)));

        static long[] Ids(JsonDocument d) => d.RootElement.GetProperty("items").EnumerateArray().Select(e => e.GetProperty("id").GetInt64()).ToArray();
        Assert.Equal([5L, 4], Ids(p1));
        Assert.Equal([3L, 2], Ids(p2));
        Assert.Equal([1L], Ids(p3));
        Assert.Equal(JsonValueKind.Null, p3.RootElement.GetProperty("nextCursor").ValueKind);
    }

    [Fact]
    public async Task Antwort_enthaelt_Pseudonym_und_Klarnamen_aber_keine_SID_oder_IP()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1, risk: "High"));
        await using var app = EventsTestApp.Create(ledger);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        var json = await client.GetStringAsync(new Uri("/api/events", UriKind.Relative));
        var lookups = await client.GetStringAsync(new Uri("/api/events/lookups", UriKind.Relative));

        // Klarname (subjectName) ist gewollt (Issue #85); SID, Schlüssel und Client-IP bleiben draußen
        foreach (var forbidden in new[] { "userName", "\"sid\"", "displayName", "subjectKey", "clientIp" })
        {
            Assert.DoesNotContain(forbidden, json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(forbidden, lookups, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains("\"subjectId\":42", json, StringComparison.Ordinal);
        Assert.Contains("\"riskLevel\":\"High\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public void EventDto_hat_nur_SubjectName_als_Klaridentitaet_keine_SID()
    {
        var names = typeof(EventDto).GetProperties().Select(p => p.Name).ToArray();

        Assert.DoesNotContain(names, n => n.Contains("UserName", StringComparison.OrdinalIgnoreCase)
            || n.Equals("Sid", StringComparison.OrdinalIgnoreCase) || n.Contains("DisplayName", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Lookups_nur_mit_Rolle()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var anon = app.CreateClient();

        using var response = await anon.GetAsync(new Uri("/api/events/lookups", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Abfragefehler_liefert_500_ohne_Details()
    {
        await using var app = EventsTestApp.Create(new FakeLedger()).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<IEventLogQuery>();
            s.AddSingleton<IEventLogQuery>(new ThrowingQuery());
        }));
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/events", UriKind.Relative));

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.DoesNotContain("geheimes-detail", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private sealed class ThrowingQuery : IEventLogQuery
    {
        public Task<EventPage> GetPageAsync(EventFilter filter, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("geheimes-detail-sql");

        public Task<EventLookups> GetLookupsAsync(CancellationToken cancellationToken) =>
            throw new InvalidOperationException("geheimes-detail-sql");
    }
}
