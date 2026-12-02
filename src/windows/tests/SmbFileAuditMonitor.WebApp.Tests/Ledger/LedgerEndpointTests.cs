using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Ledger;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Ledger;

/// <summary>REST-Endpunkte der Ledger-Verifikation (Issue #28, Spec Component 5 „Ledger“).</summary>
public sealed class LedgerEndpointTests
{
    private static Uri U(string path) => new(path, UriKind.Relative);

    [Fact]
    public async Task Status_ohneErgebnis_istUnbekannt()
    {
        await using var app = LedgerTestApp.Create();
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/api/ledger/status"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Unknown", body.GetProperty("lastResult").GetString());
        Assert.Equal(JsonValueKind.Null, body.GetProperty("lastVerifiedOn").ValueKind);
    }

    [Fact]
    public async Task Status_nachErfolg_zeigtBestanden()
    {
        var store = new FakeVerificationStore();
        store.Records.Add(LedgerTestApp.Result());
        await using var app = LedgerTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        var body = await client.GetFromJsonAsync<JsonElement>(U("/api/ledger/status"));

        Assert.Equal("Passed", body.GetProperty("lastResult").GetString());
        Assert.Equal(@"\\LABWORM\LedgerDigests", body.GetProperty("digestSource").GetString());
        Assert.True(body.GetProperty("lastVerifiedOn").GetDateTime() > DateTime.MinValue);
    }

    [Fact]
    public async Task Status_nachManipulation_zeigtAlarmMitDetail()
    {
        var store = new FakeVerificationStore();
        store.Records.Add(LedgerTestApp.Result());
        store.Records.Add(LedgerTestApp.Result(ok: false, minute: 5, detail: "Hash-Abweichung"));
        await using var app = LedgerTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        var body = await client.GetFromJsonAsync<JsonElement>(U("/api/ledger/status"));

        Assert.Equal("TamperDetected", body.GetProperty("lastResult").GetString());
        Assert.Equal("Hash-Abweichung", body.GetProperty("lastFailureDetail").GetString());
    }

    [Fact]
    public async Task Status_enthaeltNaechstePruefung_ausDemPlan()
    {
        await using var app = LedgerTestApp.Create();
        var next = new DateTime(2026, 3, 1, 18, 0, 0, DateTimeKind.Utc);
        app.Services.GetRequiredService<LedgerState>().NextVerificationOn = next;
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        var body = await client.GetFromJsonAsync<JsonElement>(U("/api/ledger/status"));

        Assert.Equal(next, body.GetProperty("nextScheduledVerification").GetDateTime().ToUniversalTime());
    }

    [Fact]
    public async Task Status_istNurMitAnmeldungErreichbar()
    {
        await using var app = LedgerTestApp.Create();
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U("/api/ledger/status"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Verifizieren_alsAdmin_gibt202_undStoesstPruefungAn()
    {
        var trigger = new FakeTrigger();
        await using var app = LedgerTestApp.Create(trigger: trigger);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PostAsync(U("/api/ledger/verify"), null);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(1, trigger.Calls);
    }

    [Fact]
    public async Task Verifizieren_alsAuditor_istVerboten()
    {
        var trigger = new FakeTrigger();
        await using var app = LedgerTestApp.Create(trigger: trigger);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.PostAsync(U("/api/ledger/verify"), null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, trigger.Calls);
    }

    [Fact]
    public async Task Verifizieren_vonFremdemOrigin_wirdAbgewiesen_schuetztVorCsrf()
    {
        var trigger = new FakeTrigger();
        await using var app = LedgerTestApp.Create(trigger: trigger);
        using var client = await EventsTestApp.ClientAsync(app, "anna");
        using var request = new HttpRequestMessage(HttpMethod.Post, U("/api/ledger/verify"));
        request.Headers.Add("Origin", "https://boese.example");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, trigger.Calls);
    }

    [Fact]
    public async Task Verifizieren_vomEigenenOrigin_istErlaubt()
    {
        var trigger = new FakeTrigger();
        await using var app = LedgerTestApp.Create(trigger: trigger);
        using var client = await EventsTestApp.ClientAsync(app, "anna");
        using var request = new HttpRequestMessage(HttpMethod.Post, U("/api/ledger/verify"));
        request.Headers.Add("Origin", "http://localhost");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
    }

    [Fact]
    public async Task Verifizieren_ohneKonfiguration_gibt503()
    {
        var trigger = new FakeTrigger();
        await using var app = LedgerTestApp.Create(trigger: trigger, enabled: false);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PostAsync(U("/api/ledger/verify"), null);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(0, trigger.Calls);
    }

    [Fact]
    public async Task Historie_istSeitenweise_neuesteZuerst()
    {
        var store = new FakeVerificationStore();
        for (var m = 1; m <= 5; m++)
            store.Records.Add(LedgerTestApp.Result(minute: m));
        await using var app = LedgerTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        var body = await client.GetFromJsonAsync<JsonElement>(U("/api/ledger/history?page=2&pageSize=2"));

        Assert.Equal(5, body.GetProperty("total").GetInt32());
        Assert.Equal(2, body.GetProperty("page").GetInt32());
        Assert.Equal([3, 2], body.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("verifiedOn").GetDateTime().Minute));
    }

    [Theory]
    [InlineData("page=0")]
    [InlineData("page=abc")]
    [InlineData("pageSize=0")]
    [InlineData("pageSize=1000")]
    public async Task Historie_ungueltigeParameter_gibt400(string query)
    {
        await using var app = LedgerTestApp.Create();
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/api/ledger/history?" + query));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task DeadLetter_Uebersicht_zeigtZaehlerUndEintraegeOhneNutzlast()
    {
        var dead = new FakeDeadLetters
        {
            Overview = new DeadLetterOverview(2, 1, 0,
            [
                new DeadLetterItem(7, new DateTime(2026, 3, 1, 9, 0, 0, DateTimeKind.Utc), 3, "Timeout", 5, "Pending"),
            ]),
        };
        await using var app = LedgerTestApp.Create(deadLetters: dead);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/api/deadletters"));
        var text = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = JsonDocument.Parse(text).RootElement;
        Assert.Equal(2, body.GetProperty("pending").GetInt32());
        Assert.Equal("Timeout", body.GetProperty("items")[0].GetProperty("failureReason").GetString());
        Assert.DoesNotContain("payload", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeadLetter_Uebersicht_verlangtAnmeldung()
    {
        await using var app = LedgerTestApp.Create();
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U("/api/deadletters"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
