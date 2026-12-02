using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.Shared.Operations;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Operations;

/// <summary>Betriebs-API (Issue #30, Spec Component 4 „Operations“): Dead-Letter-Liste, Replay/Verwerfen, Abgleich.</summary>
public sealed class OperationsEndpointTests
{
    private static Uri U(string path) => new(path, UriKind.Relative);

    private static async Task<(FakeOperations Ops, HttpResponseMessage Response)> SendAsync(
        string user, HttpMethod method, string path, object? body = null, string? origin = null, FakeOperations? ops = null)
    {
        ops ??= new FakeOperations();
        await using var app = OperationsTestApp.Create(ops);
        using var client = await EventsTestApp.ClientAsync(app, user);
        using var request = new HttpRequestMessage(method, U(path));
        if (body is not null)
            request.Content = JsonContent.Create(body);
        if (origin is not null)
            request.Headers.Add("Origin", origin);
        var response = await client.SendAsync(request);
        await response.Content.LoadIntoBufferAsync();
        return (ops, response);
    }

    [Fact]
    public async Task DeadLetters_Liste_mitStatusfilterUndSeite_ohneNutzlast()
    {
        var (ops, response) = await SendAsync("olaf", HttpMethod.Get, "/api/ops/dead-letters?status=Pending&page=1&pageSize=1");
        var text = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal(("Pending", 1, 1), ops.LastDeadLetterQuery);
        var body = JsonDocument.Parse(text).RootElement;
        Assert.Equal(2, body.GetProperty("total").GetInt32());
        Assert.Equal(2, body.GetProperty("pending").GetInt32());
        Assert.Equal(1, body.GetProperty("replayed").GetInt32());
        Assert.Equal(8, body.GetProperty("items")[0].GetProperty("id").GetInt64());
        Assert.DoesNotContain("payload", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeadLetters_ohneFilter_liefertAlle()
    {
        var (ops, response) = await SendAsync("olaf", HttpMethod.Get, "/api/ops/dead-letters");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal((null, 1, 50), ops.LastDeadLetterQuery);
    }

    [Theory]
    [InlineData("status=Kaputt")]
    [InlineData("page=0")]
    [InlineData("pageSize=500")]
    [InlineData("page=x")]
    public async Task DeadLetters_ungueltigeParameter_gibt400(string query)
    {
        var (_, response) = await SendAsync("olaf", HttpMethod.Get, "/api/ops/dead-letters?" + query);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task DeadLetters_verlangtAuditorRolle()
    {
        await using var app = OperationsTestApp.Create(new FakeOperations());
        var issued = app.Services.GetRequiredService<ITokenService>().Issue("nina", "Nina Nobody", ["Gast"]);
        using var client = Support.TestApp.WithBearer(app, issued.Token);

        using var response = await client.GetAsync(U("/api/ops/dead-letters"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Replay_alsAdmin_liefertErgebnis_undUebergibtAkteur()
    {
        var (ops, response) = await SendAsync("anna", HttpMethod.Post, "/api/ops/dead-letters/7/replay");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Replayed", body.GetProperty("outcome").GetString());
        Assert.Equal(7, body.GetProperty("id").GetInt64());
        var call = Assert.Single(ops.Calls);
        Assert.Equal(("replay", 7L), (call.Kind, call.Id));
        Assert.False(string.IsNullOrWhiteSpace(call.Actor));
    }

    [Theory]
    [InlineData(DeadLetterOutcome.AlreadyReplayed, HttpStatusCode.OK)]
    [InlineData(DeadLetterOutcome.AlreadyInLedger, HttpStatusCode.OK)]
    [InlineData(DeadLetterOutcome.NotFound, HttpStatusCode.NotFound)]
    [InlineData(DeadLetterOutcome.AlreadyDiscarded, HttpStatusCode.Conflict)]
    [InlineData(DeadLetterOutcome.Unresolved, HttpStatusCode.Conflict)]
    [InlineData(DeadLetterOutcome.Conflict, HttpStatusCode.Conflict)]
    [InlineData(DeadLetterOutcome.Invalid, HttpStatusCode.Conflict)]
    public async Task Replay_Ergebnis_wirdAufStatuscodeAbgebildet(DeadLetterOutcome outcome, HttpStatusCode expected)
    {
        var ops = new FakeOperations();
        ops.ReplayOutcomes[7] = outcome;

        var (_, response) = await SendAsync("anna", HttpMethod.Post, "/api/ops/dead-letters/7/replay", ops: ops);

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.Conflict)
        {
            var body = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(outcome.ToString(), body.GetProperty("outcome").GetString());
            Assert.True(body.TryGetProperty("traceId", out _));
        }
    }

    [Fact]
    public async Task Replay_alsAuditor_istVerboten()
    {
        var (ops, response) = await SendAsync("olaf", HttpMethod.Post, "/api/ops/dead-letters/7/replay");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(ops.Calls);
    }

    [Fact]
    public async Task Replay_vonFremdemOrigin_wirdAbgewiesen()
    {
        var (ops, response) = await SendAsync("anna", HttpMethod.Post, "/api/ops/dead-letters/7/replay", origin: "https://boese.example");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(ops.Calls);
    }

    [Fact]
    public async Task Verwerfen_mitGrund_alsAdmin()
    {
        var (ops, response) = await SendAsync("anna", HttpMethod.Post, "/api/ops/dead-letters/8/discard", new { reason = "  Testdaten  " });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Discarded", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("outcome").GetString());
        Assert.Equal(("discard", 8L, "Testdaten"), (ops.Calls[0].Kind, ops.Calls[0].Id, ops.Calls[0].Reason));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Verwerfen_ohneGrund_gibt400(string? reason)
    {
        var (ops, response) = await SendAsync("anna", HttpMethod.Post, "/api/ops/dead-letters/8/discard", new { reason });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(ops.Calls);
    }

    [Fact]
    public async Task Verwerfen_zuLangerGrund_gibt400()
    {
        var (ops, response) = await SendAsync("anna", HttpMethod.Post, "/api/ops/dead-letters/8/discard", new { reason = new string('x', 501) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(ops.Calls);
    }

    [Fact]
    public async Task Verwerfen_nachReplay_gibt409()
    {
        var ops = new FakeOperations();
        ops.DiscardOutcomes[9] = DeadLetterOutcome.AlreadyReplayed;

        var (_, response) = await SendAsync("anna", HttpMethod.Post, "/api/ops/dead-letters/9/discard", new { reason = "x" }, ops: ops);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task Verwerfen_alsAuditor_istVerboten()
    {
        var (ops, response) = await SendAsync("olaf", HttpMethod.Post, "/api/ops/dead-letters/8/discard", new { reason = "x" });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(ops.Calls);
    }

    [Fact]
    public async Task Abgleich_liefertCoverageUndVerlauf()
    {
        var (ops, response) = await SendAsync("olaf", HttpMethod.Get, "/api/ops/reconciliation");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(ops.LastShareFilter);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, body.GetProperty("coverage").GetArrayLength());
        Assert.Equal(2, body.GetProperty("total").GetInt32());
        var first = body.GetProperty("items")[0];
        Assert.Equal(3, first.GetProperty("discrepanciesFound").GetInt32());
        Assert.Equal("Finance", first.GetProperty("shareName").GetString());
        Assert.Equal(JsonValueKind.Null, body.GetProperty("coverage")[1].GetProperty("coverageOn").ValueKind);
    }

    [Fact]
    public async Task Abgleich_mitFreigabefilter()
    {
        var (ops, response) = await SendAsync("olaf", HttpMethod.Get, "/api/ops/reconciliation?shareId=11");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(11, ops.LastShareFilter);
    }

    [Theory]
    [InlineData("shareId=0")]
    [InlineData("shareId=abc")]
    [InlineData("pageSize=0")]
    public async Task Abgleich_ungueltigeParameter_gibt400(string query)
    {
        var (_, response) = await SendAsync("olaf", HttpMethod.Get, "/api/ops/reconciliation?" + query);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Abgleich_verlangtAnmeldung()
    {
        await using var app = OperationsTestApp.Create(new FakeOperations());
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U("/api/ops/reconciliation"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
