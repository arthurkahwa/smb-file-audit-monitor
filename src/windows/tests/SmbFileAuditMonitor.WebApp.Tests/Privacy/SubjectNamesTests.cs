using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Privacy;
using SmbFileAuditMonitor.WebApp.Tests.Events;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Privacy;

/// <summary>Klarnamen statt Pseudonym für berechtigte Rollen (Issue #85); Speicherung bleibt pseudonymisiert.</summary>
public sealed class SubjectNamesTests
{
    private static RecordingAuditLog Audit(WebApplicationFactory<Program> app) =>
        (RecordingAuditLog)app.Services.GetRequiredService<IAppAuditLog>();

    private static HubConnection Connect(WebApplicationFactory<Program> app, string token) =>
        new HubConnectionBuilder()
            .WithUrl(new Uri("http://localhost/hubs/audit"), o =>
            {
                o.HttpMessageHandlerFactory = _ => app.Server.CreateHandler();
                o.Transports = HttpTransportType.LongPolling;
                o.AccessTokenProvider = () => Task.FromResult<string?>(token);
            })
            .Build();

    // ---- Lookup ----

    [Fact]
    public async Task Lookup_liefert_Anzeigenamen_Konto_oder_Platzhalter()
    {
        var store = new StubSubjectStore();
        var lookup = new SubjectNameLookup(store);

        var names = await lookup.GetAsync([42, 43, 8, 999], CancellationToken.None);

        Assert.Equal("Erika Muster", names[42]);
        Assert.Equal(@"LAB\bob", names[43]); // kein Anzeigename: Konto
        Assert.Equal(SubjectNames.ErasedPlaceholder, names[8]); // geschreddert
        Assert.Equal(SubjectNames.ErasedPlaceholder, names[999]); // unbekannt
        Assert.Equal("gelöschte Identität", SubjectNames.ErasedPlaceholder);
    }

    [Fact]
    public async Task Lookup_fragt_je_Instanz_einmal_im_Batch_und_cached()
    {
        var store = new StubSubjectStore();
        var lookup = new SubjectNameLookup(store);

        await lookup.GetAsync([42, 42, 43], CancellationToken.None);
        await lookup.GetAsync([42, 43], CancellationToken.None);

        Assert.Equal(1, store.GetManyCalls);
    }

    // ---- REST ----

    [Fact]
    public async Task Ereignisseite_enthaelt_Klarnamen_und_genau_einen_Sammeleintrag()
    {
        var ledger = new FakeLedger().Add(
            FakeLedger.Row(1), FakeLedger.Row(2, subjectId: 43), FakeLedger.Row(3, subjectId: 8), FakeLedger.Row(4));
        await using var app = EventsTestApp.Create(ledger);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/events", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var names = doc.RootElement.GetProperty("items").EnumerateArray()
            .ToDictionary(i => i.GetProperty("id").GetInt64(), i => i.GetProperty("subjectName").GetString());
        Assert.Equal("Erika Muster", names[1]);
        Assert.Equal(@"LAB\bob", names[2]);
        Assert.Equal("gelöschte Identität", names[3]);

        var entry = Assert.Single(Audit(app).Entries, e => e.Action == "IdentitiesDisclosed");
        Assert.Equal("olaf", entry.ActorName);
        Assert.Equal("events", entry.ResourceId);
        Assert.Contains("3 Subjekte", entry.Detail, StringComparison.Ordinal); // Ids 42, 43, 8 – nicht je Zeile
        Assert.DoesNotContain("Erika", entry.Detail ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public async Task Leere_Seite_erzeugt_keinen_Auditeintrag()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.GetAsync(new Uri("/api/events", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain(Audit(app).Entries, e => e.Action == "IdentitiesDisclosed");
    }

    [Fact]
    public async Task Scheitert_das_Audit_gibt_es_keine_Namen()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1));
        await using var app = EventsTestApp.Create(ledger).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<IAppAuditLog>();
            s.AddSingleton<IAppAuditLog>(new ThrowingAuditLog());
        }));
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/events", UriKind.Relative));

        Assert.False(response.IsSuccessStatusCode);
        Assert.DoesNotContain("Erika", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Subjektliste_fuer_den_Filter_nennt_nur_aktive_Namen_und_wird_auditiert()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/events/subjects", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var items = doc.RootElement.EnumerateArray().ToDictionary(i => i.GetProperty("id").GetInt64(), i => i.GetProperty("name").GetString());
        Assert.Equal("Erika Muster", items[42]);
        Assert.False(items.ContainsKey(8)); // geschreddert
        var entry = Assert.Single(Audit(app).Entries, e => e.Action == "IdentitiesDisclosed");
        Assert.Equal("subjects", entry.ResourceId);
    }

    [Fact]
    public async Task Subjektliste_ohne_Rolle_403()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        var issued = app.Services.GetRequiredService<SmbFileAuditMonitor.WebApp.Auth.ITokenService>().Issue("nina", "Nina Nobody", ["Gast"]);
        using var client = TestApp.WithBearer(app, issued.Token);

        using var response = await client.GetAsync(new Uri("/api/events/subjects", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    // ---- Hub ----

    [Fact]
    public async Task Hub_Verbindung_wird_einmal_auditiert_und_Resume_liefert_Namen()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1), FakeLedger.Row(2), FakeLedger.Row(3, subjectId: 43));
        await using var app = EventsTestApp.Create(ledger);
        using var anon = app.CreateClient();
        var token = await TestApp.LoginAsync(anon, "olaf", "pw-olaf");
        await using var hub = Connect(app, token);
        await hub.StartAsync();

        var result = await hub.InvokeAsync<ReplayResult>("Resume", 1L);

        Assert.Equal("Erika Muster|" + @"LAB\bob", string.Join("|", result.Events.Select(e => e.SubjectName)));
        var entries = Audit(app).Entries.Where(e => e.Action == "IdentitiesDisclosed").ToList();
        Assert.Contains(entries, e => e.ResourceId == "feed-connect");
        Assert.Single(entries, e => e.ResourceId == "feed-resume");
    }

    [Fact]
    public async Task Live_Feed_enthaelt_den_aufgeloesten_Namen()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1));
        await using var app = EventsTestApp.Create(ledger, new()
        {
            ["EventFeed:Enabled"] = "true", ["EventFeed:PollIntervalMs"] = "100", ["EventFeed:SettleMs"] = "0",
        });
        using var anon = app.CreateClient();
        var token = await TestApp.LoginAsync(anon, "olaf", "pw-olaf");
        await using var hub = Connect(app, token);
        var seen = new TaskCompletionSource<EventDto>(TaskCreationOptions.RunContinuationsAsynchronously);
        hub.On<EventDto>("ReceiveAuditEvent", e => seen.TrySetResult(e));
        await hub.StartAsync();
        await hub.InvokeAsync("SubscribeToAll");
        await Task.Delay(400); // Tailer initialisiert Wasserzeichen
        ledger.Add(FakeLedger.Row(2));

        var evt = await seen.Task.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal("Erika Muster", evt.SubjectName);
    }

    // ---- ML ----

    [Fact]
    public async Task Ml_Insights_enthalten_Namen_und_einen_Sammeleintrag_je_Anfrage()
    {
        var db = new Ml.MlDashboardTests.FakeDb();
        db.AddEvent(1, "Delete", 42, "High", 0.9, true);
        db.AddEvent(2, "Delete", 43, "High", 0.8, true);
        await using var app = Ml.MlDashboardTests.MlTestApp.Create(db);
        using var client = await Ml.MlDashboardTests.MlTestApp.ClientAsync(app, "olaf");

        using var risky = await client.GetAsync(new Uri("/api/ml/top-risky?limit=10", UriKind.Relative));
        using var users = await client.GetAsync(new Uri("/api/ml/top-users?limit=10", UriKind.Relative));

        var riskyBody = await risky.Content.ReadAsStringAsync();
        Assert.True(riskyBody.Contains("\"subjectName\":\"Erika Muster\"", StringComparison.Ordinal), riskyBody);
        Assert.Contains("\"subjectName\":\"Erika Muster\"", riskyBody, StringComparison.Ordinal);
        Assert.Contains("\"subjectName\":\"LAB\\\\bob\"", await users.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(2, Audit(app).Entries.Count(e => e.Action == "IdentitiesDisclosed"));
    }

    private sealed class ThrowingAuditLog : IAppAuditLog
    {
        public Task WriteAsync(AppAuditEntry entry, CancellationToken ct) => throw new InvalidOperationException("Audit nicht erreichbar.");
    }
}
