using System.Net;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>SignalR-Hub: Autorisierung, JWT per Query, begrenzter Gruppenbeitritt, Live-Push und Gap-Replay.</summary>
public sealed class AuditHubTests
{
    private const string Negotiate = "/hubs/audit/negotiate?negotiateVersion=1";

    private static readonly Dictionary<string, string?> LiveSettings = new()
    {
        ["EventFeed:Enabled"] = "true",
        ["EventFeed:PollIntervalMs"] = "100",
        ["EventFeed:SettleMs"] = "0",
    };

    private static HubConnection Connect(WebApplicationFactory<Program> app, string token) =>
        new HubConnectionBuilder()
            .WithUrl(new Uri("http://localhost/hubs/audit"), o =>
            {
                o.HttpMessageHandlerFactory = _ => app.Server.CreateHandler();
                o.Transports = HttpTransportType.LongPolling;
                o.AccessTokenProvider = () => Task.FromResult<string?>(token);
            })
            .Build();

    private static async Task<string> TokenAsync(WebApplicationFactory<Program> app, string user)
    {
        using var anon = app.CreateClient();
        return await TestApp.LoginAsync(anon, user, "pw-" + user);
    }

    [Fact]
    public async Task Negotiate_ohne_Anmeldung_401()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = app.CreateClient();

        using var response = await client.PostAsync(new Uri(Negotiate, UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Negotiate_ohne_Rolle_403()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        var issued = app.Services.GetRequiredService<ITokenService>().Issue("nina", "Nina Nobody", ["Gast"]);
        using var client = app.WithBearer(issued.Token);

        using var response = await client.PostAsync(new Uri(Negotiate, UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Negotiate_mit_Token_im_Query_200_nur_fuer_den_Hub()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        var token = await TokenAsync(app, "olaf");
        using var client = app.CreateClient();

        using var hub = await client.PostAsync(new Uri($"{Negotiate}&access_token={token}", UriKind.Relative), null);
        using var api = await client.GetAsync(new Uri($"/api/events?access_token={token}", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, hub.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, api.StatusCode); // Query-Token gilt ausschließlich am Hub
    }

    [Fact]
    public async Task Negotiate_mit_ungueltigem_Token_im_Query_401()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = app.CreateClient();

        using var response = await client.PostAsync(new Uri($"{Negotiate}&access_token=kaputt.kaputt.kaputt", UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Resume_liefert_verpasste_Zeilen_nach()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1), FakeLedger.Row(2), FakeLedger.Row(3));
        await using var app = EventsTestApp.Create(ledger);
        await using var hub = Connect(app, await TokenAsync(app, "olaf"));
        await hub.StartAsync();

        var result = await hub.InvokeAsync<ReplayResult>("Resume", 1L);

        Assert.Equal(ReplayStatus.Replayed, result.Status);
        Assert.Equal([2L, 3], result.Events.Select(e => e.Id).ToArray());
    }

    [Fact]
    public async Task Resume_ueber_dem_Limit_verlangt_Neuladen()
    {
        var ledger = new FakeLedger();
        for (var i = 1; i <= 10; i++)
        {
            ledger.Add(FakeLedger.Row(i));
        }

        await using var app = EventsTestApp.Create(ledger, new() { ["EventFeed:ReplayMax"] = "3" });
        await using var hub = Connect(app, await TokenAsync(app, "olaf"));
        await hub.StartAsync();

        var result = await hub.InvokeAsync<ReplayResult>("Resume", 1L);

        Assert.Equal(ReplayStatus.RefetchRequired, result.Status);
        Assert.Empty(result.Events);
        Assert.Equal(10, result.LatestId);
    }

    [Fact]
    public async Task Ungueltige_Hub_Argumente_werden_abgelehnt()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        await using var hub = Connect(app, await TokenAsync(app, "olaf"));
        await hub.StartAsync();

        await Assert.ThrowsAsync<HubException>(() => hub.InvokeAsync<ReplayResult>("Resume", -1L));
        await Assert.ThrowsAsync<HubException>(() => hub.InvokeAsync("SubscribeToServer", 0));
        await Assert.ThrowsAsync<HubException>(() => hub.InvokeAsync("SubscribeToShare", -4));
    }

    [Fact]
    public async Task Neue_Zeilen_werden_live_an_abonnierte_Clients_gepusht_und_Gruppen_begrenzen()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1));
        await using var app = EventsTestApp.Create(ledger, LiveSettings);
        var token = await TokenAsync(app, "olaf");
        await using var all = Connect(app, token);
        await using var other = Connect(app, token);
        var seenAll = new List<long>();
        var seenOther = new List<long>();
        all.On<EventDto>("ReceiveAuditEvent", e => { lock (seenAll) { seenAll.Add(e.Id); } });
        other.On<EventDto>("ReceiveAuditEvent", e => { lock (seenOther) { seenOther.Add(e.Id); } });
        await all.StartAsync();
        await other.StartAsync();
        await all.InvokeAsync("SubscribeToAll");
        await other.InvokeAsync("SubscribeToServer", 99); // fremder Server: darf nichts erhalten
        await Task.Delay(400); // Tailer setzt sein Wasserzeichen auf Id 1

        ledger.Add(FakeLedger.Row(2));
        await WaitAsync(() => { lock (seenAll) { return seenAll.Count >= 1; } });
        await Task.Delay(300);

        lock (seenAll) { Assert.Equal([2L], seenAll.ToArray()); }
        lock (seenOther) { Assert.Empty(seenOther); }
    }

    private static async Task WaitAsync(Func<bool> condition)
    {
        for (var i = 0; i < 60 && !condition(); i++)
        {
            await Task.Delay(100);
        }

        Assert.True(condition(), "Zeitüberschreitung beim Warten auf den Push.");
    }
}
