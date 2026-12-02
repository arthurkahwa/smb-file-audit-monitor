using System.Net;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using SmbFileAuditMonitor.WebApp.Tests.Events;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Operations;

/// <summary>Export der Metriken aus Spec Component 8.2 im Prometheus-Format unter <c>/metrics</c> (Issue #30).</summary>
public sealed class MetricsEndpointTests
{
    private static Uri U(string path) => new(path, UriKind.Relative);

    [Fact]
    public async Task Metriken_werdenExportiert_DeadLetterApiUndSignalR()
    {
        await using var app = OperationsTestApp.Create(new FakeOperations());
        using var admin = await EventsTestApp.ClientAsync(app, "anna");
        using var discard = await admin.PostAsync(U("/api/ops/dead-letters/8/discard"),
            System.Net.Http.Json.JsonContent.Create(new { reason = "Test" }));
        using var replay = await admin.PostAsync(U("/api/ops/dead-letters/7/replay"), null);
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);

        using var anon = app.CreateClient();
        var token = await TestApp.LoginAsync(anon, "olaf", "pw-olaf");
        var server = app.Server;
        await using var hub = new HubConnectionBuilder()
            .WithUrl(new Uri(server.BaseAddress, "/hubs/audit"), o =>
            {
                o.HttpMessageHandlerFactory = _ => server.CreateHandler();
                o.AccessTokenProvider = () => Task.FromResult<string?>(token);
                o.Transports = Microsoft.AspNetCore.Http.Connections.HttpTransportType.LongPolling;
            })
            .Build();
        await hub.StartAsync();

        var text = await GetMetricsAsync(anon, "smbaudit_signalr_connections");

        Assert.Contains("smbaudit_deadletter_events", text, StringComparison.Ordinal);
        Assert.Contains("outcome=\"replayed\"", text, StringComparison.Ordinal);
        Assert.Contains("outcome=\"discarded\"", text, StringComparison.Ordinal);
        Assert.Contains("smbaudit_signalr_connections", text, StringComparison.Ordinal);
        Assert.Contains("http_server_request_duration", text, StringComparison.Ordinal);
        Assert.DoesNotContain("anna", text, StringComparison.OrdinalIgnoreCase);
    }

    // Der Exporter puffert kurz; bis zu einigen Sekunden auf den erwarteten Eintrag warten
    private static async Task<string> GetMetricsAsync(HttpClient client, string expected)
    {
        var text = string.Empty;
        for (var i = 0; i < 40; i++)
        {
            using var response = await client.GetAsync(U("/metrics"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            text = await response.Content.ReadAsStringAsync();
            if (text.Contains(expected, StringComparison.Ordinal))
                break;
            await Task.Delay(250);
        }

        return text;
    }
}
