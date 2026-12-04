using System.Globalization;
using Microsoft.AspNetCore.SignalR.Client;
using NBomber.Contracts;
using NBomber.Contracts.Stats;
using NBomber.CSharp;

namespace SmbFileAuditMonitor.LoadTests.Api;

/// <summary>Profil der API-Last.</summary>
/// <param name="EventsRate">Anfragen/s auf das Ereignisprotokoll (<c>/api/events</c>, wechselnde Filter).</param>
/// <param name="ConsoleRate">Anfragen/s auf die übrigen Konsolen-Endpunkte (Server, Freigaben, ML, Ledger, Betrieb).</param>
/// <param name="HubConnectRate">SignalR-Verbindungsaufbauten/s (negotiate, Verbindung, SubscribeToAll, Abbau).</param>
/// <param name="Duration">Dauer.</param>
public sealed record ApiLoadProfile(double EventsRate, double ConsoleRate, double HubConnectRate, TimeSpan Duration)
{
    /// <summary>Kurzprofil für CI (in-process, kein Rate-Limit).</summary>
    public static ApiLoadProfile Ci { get; } = new(40, 40, 2, TimeSpan.FromSeconds(30));

    /// <summary>
    /// Lab: unterhalb des produktiven Rate-Limits je Client-IP (600/min = 10/s), damit die Messung die Anwendung zeigt
    /// und nicht den Limiter; SignalR-Aufbauten zählen mit.
    /// </summary>
    public static ApiLoadProfile Lab { get; } = new(4, 4, 0.5, TimeSpan.FromMinutes(10));
}

/// <summary>Ergebnis einer Szenario-Gruppe.</summary>
public sealed record ApiLoadResult(
    long Requests,
    long Failures,
    long RateLimited,
    double P50Ms,
    double P95Ms,
    double P99Ms,
    double HubConnectP95Ms,
    long HubConnectFailures,
    IReadOnlyList<string> ScenarioLines);

/// <summary>NBomber-Szenarien gegen REST und SignalR der Konsole.</summary>
public static class ApiLoad
{
    private static readonly string[] EventQueries =
    [
        "api/events?pageSize=100",
        "api/events?pageSize=100&action=Delete",
        "api/events?pageSize=50&attribution=Matched",
        "api/events/lookups",
    ];

    private static readonly string[] ConsoleQueries =
    [
        "api/servers",
        "api/shares",
        "api/ml/summary",
        "api/ledger/status",
        "api/ops/dead-letters?status=Pending",
        "api/ops/reconciliation",
        "api/me",
    ];

    /// <summary>Führt die Last aus; Berichte (HTML, Markdown) nach <paramref name="reportFolder"/>.</summary>
    public static ApiLoadResult Run(ConsoleApi api, string token, ApiLoadProfile profile, string reportFolder)
    {
        ArgumentNullException.ThrowIfNull(api);
        ArgumentNullException.ThrowIfNull(profile);
        using var http = api.CreateClient(token, maxConnections: 256);

        var scenarios = new List<ScenarioProps>
        {
            Rest("rest_events", http, EventQueries, profile.EventsRate, profile.Duration),
            Rest("rest_console", http, ConsoleQueries, profile.ConsoleRate, profile.Duration),
        };
        if (profile.HubConnectRate > 0)
        {
            scenarios.Add(HubConnect(api, token, profile.HubConnectRate, profile.Duration));
        }

        var stats = NBomberRunner
            .RegisterScenarios([.. scenarios])
            .WithTestSuite("SmbFileAuditMonitor")
            .WithTestName("api-last")
            .WithReportFolder(reportFolder)
            .WithReportFormats(ReportFormat.Html, ReportFormat.Md)
            .WithoutReports()
            .Run();

        var rest = stats.ScenarioStats.Where(s => s.ScenarioName.StartsWith("rest_", StringComparison.Ordinal)).ToList();
        var hub = stats.ScenarioStats.FirstOrDefault(s => s.ScenarioName == "hub_connect");
        var lines = stats.ScenarioStats.Select(s => string.Create(CultureInfo.InvariantCulture,
            $"{s.ScenarioName}: {Total(s)} Anfragen, {s.Fail.Request.Count} Fehler, p50 {s.Ok.Latency.Percent50:0} ms, p95 {s.Ok.Latency.Percent95:0} ms, p99 {s.Ok.Latency.Percent99:0} ms, {s.Ok.Request.RPS:0.#} /s"))
            .ToList();
        return new ApiLoadResult(
            rest.Sum(Total),
            rest.Sum(s => (long)s.Fail.Request.Count),
            rest.Sum(s => s.Fail.StatusCodes.Where(c => c.StatusCode == "429").Sum(c => (long)c.Count)),
            rest.Max(s => s.Ok.Latency.Percent50),
            rest.Max(s => s.Ok.Latency.Percent95),
            rest.Max(s => s.Ok.Latency.Percent99),
            hub?.Ok.Latency.Percent95 ?? 0,
            hub?.Fail.Request.Count ?? 0,
            lines);
    }

    private static long Total(ScenarioStats s) => (long)s.Ok.Request.Count + s.Fail.Request.Count;

    private static ScenarioProps Rest(string name, HttpClient http, string[] paths, double rate, TimeSpan duration)
    {
        return Scenario.Create(name, async context =>
            {
                var path = paths[context.InvocationNumber % paths.Length];
                try
                {
                    using var response = await http.GetAsync(new Uri(path, UriKind.Relative), context.ScenarioCancellationToken).ConfigureAwait(false);
                    var body = await response.Content.ReadAsByteArrayAsync(context.ScenarioCancellationToken).ConfigureAwait(false);
                    var code = ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture);
                    return response.IsSuccessStatusCode
                        ? Response.Ok(statusCode: code, sizeBytes: body.Length)
                        : Response.Fail(statusCode: code, message: path, sizeBytes: body.Length);
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
                {
                    return Response.Fail(statusCode: "exception", message: ex.GetType().Name);
                }
            })
            .WithWarmUpDuration(TimeSpan.FromSeconds(3))
            .WithLoadSimulations(Inject(rate, duration));
    }

    private static ScenarioProps HubConnect(ConsoleApi api, string token, double rate, TimeSpan duration)
    {
        return Scenario.Create("hub_connect", async context =>
            {
                var connection = new HubConnectionBuilder()
                    .WithUrl(new Uri(api.BaseUrl, "hubs/audit"), o => api.ConfigureHub(o, token))
                    .Build();
                try
                {
                    await connection.StartAsync(context.ScenarioCancellationToken).ConfigureAwait(false);
                    await connection.InvokeAsync("SubscribeToAll", context.ScenarioCancellationToken).ConfigureAwait(false);
                    return Response.Ok(statusCode: "connected");
                }
                catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException or System.Net.WebSockets.WebSocketException)
                {
                    return Response.Fail(statusCode: "exception", message: ex.GetType().Name);
                }
                finally
                {
                    await connection.DisposeAsync().ConfigureAwait(false);
                }
            })
            .WithoutWarmUp()
            .WithLoadSimulations(Inject(rate, duration));
    }

    /// <summary>Gleichmäßige Rate; Bruchteile über ein längeres Intervall (z. B. 0,5/s = 1 je 2 s).</summary>
    private static LoadSimulation Inject(double rate, TimeSpan duration)
    {
        if (rate >= 1)
        {
            return Simulation.Inject(rate: (int)Math.Round(rate), interval: TimeSpan.FromSeconds(1), during: duration);
        }

        return Simulation.Inject(rate: 1, interval: TimeSpan.FromSeconds(1 / rate), during: duration);
    }
}
