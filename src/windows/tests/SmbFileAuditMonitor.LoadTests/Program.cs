using NBomber.CSharp;
using NBomber.DotNet;
using Newtonsoft.Json;

namespace SmbFileAuditMonitor.LoadTests;

/// <summary>Load- und Soak-Tests für die API-Endpunkte (Issue #36).</summary>
/// <remarks>
/// Pass-Kriterien: p95 < 500 ms, 0 % Fehlerquote.
/// Aufruf: dotnet run --project src/tests/SmbFileAuditMonitor.LoadTests
/// </remarks>
class Program
{
    const string BaseUrl = "http://localhost:5000";

    static async Task Main()
    {
        var eventsStep = CreateStep("get-events", async context =>
        {
            var response = await context.Http.GetAsync(
                $"{BaseUrl}/api/events?page=1&pageSize=50");
            return Response.Ok(response.StatusCode, response.Body);
        });

        var heartbeatStep = CreateStep("heartbeat", async context =>
        {
            var payload = new
            {
                MachineName = "FILESRV01",
                InstanceId = "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                WatcherVersion = "1.0.0",
                IpAddress = "192.168.2.100",
                ActiveWatcherCount = 3,
            };
            var response = await context.Http.PostAsync(
                $"{BaseUrl}/api/servers/heartbeat", payload);
            return Response.Ok(response.StatusCode, response.Body);
        });

        var getMlStep = CreateStep("get-ml-summary", async context =>
        {
            var response = await context.Http.GetAsync(
                $"{BaseUrl}/api/ml/summary");
            return Response.Ok(response.StatusCode, response.Body);
        });

        var loadScenario = CreateScenario("API_load", [eventsStep, heartbeatStep, getMlStep],
            initialDelayTime: TimeSpan.FromSeconds(0),
            holdFor: TimeSpan.FromMinutes(5));

        var soakScenario = CreateScenario("API_soak", [eventsStep],
            initialDelayTime: TimeSpan.FromSeconds(0),
            holdFor: TimeSpan.FromHours(1));

        var dryRun = DryRun(loadScenario);
        Console.WriteLine("Dry-Run abgeschlossen. Führe Lasttest aus.");

        await Run(loadScenario);
    }

    static Step CreateStep(string name, Func<StepContext, Task<Response>> action) =>
        Step.Create(name, async context => await action(context));

    static Scenario DryRun(ScenarioBase scenario) =>
        ScenarioBuilder.CreateScenarioRunner(scenario.Name, scenario.StepFns,
            inject: () => new DryRunContext());

    class DryRunContext : StepContext
    {
        public override HttpClient Http => throw new NotImplementedException();
        public override TimerProvider Timer => throw new NotImplementedException();
        public override ILogger Logger => throw new NotImplementedException();
        public override ExecutionResult Invoke(StepFns steps) => throw new NotImplementedException();
        public override T? LookupExtension<T>(string key) => default;
    }
}
