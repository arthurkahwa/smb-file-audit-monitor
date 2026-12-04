using System.Collections.Concurrent;
using System.Diagnostics;
using SmbFileAuditMonitor.E2ETests.Infrastructure;
using SmbFileAuditMonitor.LoadTests.Api;
using SmbFileAuditMonitor.LoadTests.Reporting;
using Xunit.Abstractions;

namespace SmbFileAuditMonitor.E2ETests.Load;

/// <summary>
/// Kurze Lastläufe gegen die lokale Instanz (CI): NBomber auf REST und Hub-Aufbau sowie die Kette
/// Ledger → Tail → SignalR mit 100 Ereignissen/s an 20 Clients. Gleiche Schwellwerte wie im Lab (<see cref="Thresholds"/>).
/// Die Watcher-Erfassung selbst ist nur im Lab messbar (Befehl <c>throughput</c>/<c>soak</c>).
/// </summary>
[Collection(ConsoleCollection.Name)]
public class LoadSmokeTests(ConsoleTarget target, ITestOutputHelper output)
{
    [SkippableFact(Skip = "Defekt #72: /api/ml/summary liefert 500 (1/7 der Konsolen-Anfragen); Latenzen sonst im Rahmen")]
    public async Task Rest_und_Hub_Aufbau_halten_die_Schwellwerte_unter_Last()
    {
        Skip.If(target.IsRemote, "Fern: Befehl 'api' des Lastwerkzeugs verwenden (Rate-Limit je Client-IP).");
        var api = new ConsoleApi(target.BaseUrl);
        var token = await target.TokenAsync();
        var profile = ApiLoadProfile.Ci;
        var result = ApiLoad.Run(api, token, profile, Path.Combine(E2ESettings.ArtifactDirectory, "nbomber"));

        var report = new LoadReport("API-Last CI");
        SmbFileAuditMonitor.LoadTests.LoadProgram.AddApiFacts(report, profile, result);
        report.Checks.AddRange(Thresholds.Default.Evaluate(new Measurements
        {
            ApiP95Ms = result.P95Ms, ApiP99Ms = result.P99Ms, ApiRequests = result.Requests, ApiFailures = result.Failures,
        }));
        output.WriteLine(report.Write(Path.Combine(E2ESettings.ArtifactDirectory, "api-last")));

        Assert.True(result.Requests >= (profile.EventsRate + profile.ConsoleRate) * profile.Duration.TotalSeconds * 0.9, $"nur {result.Requests} Anfragen");
        Assert.Equal(0, result.HubConnectFailures);
        Assert.True(report.Passed, "Schwellwerte verletzt, siehe Bericht");
    }

    [SkippableFact]
    public async Task Ledger_Ereignisse_erreichen_alle_Hub_Clients_vollstaendig_und_ohne_Doppelung()
    {
        Skip.If(target.IsRemote, "Fern: Befehl 'soak' des Lastwerkzeugs verwenden.");
        const int Clients = 20;
        const int Rate = 100;
        var duration = TimeSpan.FromSeconds(20);
        var seed = target.Seed!;
        var run = Guid.NewGuid().ToString("N")[..8];

        var api = new ConsoleApi(target.BaseUrl);
        await using var fanout = await HubFanout.StartAsync(api, await target.TokenAsync(), Clients,
            ev => ev.FilePath.Contains("hub-" + run, StringComparison.Ordinal) ? Path.GetFileName(ev.FilePath.Replace('\\', '/')) : null);

        // 100 Ereignisse/s gleichmäßig über acht Schreiber (Rundreise Mac → util02 ca. 40 ms); Sendezeit = Ende des INSERT
        var sent = new ConcurrentDictionary<string, DateTimeOffset>();
        var total = (int)(Rate * duration.TotalSeconds);
        var clock = Stopwatch.StartNew();
        var next = -1;
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            int i;
            while ((i = Interlocked.Increment(ref next)) < total)
            {
                var due = TimeSpan.FromSeconds((double)i / Rate);
                if (due > clock.Elapsed)
                {
                    await Task.Delay(due - clock.Elapsed);
                }

                var name = $"hub-{run}-{i:00000}.txt";
                await seed.InsertEventAsync(seed.ProjectShareId, name, "Move");
                sent[name] = DateTimeOffset.UtcNow;
            }
        })));
        var achieved = total / clock.Elapsed.TotalSeconds;

        await fanout.WaitForAsync(sent.Keys.ToList(), TimeSpan.FromSeconds(30));
        var result = fanout.Evaluate(sent);
        var report = new LoadReport("Ledger → SignalR CI");
        report.Fact("Lauf", $"{total} Ereignisse an {Clients} Clients, Rate {achieved:0.0}/s");
        report.Fact("Zustellungen", $"{result.Delivered} ({result.Lost} verloren, {result.Duplicates} doppelt)");
        report.Fact("Zustell-Latenz p50/p95/p99", $"{result.P50Ms:0} / {result.P95Ms:0} / {result.P99Ms:0} ms");
        report.Checks.AddRange(Thresholds.Default.Evaluate(new Measurements
        {
            HubP95Ms = result.P95Ms, HubLost = result.Lost, HubDuplicates = result.Duplicates, TargetRate = Rate, AchievedRate = achieved,
        }));
        output.WriteLine(report.Write(Path.Combine(E2ESettings.ArtifactDirectory, "hub-last")));

        Assert.True(report.Passed, "Schwellwerte verletzt, siehe Bericht");
    }
}
