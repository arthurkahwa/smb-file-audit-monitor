using System.Globalization;
using System.Text;
using System.Text.Json;
using SmbFileAuditMonitor.LoadTests.Api;
using SmbFileAuditMonitor.LoadTests.Cli;
using SmbFileAuditMonitor.LoadTests.Reporting;
using SmbFileAuditMonitor.LoadTests.Soak;
using SmbFileAuditMonitor.LoadTests.Throughput;

namespace SmbFileAuditMonitor.LoadTests;

/// <summary>
/// Last-, Durchsatz- und Soak-Werkzeug (Issue #36). Befehle:
/// <list type="bullet">
/// <item><c>api</c>: NBomber-Last auf REST und SignalR-Verbindungsaufbau einer bereitgestellten WebApp.</item>
/// <item><c>throughput</c>: Dateioperationen mit fester Rate auf der Freigabe, danach Ledger-Abgleich (verloren, doppelt, Latenz).</item>
/// <item><c>soak</c>: wie <c>throughput</c> über lange Zeit, zusätzlich Speicher/Handles der Prozesse und Spool-Tiefe.</item>
/// <item><c>probe</c>: ein Messpunkt der Ressourcen-Probe als JSON.</item>
/// </list>
/// Zugangsdaten nur über Umgebungsvariablen (<c>LOAD_PASSWORD</c>, <c>LOAD_SQL</c>), nie in der Befehlszeile.
/// Details und Schwellwerte: docs/testing-guide.md.
/// </summary>
public static class LoadProgram
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        try
        {
            var cli = new CliArgs(args);
            return cli.Command switch
            {
                "api" => await ApiAsync(cli).ConfigureAwait(false),
                "throughput" => await ThroughputAsync(cli, soak: false).ConfigureAwait(false),
                "soak" => await ThroughputAsync(cli, soak: true).ConfigureAwait(false),
                "generate" => await GenerateOnlyAsync(cli).ConfigureAwait(false),
                "verify" => await VerifyOnlyAsync(cli).ConfigureAwait(false),
                "probe" => Probe(cli),
                "now" => Now(),
                _ => Help(),
            };
        }
        catch (ArgumentException ex)
        {
            await Console.Error.WriteLineAsync("Fehler: " + ex.Message).ConfigureAwait(false);
            return 2;
        }
    }

    private static int Help()
    {
        Console.WriteLine("""
            SmbFileAuditMonitor.LoadTests <befehl> [--optionen]

              api         --url <basis-url> --user <name> [--profile ci|lab] [--events-rate n] [--console-rate n]
                          [--hub-rate n] [--duration 10m] [--insecure] [--host-map host=ip] [--out ordner]  Passwort: LOAD_PASSWORD
              throughput  --share <\\server\freigabe> [--subdir _lasttest] [--rate 100] [--duration 10m] [--step 3s]
                          [--drain 10m] [--keep] [--out ordner]                                   SQL: LOAD_SQL
                          Schreiben als Domänenbenutzer: LOAD_SHARE_USER, LOAD_SHARE_PASSWORD (nur Windows)
              soak        wie throughput, zusätzlich [--process name]... [--spool pfad\spool.db] [--interval 60s]
                          [--warmup 15m]
              generate    wie throughput/soak ohne Abgleich (auf dem Dateiserver, ohne SQL): schreibt ops.csv, run.json,
                          samples.jsonl nach --out; [--tail 5m] Nachlauf der Probe
              verify      --run <ordner von generate> [--generator-offset-ms n] [--drain 10m] [--warmup 15m]  SQL: LOAD_SQL
              probe       [--process name]... [--spool pfad]
              now         aktuelle UTC-Zeit (Uhrvergleich)
            """);
        return 2;
    }

    private static async Task<int> ApiAsync(CliArgs cli)
    {
        var api = new ConsoleApi(new Uri(cli.Require("url")), cli.Flag("insecure"), HostMap.Parse(cli.Get("host-map")));
        var token = await api.LoginAsync(cli.Require("user"), cli.Require("password")).ConfigureAwait(false);
        var baseProfile = cli.Get("profile") == "ci" ? ApiLoadProfile.Ci : ApiLoadProfile.Lab;
        var profile = new ApiLoadProfile(
            cli.Double("events-rate", baseProfile.EventsRate),
            cli.Double("console-rate", baseProfile.ConsoleRate),
            cli.Double("hub-rate", baseProfile.HubConnectRate),
            cli.Duration("duration", baseProfile.Duration));
        var outDir = cli.Get("out") ?? Path.Combine("load-results", "api-" + Stamp());

        var report = new LoadReport("API-Last (REST und SignalR)");
        var result = ApiLoad.Run(api, token, profile, outDir);
        AddApiFacts(report, profile, result);
        report.Checks.AddRange(Thresholds.Default.Evaluate(new Measurements
        {
            ApiP95Ms = result.P95Ms,
            ApiP99Ms = result.P99Ms,
            ApiRequests = result.Requests,
            ApiFailures = result.Failures,
        }));
        Console.WriteLine(report.Write(outDir));
        return report.Passed ? 0 : 1;
    }

    /// <summary>Kennzahlen der API-Last in den Bericht.</summary>
    public static void AddApiFacts(LoadReport report, ApiLoadProfile profile, ApiLoadResult result)
    {
        report.Fact("Profil", $"{profile.EventsRate}/s Ereignisprotokoll, {profile.ConsoleRate}/s Konsole, {profile.HubConnectRate}/s Hub-Aufbau, {profile.Duration}");
        report.Fact("REST-Anfragen", $"{result.Requests} ({result.Failures} Fehler, davon {result.RateLimited} mit 429)");
        report.Fact("REST-Latenz p50/p95/p99", $"{result.P50Ms:0} / {result.P95Ms:0} / {result.P99Ms:0} ms");
        report.Fact("Hub-Verbindungsaufbau p95", $"{result.HubConnectP95Ms:0} ms ({result.HubConnectFailures} Fehler)");
        foreach (var line in result.ScenarioLines)
        {
            report.Fact("Szenario", $"{line}");
        }
    }

    /// <summary>Kenndaten eines Generatorlaufs (<c>run.json</c>), damit Erzeugung und Abgleich getrennt laufen können.</summary>
    internal sealed record RunInfo(string RunPrefix, string Share, double TargetRate, double AchievedRate, int Errors, double MaxLagMs, TimeSpan Duration, TimeSpan Step, DateTimeOffset StartedOn);

    private static async Task<int> ThroughputAsync(CliArgs cli, bool soak)
    {
        var outDir = await GenerateAsync(cli, soak, cleanup: false).ConfigureAwait(false);
        return await VerifyAsync(cli, outDir, soak, TimeSpan.Zero, cli.Require("sql")).ConfigureAwait(false);
    }

    /// <summary>Befehl <c>generate</c>: nur erzeugen und messen (auf dem Dateiserver); Abgleich später mit <c>verify</c>.</summary>
    private static async Task<int> GenerateOnlyAsync(CliArgs cli)
    {
        await GenerateAsync(cli, soak: cli.GetAll("process").Count > 0 || cli.Get("spool") is not null, cleanup: !cli.Flag("keep")).ConfigureAwait(false);
        return 0;
    }

    /// <summary>Befehl <c>verify</c>: Abgleich eines mit <c>generate</c> erzeugten Laufs gegen das Ledger.</summary>
    private static Task<int> VerifyOnlyAsync(CliArgs cli)
    {
        var dir = cli.Require("run");
        var offset = TimeSpan.FromMilliseconds(cli.Double("generator-offset-ms", 0));
        return VerifyAsync(cli, dir, File.Exists(Path.Combine(dir, "samples.jsonl")), offset, cli.Require("sql"));
    }

    /// <summary>Befehl <c>now</c>: aktuelle UTC-Zeit (Uhrvergleich zwischen Rechnern).</summary>
    private static int Now()
    {
        Console.WriteLine(DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        return 0;
    }

    private static async Task<string> GenerateAsync(CliArgs cli, bool soak, bool cleanup)
    {
        var share = cli.Require("share").TrimEnd('\\', '/');
        var subdir = cli.Get("subdir") ?? "_lasttest";
        var runId = Stamp();
        var runPrefix = subdir + "\\" + runId;
        var runDirectory = Path.Combine(share, subdir, runId);
        var rate = cli.Double("rate", 100);
        var duration = cli.Duration("duration", soak ? TimeSpan.FromHours(2) : TimeSpan.FromMinutes(10));
        var step = cli.Duration("step", TimeSpan.FromSeconds(3));
        var interval = cli.Duration("interval", TimeSpan.FromSeconds(60));
        var tail = cli.Duration("tail", soak ? TimeSpan.FromMinutes(5) : TimeSpan.Zero);
        var outDir = cli.Get("out") ?? Path.Combine("load-results", (soak ? "soak-" : "throughput-") + runId);
        Directory.CreateDirectory(outDir);
        var startedOn = DateTimeOffset.UtcNow;

        var probe = soak ? new ResourceProbe(cli.GetAll("process"), cli.Get("spool")) : null;
        using var stop = new CancellationTokenSource();
        var sampler = probe is null ? Task.CompletedTask : Task.Run(async () =>
        {
            await using var lines = new StreamWriter(Path.Combine(outDir, "samples.jsonl"));
            while (true)
            {
                await lines.WriteLineAsync(JsonSerializer.Serialize(probe.Sample(), Json)).ConfigureAwait(false);
                await lines.FlushAsync().ConfigureAwait(false);
                try
                {
                    await Task.Delay(interval, stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Letzter Messpunkt nach dem Nachlauf (Spool am Ende)
                    await lines.WriteLineAsync(JsonSerializer.Serialize(probe.Sample(), Json)).ConfigureAwait(false);
                    break;
                }
            }
        });

        // Optional als normaler Domänenbenutzer über SMB schreiben (LOAD_SHARE_USER/LOAD_SHARE_PASSWORD), sonst als Prozesskonto
        using var shareLogon = OperatingSystem.IsWindows() && cli.Get("share-user") is { } shareUser
            ? ShareLogon.Create(shareUser, cli.Require("share-password"))
            : null;
        Action<Action>? runAs = shareLogon is null ? null : a =>
        {
            if (OperatingSystem.IsWindows())
            {
                shareLogon.Run(a);
            }
        };

        Log($"Starte Generator: {runDirectory} ({rate}/s, {duration})");
        var gen = await FileOpGenerator.RunAsync(new GeneratorOptions(runDirectory, rate, duration, step, RunAs: runAs), runPrefix, Log).ConfigureAwait(false);
        Log($"Generator fertig: {gen.Ops.Count} Operationen, {gen.Errors} Fehler, {gen.AchievedRate:0.0}/s, max. Verzug {gen.MaxLagMs:0} ms");

        await File.WriteAllLinesAsync(Path.Combine(outDir, "ops.csv"),
            gen.Ops.Select(o => string.Create(CultureInfo.InvariantCulture, $"{o.OpTime:O};{o.Action};{o.RelativePath}"))).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(outDir, "run.json"), JsonSerializer.Serialize(
            new RunInfo(runPrefix, share, rate, gen.AchievedRate, gen.Errors, gen.MaxLagMs, duration, step, startedOn), Json)).ConfigureAwait(false);

        if (cleanup)
        {
            FileOpGenerator.Cleanup(runDirectory, runAs);
            Log("Laufordner gelöscht.");
        }

        if (probe is not null)
        {
            Log($"Nachlauf der Probe: {tail}");
            await Task.Delay(tail).ConfigureAwait(false);
            await stop.CancelAsync().ConfigureAwait(false);
            await sampler.ConfigureAwait(false);
        }

        if (!cleanup && !cli.Flag("keep") && cli.Command is "throughput" or "soak")
        {
            // Kombinierter Lauf: Aufräumen erst nach dem Abgleich wäre sauberer, ändert aber nichts an den Dateiereignissen
            FileOpGenerator.Cleanup(runDirectory, runAs);
            Log("Laufordner gelöscht.");
        }

        return outDir;
    }

    private static async Task<int> VerifyAsync(CliArgs cli, string outDir, bool soak, TimeSpan generatorOffset, string sql)
    {
        var info = JsonSerializer.Deserialize<RunInfo>(await File.ReadAllTextAsync(Path.Combine(outDir, "run.json")).ConfigureAwait(false), Json)
            ?? throw new ArgumentException("run.json fehlt oder ist leer.");
        var ops = (await File.ReadAllLinesAsync(Path.Combine(outDir, "ops.csv")).ConfigureAwait(false))
            .Where(l => l.Length > 0)
            .Select(l => l.Split(';', 3))
            .Select(p => new ExpectedOp(p[2], p[1], DateTimeOffset.Parse(p[0], CultureInfo.InvariantCulture)))
            .ToList();
        var drain = cli.Duration("drain", TimeSpan.FromMinutes(10));
        var warmUp = cli.Duration("warmup", TimeSpan.FromMinutes(15));

        var report = new LoadReport(soak ? "Soak-Test Watcher und Konsole" : "Durchsatz Watcher → Ledger") { StartedOn = info.StartedOn };
        report.Fact("Lauf", $"{info.RunPrefix} auf {info.Share}");
        report.Fact("Zielrate", $"{info.TargetRate} Ereignisse/s über {info.Duration} (je Datei Create, Update, Delete im Abstand {info.Step})");

        // Versatz SQL-Uhr gegen Generator-Uhr = (SQL − lokal) − (Generator − lokal)
        var sqlOffset = await LedgerReader.ClockOffsetAsync(sql).ConfigureAwait(false);
        var offset = sqlOffset - generatorOffset;
        report.Fact("Uhrversatz SQL minus Generator", $"{offset.TotalMilliseconds:0} ms (SQL − Prüfrechner {sqlOffset.TotalMilliseconds:0} ms, Generator − Prüfrechner {generatorOffset.TotalMilliseconds:0} ms)");
        var since = info.StartedOn.AddMinutes(-5);

        // Abklingen: warten, bis alle erwarteten Zeilen da sind oder sich die Anzahl über 2 Minuten nicht mehr ändert
        var marker = "\\" + info.RunPrefix + "\\";
        var drainUntil = DateTimeOffset.UtcNow + drain;
        int last = -1;
        var stableSince = DateTimeOffset.UtcNow;
        while (DateTimeOffset.UtcNow < drainUntil)
        {
            var count = await LedgerReader.CountAsync(sql, marker, since).ConfigureAwait(false);
            if (count >= ops.Count)
            {
                break;
            }

            if (count != last)
            {
                last = count;
                stableSince = DateTimeOffset.UtcNow;
            }
            else if (DateTimeOffset.UtcNow - stableSince > TimeSpan.FromMinutes(2))
            {
                break;
            }

            Log($"Warte auf Ledger: {count}/{ops.Count}");
            await Task.Delay(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        }

        var rows = await LedgerReader.ReadAsync(sql, marker, since).ConfigureAwait(false);
        var cmp = LedgerComparison.Compare(ops, rows, offset);
        await File.WriteAllLinesAsync(Path.Combine(outDir, "lost.txt"), cmp.LostSamples).ConfigureAwait(false);

        var m = new Measurements
        {
            TargetRate = info.TargetRate,
            AchievedRate = info.AchievedRate,
            IngestExpected = cmp.Expected,
            IngestLost = cmp.Lost,
            IngestDuplicates = cmp.Duplicates,
            IngestP95Ms = Stats.Percentile(cmp.LatenciesMs, 95),
            IngestP99Ms = Stats.Percentile(cmp.LatenciesMs, 99),
        };
        report.Fact("Operationen", $"{ops.Count} ausgeführt, {info.Errors} Schreibfehler, erreichte Rate {info.AchievedRate:0.0}/s, max. Verzug {info.MaxLagMs:0} ms");
        report.Fact("Ledger", $"{cmp.Found} gefunden, {cmp.Lost} verloren, {cmp.Duplicates} doppelt, {cmp.Unexpected} zusätzlich (z. B. Ordner-Anlagen)");
        report.Fact("Latenz Operation → Ledger p50/p95/p99/max", $"{Stats.Percentile(cmp.LatenciesMs, 50):0} / {m.IngestP95Ms:0} / {m.IngestP99Ms:0} / {Stats.Percentile(cmp.LatenciesMs, 100):0} ms");

        var samplesFile = Path.Combine(outDir, "samples.jsonl");
        if (soak && File.Exists(samplesFile))
        {
            var samples = (await File.ReadAllLinesAsync(samplesFile).ConfigureAwait(false))
                .Where(l => l.Length > 0)
                .Select(l => JsonSerializer.Deserialize<ProbeSample>(l, Json)!)
                .ToList();
            if (samples.Count > 0)
            {
                AddSoakAnalysis(report, m, samples, warmUp);
            }
        }

        report.Checks.AddRange(Thresholds.Default.Evaluate(m));
        Console.WriteLine(report.Write(outDir));
        return report.Passed ? 0 : 1;
    }

    private static void AddSoakAnalysis(LoadReport report, Measurements m, List<ProbeSample> samples, TimeSpan warmUp)
    {
        var spool = samples.Where(s => s.SpoolDepth.HasValue).Select(s => (double)s.SpoolDepth!.Value).ToList();
        if (spool.Count > 0)
        {
            m.SpoolMax = spool.Max();
            m.SpoolEnd = spool[^1];
            report.Fact("Spool-Tiefe max / Ende", $"{m.SpoolMax:0} / {m.SpoolEnd:0} Einträge");
        }

        var names = samples[0].Processes.Select(p => p.Name).ToList();
        foreach (var name in names)
        {
            var series = samples.Select(s => (s.Time, P: s.Processes.First(p => p.Name == name))).Where(x => x.P.Instances > 0).ToList();
            if (series.Count < 2)
            {
                report.Fact(name, $"nicht gefunden");
                continue;
            }

            try
            {
                var mem = GrowthAnalysis.Analyze(series.Select(x => new Sample(x.Time, x.P.PrivateBytes)).ToList(), warmUp);
                var handles = GrowthAnalysis.Analyze(series.Select(x => new Sample(x.Time, x.P.Handles)).ToList(), warmUp);
                m.Processes[name] = new ProcessGrowth(mem.GrowthPercent, handles.GrowthPercent);
                report.Fact(name + " Private Bytes", $"{mem.Baseline / 1048576:0.0} → {mem.End / 1048576:0.0} MiB ({mem.GrowthPercent:0.0} %, Steigung {mem.SlopePerHour / 1048576:0.0} MiB/h, max {mem.Max / 1048576:0.0} MiB)");
                report.Fact(name + " Handles", $"{handles.Baseline:0} → {handles.End:0} ({handles.GrowthPercent:0.0} %, Steigung {handles.SlopePerHour:0.0}/h)");
            }
            catch (ArgumentException ex)
            {
                report.Fact(name, $"keine Auswertung: {ex.Message}");
            }
        }
    }

    private static int Probe(CliArgs cli)
    {
        var sample = new ResourceProbe(cli.GetAll("process"), cli.Get("spool")).Sample();
        Console.WriteLine(JsonSerializer.Serialize(sample, Json));
        return 0;
    }

    private static string Stamp() => DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);

    private static void Log(string message) =>
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"[{DateTime.UtcNow:HH:mm:ss}] {message}"));
}
