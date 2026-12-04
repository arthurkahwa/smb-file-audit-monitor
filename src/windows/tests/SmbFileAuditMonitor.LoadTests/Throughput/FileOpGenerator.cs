using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Threading.Channels;

namespace SmbFileAuditMonitor.LoadTests.Throughput;

/// <summary>Einstellungen des Generators.</summary>
/// <param name="RunDirectory">Laufordner auf der Freigabe (UNC oder eingehängt), z. B. <c>\\srv\freigabe\_lasttest\20261203-101500</c>.</param>
/// <param name="EventsPerSecond">Zielrate in Ledger-Ereignissen/s (jede Datei erzeugt drei: Create, Update, Delete).</param>
/// <param name="Duration">Dauer, in der neue Dateien begonnen werden.</param>
/// <param name="Step">Abstand der Operationen einer Datei; größer als das Coalescing-Fenster (750 ms).</param>
/// <param name="Workers">Parallele Schreiber.</param>
/// <param name="RunAs">Optional: führt jede Dateioperation unter anderen Netzwerk-Anmeldedaten aus (<see cref="ShareLogon"/>).</param>
public sealed record GeneratorOptions(string RunDirectory, double EventsPerSecond, TimeSpan Duration, TimeSpan Step, int Workers = 16, Action<Action>? RunAs = null);

/// <summary>Ergebnis des Generators.</summary>
public sealed record GeneratorResult(IReadOnlyList<ExpectedOp> Ops, int Errors, TimeSpan Elapsed, double AchievedRate, double MaxLagMs);

/// <summary>
/// Erzeugt Dateioperationen mit fester Rate: je Datei Create (neue Datei, 1 KiB), nach <c>Step</c> Update (Anhängen),
/// nach weiteren <c>Step</c> Delete. Dateien liegen in Unterordnern zu je 500 (<c>b0000\f000000.txt</c>), damit kein
/// Verzeichnis zu groß wird. Zeitpunkt einer Operation = Ende des Schreibvorgangs (Uhr des Generators, UTC).
/// </summary>
public static class FileOpGenerator
{
    private const int FilesPerFolder = 500;
    private static readonly byte[] Payload = Enumerable.Repeat((byte)'x', 1024).ToArray();

    /// <summary>Relativer Pfad (zur Freigabe) einer Datei; <paramref name="runPrefix"/> ist der Laufordner relativ zur Freigabe.</summary>
    public static string RelativePath(string runPrefix, int index) =>
        string.Create(CultureInfo.InvariantCulture, $@"{runPrefix}\b{index / FilesPerFolder:0000}\f{index:000000}.txt");

    /// <summary>Führt den Lauf aus und liefert alle tatsächlich ausgeführten Operationen.</summary>
    public static async Task<GeneratorResult> RunAsync(GeneratorOptions options, string runPrefix, Action<string>? progress = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var runAs = options.RunAs ?? (a => a());
        runAs(() => Directory.CreateDirectory(options.RunDirectory));

        var filesPerSecond = options.EventsPerSecond / 3;
        var totalFiles = (int)Math.Round(filesPerSecond * options.Duration.TotalSeconds);
        var queue = Channel.CreateUnbounded<(DateTimeOffset Due, int Index, string Action)>();
        var schedule = new PriorityQueue<(int Index, string Action), long>();
        var ops = new ConcurrentBag<ExpectedOp>();
        var errors = 0;
        var maxLag = 0d;
        var clock = Stopwatch.StartNew();
        var start = DateTimeOffset.UtcNow;

        var workers = Enumerable.Range(0, options.Workers).Select(_ => Task.Run(async () =>
        {
            await foreach (var (due, index, action) in queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                var lag = (DateTimeOffset.UtcNow - due).TotalMilliseconds;
                InterlockedMax(ref maxLag, lag);
                var relative = RelativePath(runPrefix, index);
                var full = Path.Combine(options.RunDirectory, string.Create(CultureInfo.InvariantCulture, $"b{index / FilesPerFolder:0000}"), string.Create(CultureInfo.InvariantCulture, $"f{index:000000}.txt"));
                try
                {
                    runAs(() => Execute(full, action));
                    ops.Add(new ExpectedOp(relative, action, DateTimeOffset.UtcNow));
                }
                catch (IOException)
                {
                    Interlocked.Increment(ref errors);
                }
                catch (UnauthorizedAccessException)
                {
                    Interlocked.Increment(ref errors);
                }
            }
        }, ct)).ToArray();

        // Taktgeber: neue Dateien gleichmäßig verteilt, Folgeoperationen nach Fälligkeit
        var started = 0;
        var lastReport = TimeSpan.Zero;
        while (!ct.IsCancellationRequested)
        {
            var elapsed = clock.Elapsed;
            var due = Math.Min(totalFiles, (int)(elapsed.TotalSeconds * filesPerSecond));
            for (; started < due; started++)
            {
                var offset = TimeSpan.FromSeconds(started / filesPerSecond);
                if (started % FilesPerFolder == 0)
                {
                    var folder = Path.Combine(options.RunDirectory, string.Create(CultureInfo.InvariantCulture, $"b{started / FilesPerFolder:0000}"));
                    runAs(() => Directory.CreateDirectory(folder));
                }

                await queue.Writer.WriteAsync((start + offset, started, "Create"), ct).ConfigureAwait(false);
                schedule.Enqueue((started, "Update"), (offset + options.Step).Ticks);
                schedule.Enqueue((started, "Delete"), (offset + options.Step + options.Step).Ticks);
            }

            while (schedule.TryPeek(out var next, out var dueTicks) && dueTicks <= elapsed.Ticks)
            {
                schedule.Dequeue();
                await queue.Writer.WriteAsync((start + TimeSpan.FromTicks(dueTicks), next.Index, next.Action), ct).ConfigureAwait(false);
            }

            if (started >= totalFiles && schedule.Count == 0)
            {
                break;
            }

            if (progress is not null && elapsed - lastReport >= TimeSpan.FromMinutes(1))
            {
                lastReport = elapsed;
                progress(string.Create(CultureInfo.InvariantCulture, $"Generator: {elapsed:hh\\:mm\\:ss}, {ops.Count} Operationen, {errors} Fehler, max. Verzug {maxLag:0} ms"));
            }

            await Task.Delay(5, ct).ConfigureAwait(false);
        }

        queue.Writer.Complete();
        await Task.WhenAll(workers).ConfigureAwait(false);
        var total = clock.Elapsed;
        var list = ops.OrderBy(o => o.OpTime).ToList();
        // Rate über den Zeitraum, in dem neue Dateien begonnen wurden (ohne Nachlauf der letzten Update/Delete)
        var rate = list.Count / Math.Max(1, (total - options.Step - options.Step).TotalSeconds);
        return new GeneratorResult(list, errors, total, rate, maxLag);
    }

    /// <summary>Löscht den Laufordner (nach dem Abgleich; erzeugt selbst noch Ordner-Ereignisse).</summary>
    public static void Cleanup(string runDirectory, Action<Action>? runAs = null)
    {
        (runAs ?? (a => a()))(() =>
        {
            if (Directory.Exists(runDirectory))
            {
                Directory.Delete(runDirectory, recursive: true);
            }
        });
    }

    private static void Execute(string path, string action)
    {
        switch (action)
        {
            case "Create":
                using (var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(Payload);
                }

                break;
            case "Update":
                using (var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.None))
                {
                    fs.Write(Payload);
                }

                break;
            case "Delete":
                File.Delete(path);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(action), action, "Unbekannte Aktion.");
        }
    }

    private static void InterlockedMax(ref double target, double value)
    {
        var current = Volatile.Read(ref target);
        while (value > current)
        {
            var seen = Interlocked.CompareExchange(ref target, value, current);
            if (seen == current)
            {
                return;
            }

            current = seen;
        }
    }
}
