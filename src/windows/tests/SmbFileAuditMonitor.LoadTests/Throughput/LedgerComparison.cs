namespace SmbFileAuditMonitor.LoadTests.Throughput;

/// <summary>Eine vom Generator ausgeführte Dateioperation; <see cref="RelativePath"/> relativ zur Freigabe, mit '\'.</summary>
public sealed record ExpectedOp(string RelativePath, string Action, DateTimeOffset OpTime);

/// <summary>Ledger-Zeile (nur die für den Abgleich nötigen Spalten, keine Identität).</summary>
public sealed record LedgerRow(string FilePath, string Action, DateTimeOffset Timestamp, DateTimeOffset IngestTime);

/// <summary>Ergebnis des Abgleichs.</summary>
public sealed record ComparisonResult(
    int Expected,
    int Found,
    int Lost,
    int Duplicates,
    int Unexpected,
    IReadOnlyList<double> LatenciesMs,
    IReadOnlyList<string> LostSamples);

/// <summary>
/// Vergleicht erzeugte Operationen mit dem Ledger. Zuordnung über (Pfad, Aktion): eine Zeile passt, wenn ihr
/// <c>FilePath</c> auf <c>\</c> + relativen Pfad endet. Weitere Zeilen derselben Operation sind Doppelungen, Zeilen ohne
/// erwartete Operation unerwartet (z. B. Ordner-Anlagen oder abweichende Aktionen). Latenz = IngestTime (SQL-Uhr,
/// um <c>clockOffset</c> = SQL-Uhr minus Generator-Uhr korrigiert) minus Zeitpunkt der Operation.
/// </summary>
public static class LedgerComparison
{
    private const int MaxSamples = 20;

    /// <summary>Führt den Abgleich aus.</summary>
    public static ComparisonResult Compare(IReadOnlyList<ExpectedOp> expected, IReadOnlyList<LedgerRow> rows, TimeSpan clockOffset)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(rows);

        // Zeilen je (Pfadsuffix, Aktion); der Suffix wird über die Pfadbestandteile ab Ende gesucht
        var pending = new Dictionary<(string Path, string Action), Queue<ExpectedOp>>();
        var depths = new HashSet<int>();
        foreach (var op in expected)
        {
            var key = (Normalize(op.RelativePath), op.Action.ToUpperInvariant());
            if (!pending.TryGetValue(key, out var queue))
            {
                pending[key] = queue = new Queue<ExpectedOp>();
            }

            queue.Enqueue(op);
            depths.Add(key.Item1.Count(c => c == '\\') + 1);
        }

        var latencies = new List<double>(expected.Count);
        int found = 0, duplicates = 0, unexpected = 0;
        foreach (var row in rows.OrderBy(r => r.IngestTime))
        {
            var action = row.Action.ToUpperInvariant();
            var hit = false;
            foreach (var depth in depths)
            {
                var suffix = Suffix(Normalize(row.FilePath), depth);
                if (suffix is null || !pending.TryGetValue((suffix, action), out var queue))
                {
                    continue;
                }

                hit = true;
                if (queue.Count > 0)
                {
                    var op = queue.Dequeue();
                    found++;
                    latencies.Add((row.IngestTime - clockOffset - op.OpTime).TotalMilliseconds);
                }
                else
                {
                    duplicates++;
                }

                break;
            }

            if (!hit)
            {
                unexpected++;
            }
        }

        var lostOps = pending.Values.SelectMany(q => q).ToList();
        return new ComparisonResult(
            expected.Count,
            found,
            lostOps.Count,
            duplicates,
            unexpected,
            latencies,
            lostOps.Take(MaxSamples).Select(o => $"{o.Action} {o.RelativePath}").ToList());
    }

    private static string Normalize(string path) => path.Replace('/', '\\').TrimEnd('\\').ToUpperInvariant();

    /// <summary>Die letzten <paramref name="parts"/> Pfadbestandteile oder <c>null</c>, wenn der Pfad kürzer ist.</summary>
    private static string? Suffix(string path, int parts)
    {
        var segments = path.Split('\\');
        return segments.Length < parts ? null : string.Join('\\', segments[^parts..]);
    }
}
