using System.Diagnostics;
using Microsoft.Data.Sqlite;

namespace SmbFileAuditMonitor.LoadTests.Soak;

/// <summary>Messpunkt eines Prozesses (Summe über alle Instanzen gleichen Namens).</summary>
public sealed record ProcessSample(string Name, int Instances, long PrivateBytes, long WorkingSetBytes, long Handles);

/// <summary>Messpunkt der Probe.</summary>
public sealed record ProbeSample(DateTimeOffset Time, IReadOnlyList<ProcessSample> Processes, long? SpoolDepth, long? SpoolFileBytes);

/// <summary>
/// Liest Speicher und Handles der überwachten Prozesse (Watcher-Dienst, IIS-Arbeitsprozess) und die Spool-Tiefe aus
/// <c>spool.db</c> (nur lesend; Tabelle <c>Spool</c> enthält genau die noch nicht ins Ledger geschriebenen Ereignisse).
/// Läuft auf dem Dateiserver; braucht Leserechte auf das Datenverzeichnis des Watchers (Administrator).
/// </summary>
public sealed class ResourceProbe(IReadOnlyList<string> processNames, string? spoolPath)
{
    /// <summary>Nimmt einen Messpunkt.</summary>
    public ProbeSample Sample()
    {
        var processes = new List<ProcessSample>();
        foreach (var name in processNames)
        {
            var instances = Process.GetProcessesByName(name);
            long priv = 0, ws = 0, handles = 0;
            foreach (var p in instances)
            {
                using (p)
                {
                    try
                    {
                        p.Refresh();
                        priv += p.PrivateMemorySize64;
                        ws += p.WorkingSet64;
                        handles += p.HandleCount;
                    }
                    catch (InvalidOperationException)
                    {
                        // Prozess zwischenzeitlich beendet
                    }
                }
            }

            processes.Add(new ProcessSample(name, instances.Length, priv, ws, handles));
        }

        return new ProbeSample(DateTimeOffset.UtcNow, processes, SpoolDepth(), SpoolBytes());
    }

    private long? SpoolDepth()
    {
        if (string.IsNullOrEmpty(spoolPath) || !File.Exists(spoolPath))
        {
            return null;
        }

        try
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = spoolPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            connection.Open();
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM Spool";
            return (long)cmd.ExecuteScalar()!;
        }
        catch (SqliteException)
        {
            return null;
        }
    }

    private long? SpoolBytes()
    {
        if (string.IsNullOrEmpty(spoolPath))
        {
            return null;
        }

        long total = 0;
        foreach (var f in new[] { spoolPath, spoolPath + "-wal" })
        {
            if (File.Exists(f))
            {
                total += new FileInfo(f).Length;
            }
        }

        return total;
    }
}
