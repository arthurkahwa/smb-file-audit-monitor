using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// Windows-Zähler für <see cref="CountingRecordRangeProbe"/>: zählt die Einträge des lokalen Security-Logs zu einem
/// XPath-Filter (Spec 3b.7).
/// </summary>
[SupportedOSPlatform("windows")]
public static class SecurityLogRecordCounter
{
    /// <summary>Sonde über das lokale Security-Log.</summary>
    public static CountingRecordRangeProbe CreateProbe(long maxRange = CountingRecordRangeProbe.DefaultMaxRange) =>
        new(Count, maxRange);

    /// <summary>Anzahl Einträge zum Filter; <c>null</c>, wenn das Protokoll nicht lesbar ist.</summary>
    public static long? Count(string xpath, CancellationToken ct)
    {
        try
        {
            using var reader = new EventLogReader(new EventLogQuery(SecurityEventQuery.LogName, PathType.LogName, xpath));
            long count = 0;
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record is null)
                    return count;
                count++;
            }
        }
        catch (EventLogException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }
}
