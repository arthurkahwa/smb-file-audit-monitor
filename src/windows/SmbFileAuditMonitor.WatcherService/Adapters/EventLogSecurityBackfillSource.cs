using System.Diagnostics.Eventing.Reader;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// <see cref="ISecurityLogBackfillSource"/> über <see cref="EventLogReader"/> auf das lokale Security-Log (Spec 3b.6):
/// liest Dateisystem-Ereignisse (4656/4660/4663/4670) im Bereich <c>(after, upTo]</c> rückwärts, neueste zuerst.
/// Nicht parsebare Einträge werden übersprungen (der Live-Pfad meldet sie als Dead-Letter; hier genügt der erneute Lauf).
/// Lesen erfordert LocalSystem oder „Event Log Readers“. Nicht auf dem Mac ausführbar; die Logik liegt in
/// <see cref="ReconciliationScanner"/> und ist dort mit Fakes getestet.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EventLogSecurityBackfillSource(ISecurityEventParser parser) : ISecurityLogBackfillSource
{
    private readonly ISecurityEventParser _parser = parser ?? throw new ArgumentNullException(nameof(parser));

    /// <inheritdoc />
    public Task<SecurityLogExtent?> GetExtentAsync(CancellationToken ct) => Task.Run(() =>
    {
        var oldest = FirstRecordId(reverse: false, ct);
        var newest = FirstRecordId(reverse: true, ct);
        return oldest is { } o && newest is { } n ? new SecurityLogExtent(o, n) : null;
    }, ct);

    /// <inheritdoc />
    public async IAsyncEnumerable<FileAccessParsed> ReadBackwardsAsync(
        long afterRecordId, long upToRecordId, [EnumeratorCancellation] CancellationToken ct)
    {
        var query = new EventLogQuery(SecurityEventQuery.LogName, PathType.LogName,
            SecurityEventQuery.BuildBackfill(afterRecordId, upToRecordId))
        {
            ReverseDirection = true,
        };
        using var reader = new EventLogReader(query);
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            string? xml;
            using (var record = await Task.Run(reader.ReadEvent, ct).ConfigureAwait(false))
            {
                if (record is null)
                    yield break;
                xml = record.ToXml();
            }
            if (_parser.Parse(xml) is FileAccessParsed parsed)
                yield return parsed;
        }
    }

    private static long? FirstRecordId(bool reverse, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using var reader = new EventLogReader(
            new EventLogQuery(SecurityEventQuery.LogName, PathType.LogName, "*") { ReverseDirection = reverse });
        using var record = reader.ReadEvent();
        return record?.RecordId;
    }
}
