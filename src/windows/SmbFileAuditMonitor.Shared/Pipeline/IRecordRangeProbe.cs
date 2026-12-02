namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>Ergebnis einer Bereichsprüfung im Security-Log.</summary>
/// <param name="Expected">Anzahl der RecordIds im geprüften Bereich.</param>
/// <param name="Present">Anzahl der Einträge, die im Protokoll noch vorhanden sind (beliebiger Ereignistyp).</param>
public sealed record RecordRangeProbeResult(long Expected, long Present)
{
    /// <summary>Im Bereich nicht mehr vorhandene Einträge (Rollover oder Löschen des Protokolls).</summary>
    public long Lost => Math.Max(0, Expected - Present);
}

/// <summary>
/// Bestätigt einen Verdacht auf Verlust im Security-Log (Spec 3b.7). Die Abonnementfilter lassen fremde
/// Ereignisse aus, sodass RecordId-Sprünge allein noch keinen Verlust belegen: erst wenn Einträge des Bereichs
/// im Protokoll nicht mehr existieren, ist ein Verlust bestätigt.
/// </summary>
/// <remarks>Wird außerhalb des Callback-Threads der Quelle aufgerufen und darf blockieren.</remarks>
public interface IRecordRangeProbe
{
    /// <summary>Prüft die RecordIds <paramref name="fromRecordId"/> bis <paramref name="toRecordId"/> (inklusive).</summary>
    /// <returns>Das Ergebnis, oder <c>null</c>, wenn die Prüfung nicht möglich ist (gilt als bestätigter Verlust).</returns>
    RecordRangeProbeResult? Probe(long fromRecordId, long toRecordId, CancellationToken ct);
}

/// <summary>
/// Zählt die Dateisystem-Ereignisse (4656/4660/4663/4670) eines RecordId-Bereichs im Security-Log. Grundlage, um eine
/// Lücke im Scrub-Journal nur dann als Rauschen zu füllen, wenn sie nachweislich kein solches Ereignis enthält (fail-closed).
/// </summary>
/// <remarks>Wird außerhalb des Callback-Threads der Quelle aufgerufen und darf blockieren.</remarks>
public interface IFileSystemRecordCounter
{
    /// <summary>Zählt die Dateisystem-Ereignisse mit RecordId von <paramref name="fromRecordId"/> bis <paramref name="toRecordId"/> (inklusive).</summary>
    /// <returns>Die Anzahl, oder <c>null</c>, wenn die Prüfung nicht möglich ist oder nicht jeder Eintrag des Bereichs
    /// noch vorhanden ist (Rollover, geleertes Protokoll); die Lücke bleibt dann offen.</returns>
    long? CountFileSystemRecords(long fromRecordId, long toRecordId, CancellationToken ct);
}
