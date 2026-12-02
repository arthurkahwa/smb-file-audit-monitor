using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>
/// <see cref="IFileSystemRecordCounter"/> über einen Zähler für das Security-Log (unter Windows
/// <c>EventLogReader</c>, in Tests ein Delegat). Liefert nur dann eine Anzahl, wenn jeder Eintrag des Bereichs noch im
/// Protokoll vorhanden ist; sonst und für Bereiche über <c>maxRange</c> <c>null</c> (nicht prüfbar).
/// </summary>
public sealed class CountingFileSystemRecordCounter : IFileSystemRecordCounter
{
    private readonly Func<string, CancellationToken, long?> _countRecords;
    private readonly long _maxRange;

    /// <summary>Erzeugt den Zähler.</summary>
    /// <param name="countRecords">Zählt die Einträge zu einem XPath-Filter; <c>null</c>, wenn das Protokoll nicht lesbar ist.</param>
    /// <param name="maxRange">Größter geprüfter Bereich.</param>
    public CountingFileSystemRecordCounter(Func<string, CancellationToken, long?> countRecords,
        long maxRange = CountingRecordRangeProbe.DefaultMaxRange)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxRange, 1);
        _countRecords = countRecords ?? throw new ArgumentNullException(nameof(countRecords));
        _maxRange = maxRange;
    }

    /// <inheritdoc />
    public long? CountFileSystemRecords(long fromRecordId, long toRecordId, CancellationToken ct)
    {
        var range = toRecordId - fromRecordId + 1;
        if (range < 1 || range > _maxRange)
            return null;
        // Nur ein vollständig vorhandener Bereich ist prüfbar: nach Rollover oder Leeren des Protokolls fehlen Einträge,
        // und „nichts vorhanden, nichts gelesen“ darf nie als bestätigtes Rauschen gelten (fail-closed)
        var present = _countRecords(SecurityEventQuery.BuildRecordRange(fromRecordId, toRecordId), ct);
        if (present != range)
            return null;
        return _countRecords(SecurityEventQuery.BuildFileSystemRecordRange(fromRecordId, toRecordId), ct);
    }
}
