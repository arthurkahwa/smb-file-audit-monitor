using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>
/// <see cref="IRecordRangeProbe"/> über einen Zähler für das Security-Log: zählt die noch vorhandenen Einträge eines
/// RecordId-Bereichs (beliebiger Ereignistyp), um echten Verlust von gefilterten Fremdereignissen zu trennen
/// (Spec 3b.7).
/// </summary>
/// <remarks>
/// Die Logik (Bereichsgrenze, Ergebnisbildung) ist von Windows getrennt: der Zähler wird als Delegat übergeben und
/// ist in Tests austauschbar. Bereiche über <c>maxRange</c> werden nicht gelesen (Ergebnis <c>null</c> = Prüfung nicht
/// möglich, gilt als bestätigter Verlust), damit eine Prüfung das Protokoll nicht minutenlang liest.
/// </remarks>
public sealed class CountingRecordRangeProbe : IRecordRangeProbe
{
    /// <summary>Größter geprüfter Bereich.</summary>
    public const long DefaultMaxRange = 100_000;

    private readonly Func<string, CancellationToken, long?> _countRecords;
    private readonly long _maxRange;

    /// <summary>Erzeugt die Sonde.</summary>
    /// <param name="countRecords">Zählt die Einträge zu einem XPath-Filter; <c>null</c>, wenn das Protokoll nicht lesbar ist.</param>
    /// <param name="maxRange">Größter geprüfter Bereich.</param>
    public CountingRecordRangeProbe(Func<string, CancellationToken, long?> countRecords, long maxRange = DefaultMaxRange)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxRange, 1);
        _countRecords = countRecords ?? throw new ArgumentNullException(nameof(countRecords));
        _maxRange = maxRange;
    }

    /// <inheritdoc />
    public RecordRangeProbeResult? Probe(long fromRecordId, long toRecordId, CancellationToken ct)
    {
        var expected = toRecordId - fromRecordId + 1;
        if (expected < 1 || expected > _maxRange)
            return null;

        var present = _countRecords(SecurityEventQuery.BuildRecordRange(fromRecordId, toRecordId), ct);
        return present is null ? null : new RecordRangeProbeResult(expected, Math.Min(present.Value, expected));
    }
}
