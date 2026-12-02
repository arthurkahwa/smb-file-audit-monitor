namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>Einordnung einer beobachteten Security-Log-RecordId (Spec 3b.7).</summary>
public enum RecordIdSequence
{
    /// <summary>Erste ID oder direkter Nachfolger der letzten ID.</summary>
    InOrder,
    /// <summary>IDs fehlen zwischen der letzten und der aktuellen ID.</summary>
    Gap,
    /// <summary>Duplikat oder leicht verspätete ID innerhalb der Toleranz; der Zustand bleibt unverändert.</summary>
    OutOfOrder,
    /// <summary>Großer Rücksprung: das Protokoll wurde geleert oder die Zählung neu begonnen.</summary>
    LogReset,
}

/// <summary>Ergebnis von <see cref="RecordIdGapDetector.Observe"/>.</summary>
/// <param name="Kind">Einordnung.</param>
/// <param name="MissingFrom">Erste fehlende ID (nur bei Lücke und Reset belegt).</param>
/// <param name="MissingTo">Letzte fehlende ID; kleiner als <paramref name="MissingFrom"/>, wenn nichts fehlt.</param>
public readonly record struct RecordIdObservation(RecordIdSequence Kind, long MissingFrom = 0, long MissingTo = -1)
{
    /// <summary>Ob ein nicht leerer Bereich fehlender IDs vorliegt.</summary>
    public bool HasMissingRange => MissingTo >= MissingFrom;
}

/// <summary>
/// Erkennt Lücken in der Folge der Security-Log-<c>EventRecordID</c> (Spec 3b.7): fehlende Nummern zeigen,
/// dass das Protokoll schneller überschrieben wurde, als es gelesen wurde. Rein, ohne Zeit und ohne E/A.
/// </summary>
/// <remarks>
/// Kleine Rückwärtsbewegungen (bis <c>reorderTolerance</c>) gelten als Unordnung bzw. Duplikat und ändern nichts;
/// ein größerer Rücksprung ist ein Neubeginn der Zählung (Protokoll geleert/neu angelegt). Der Detektor ist
/// thread-sicher.
/// </remarks>
public sealed class RecordIdGapDetector
{
    private readonly long _tolerance;
    private readonly Lock _lock = new();
    private long? _last;

    /// <summary>Erzeugt den Detektor.</summary>
    /// <param name="reorderTolerance">Größter Rückschritt, der noch als Unordnung statt als Neubeginn gilt.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="reorderTolerance"/> ist kleiner als 1.</exception>
    public RecordIdGapDetector(long reorderTolerance = 1_000)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(reorderTolerance, 1);
        _tolerance = reorderTolerance;
    }

    /// <summary>Höchste bisher übernommene ID; <c>null</c> vor der ersten Beobachtung.</summary>
    public long? LastRecordId
    {
        get
        {
            lock (_lock)
                return _last;
        }
    }

    /// <summary>Nimmt eine ID auf und ordnet sie ein.</summary>
    public RecordIdObservation Observe(long recordId)
    {
        lock (_lock)
        {
            if (_last is not { } last)
            {
                _last = recordId;
                return new RecordIdObservation(RecordIdSequence.InOrder);
            }

            if (recordId == last + 1)
            {
                _last = recordId;
                return new RecordIdObservation(RecordIdSequence.InOrder);
            }

            if (recordId > last + 1)
            {
                _last = recordId;
                return new RecordIdObservation(RecordIdSequence.Gap, last + 1, recordId - 1);
            }

            if (last - recordId < _tolerance)
                return new RecordIdObservation(RecordIdSequence.OutOfOrder);

            _last = recordId;
            return new RecordIdObservation(RecordIdSequence.LogReset, 1, recordId - 1);
        }
    }
}
