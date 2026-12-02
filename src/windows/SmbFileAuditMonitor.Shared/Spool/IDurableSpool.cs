using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Spool;

/// <summary>Ein gespoolter Datensatz mit seiner Spool-Id für <see cref="IDurableSpool.CommitAsync"/>.</summary>
public sealed record SpooledEvent(long Id, PendingAuditEvent Event);

/// <summary>
/// Durabler lokaler Puffer vor dem SQL-Insert (Spec 3b.8): Einträge werden erst nach bestätigtem
/// SQL-Commit entfernt; damit ist die Pipeline at-least-once.
/// </summary>
public interface IDurableSpool
{
    /// <summary>Schreibt das Ereignis dauerhaft; doppelte <c>EventKey</c>s werden ignoriert.</summary>
    /// <exception cref="SpoolFullException">Kapazität erreicht – Aufrufer pausiert und alarmiert.</exception>
    Task EnqueueAsync(PendingAuditEvent e, CancellationToken ct);

    /// <summary>Liest die ältesten Einträge, ohne sie zu entfernen.</summary>
    Task<IReadOnlyList<SpooledEvent>> DequeueBatchAsync(int max, CancellationToken ct);

    /// <summary>Entfernt Einträge nach erfolgreichem SQL-Commit.</summary>
    Task CommitAsync(IEnumerable<long> ids, CancellationToken ct);

    /// <summary>Anzahl offener Einträge.</summary>
    long Depth { get; }

    /// <summary>Ob die Füllung die Hochwassermarke überschreitet.</summary>
    bool IsAboveHighWaterMark { get; }
}

/// <summary>Der Spool hat seine Kapazität erreicht; es wird nichts verworfen.</summary>
public sealed class SpoolFullException : Exception
{
    /// <summary>Erzeugt die Ausnahme.</summary>
    public SpoolFullException() : base("Spool voll – Erfassung pausiert, keine Daten verworfen.") { }

    /// <summary>Erzeugt die Ausnahme mit Meldung.</summary>
    public SpoolFullException(string message) : base(message) { }

    /// <summary>Erzeugt die Ausnahme mit Meldung und innerer Ausnahme.</summary>
    public SpoolFullException(string message, Exception inner) : base(message, inner) { }
}
